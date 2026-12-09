//! Backend message handlers, error-pipeline discarding, and event builders for [`PgSession`].

use super::{PendingExtended, PendingOp, PendingSimple, PgSession, SessionOutput};
use crate::codec::{BackendMessage, ErrorNoticeFields};
use tracing::debug;
use vein_core::event::{Attribution, ConnectionStateEvent, IngestMeta, QueryEvent, TxState};
use vein_core::redact::REDACTED;

impl PgSession {
    pub(super) fn dispatch_backend(
        &mut self,
        msg: BackendMessage,
        ts_ms: i64,
    ) -> Vec<SessionOutput> {
        let mut outputs = Vec::new();
        match msg {
            BackendMessage::BackendKeyData {
                process_id,
                secret_key,
            } => {
                self.backend_key = Some((process_id, secret_key.clone()));
                outputs.push(SessionOutput::BackendKey {
                    process_id,
                    secret_key,
                });
            }
            BackendMessage::ParameterStatus { name, value } => {
                self.server_params.insert(name, value);
            }
            BackendMessage::ParameterDescription { param_type_oids } => {
                self.handle_parameter_description(param_type_oids);
            }
            BackendMessage::DataRow { .. } => self.increment_data_rows(),
            BackendMessage::CopyData { byte_len } => self.add_copy_bytes_out(byte_len),
            BackendMessage::CommandComplete { tag } => {
                if let Some(ev) = self.handle_command_complete(tag, ts_ms) {
                    outputs.push(SessionOutput::Query(Box::new(ev)));
                }
            }
            BackendMessage::PortalSuspended => {
                if let Some(ev) = self.handle_portal_suspended(ts_ms) {
                    outputs.push(SessionOutput::Query(Box::new(ev)));
                }
            }
            BackendMessage::EmptyQueryResponse => {
                if let Some(ev) = self.handle_empty_query(ts_ms) {
                    outputs.push(SessionOutput::Query(Box::new(ev)));
                }
            }
            BackendMessage::ErrorResponse(fields) => {
                if let Some(ev) = self.handle_error_response(&fields, ts_ms) {
                    outputs.push(SessionOutput::Query(Box::new(ev)));
                }
            }
            BackendMessage::ReadyForQuery { tx_state } => {
                self.handle_ready_for_query(tx_state, ts_ms, &mut outputs);
            }
            BackendMessage::Negotiation(_)
            | BackendMessage::Authentication(_)
            | BackendMessage::RowDescription { .. }
            | BackendMessage::NoticeResponse(_)
            | BackendMessage::NotificationResponse { .. }
            | BackendMessage::ParseComplete
            | BackendMessage::BindComplete
            | BackendMessage::CloseComplete
            | BackendMessage::NoData
            | BackendMessage::CopyInResponse { .. }
            | BackendMessage::CopyOutResponse { .. }
            | BackendMessage::CopyBothResponse { .. }
            | BackendMessage::CopyDone
            | BackendMessage::Unknown { .. } => {}
        }
        outputs
    }

    fn increment_data_rows(&mut self) {
        let Some(front) = self.pending.front_mut() else {
            return;
        };
        match front {
            PendingOp::Simple(s) => s.data_rows = s.data_rows.saturating_add(1),
            PendingOp::Extended(e) => e.data_rows = e.data_rows.saturating_add(1),
            PendingOp::SyncMarker => {}
        }
    }

    fn add_copy_bytes_out(&mut self, byte_len: usize) {
        let added = u64::try_from(byte_len).unwrap_or(u64::MAX);
        let Some(front) = self.pending.front_mut() else {
            return;
        };
        match front {
            PendingOp::Simple(s) => s.copy_bytes_out = s.copy_bytes_out.saturating_add(added),
            PendingOp::Extended(e) => e.copy_bytes_out = e.copy_bytes_out.saturating_add(added),
            PendingOp::SyncMarker => {}
        }
    }

    fn handle_parameter_description(&mut self, oids: Vec<u32>) {
        let Some(stmt_name) = self.pending_describes.pop_front() else {
            return;
        };
        let resolved = Some(oids);
        if let Some(stmt) = self.statements.get_mut(&stmt_name) {
            stmt.param_types.clone_from(&resolved);
        }
        for portal in self.portals.values_mut() {
            if portal.statement_name == stmt_name
                && should_backfill_param_types(portal.param_types.as_deref())
            {
                portal.param_types.clone_from(&resolved);
            }
        }
        for op in &mut self.pending {
            if let PendingOp::Extended(ext) = op
                && ext.statement_name == stmt_name
                && should_backfill_param_types(ext.param_types.as_deref())
            {
                ext.param_types.clone_from(&resolved);
            }
        }
    }

    fn handle_command_complete(&mut self, tag: String, ts_ms: i64) -> Option<QueryEvent> {
        let tag_rows = parse_command_tag_rows(&tag);
        match self.pending.front_mut()? {
            PendingOp::Simple(simple) => {
                simple.command_tags.push(tag);
                if let Some(rows) = tag_rows {
                    simple.rows_affected = Some(simple.rows_affected.unwrap_or(0) + rows);
                }
                None
            }
            PendingOp::Extended(_) => {
                let Some(PendingOp::Extended(ext)) = self.pending.pop_front() else {
                    return None;
                };
                let rows = tag_rows.or_else(|| (ext.data_rows > 0).then_some(ext.data_rows));
                Some(self.finish_extended_event(ext, Some(tag), rows, self.tx_state, None, ts_ms))
            }
            PendingOp::SyncMarker => None,
        }
    }

    fn handle_portal_suspended(&mut self, ts_ms: i64) -> Option<QueryEvent> {
        if !matches!(self.pending.front(), Some(PendingOp::Extended(_))) {
            return None;
        }
        let Some(PendingOp::Extended(ext)) = self.pending.pop_front() else {
            return None;
        };
        let rows = Some(ext.data_rows);
        Some(self.finish_extended_event(
            ext,
            Some("PORTAL SUSPENDED".to_owned()),
            rows,
            self.tx_state,
            None,
            ts_ms,
        ))
    }

    fn handle_empty_query(&mut self, ts_ms: i64) -> Option<QueryEvent> {
        match self.pending.front_mut()? {
            PendingOp::Simple(simple) => {
                simple.command_tags.push("EMPTY".to_owned());
                None
            }
            PendingOp::Extended(_) => {
                let Some(PendingOp::Extended(ext)) = self.pending.pop_front() else {
                    return None;
                };
                Some(self.finish_extended_event(
                    ext,
                    Some("EMPTY".to_owned()),
                    Some(0),
                    self.tx_state,
                    None,
                    ts_ms,
                ))
            }
            PendingOp::SyncMarker => None,
        }
    }

    fn handle_error_response(
        &mut self,
        fields: &ErrorNoticeFields,
        ts_ms: i64,
    ) -> Option<QueryEvent> {
        let error_msg = fields.formatted_message();
        let error_tx_state = if self.tx_state == TxState::InTransaction {
            TxState::Failed
        } else {
            self.tx_state
        };

        match self.pending.front() {
            Some(PendingOp::Simple(_)) => {
                let Some(PendingOp::Simple(simple)) = self.pending.pop_front() else {
                    return None;
                };
                let tag = join_tags(&simple.command_tags);
                Some(self.finish_simple_event(simple, error_tx_state, ts_ms, tag, Some(error_msg)))
            }
            Some(PendingOp::Extended(_)) => {
                let Some(PendingOp::Extended(ext)) = self.pending.pop_front() else {
                    return None;
                };
                self.discard_extended_pipeline_until_sync();
                Some(self.finish_extended_event(
                    ext,
                    None,
                    None,
                    error_tx_state,
                    Some(error_msg),
                    ts_ms,
                ))
            }
            Some(PendingOp::SyncMarker) | None => {
                self.discard_extended_pipeline_until_sync();
                let parsed = self.last_parse_in_batch.take()?;
                let id = self.next_query_id();
                Some(QueryEvent {
                    id,
                    capture_id: self.capture_id.clone(),
                    connection_id: self.connection_id.clone(),
                    request_id: None,
                    attribution: Attribution::Background,
                    sql_normalized: parsed.sql_normalized,
                    sql_fingerprint: parsed.sql_fingerprint,
                    param_count: 0,
                    param_types: parsed.param_types,
                    params_redacted: Vec::new(),
                    command_tag: None,
                    rows_affected: None,
                    tx_state: error_tx_state,
                    error_message: Some(error_msg),
                    parse_failed: parsed.parse_failed,
                    start_ts_ms: parsed.ts_ms,
                    end_ts_ms: ts_ms,
                    duration_ms: non_negative_duration_ms(parsed.ts_ms, ts_ms),
                    traceparent: parsed.traceparent,
                    meta: IngestMeta {
                        sql_facts: parsed.sql_facts,
                        sqlcommenter: parsed.sqlcommenter,
                        ..IngestMeta::default()
                    },
                })
            }
        }
    }

    fn discard_extended_pipeline_until_sync(&mut self) {
        self.pending_describes.clear();
        let mut saw_sync = false;
        let mut discarded = 0_usize;

        while let Some(front) = self.pending.front() {
            match front {
                PendingOp::SyncMarker => {
                    saw_sync = true;
                    break;
                }
                PendingOp::Extended(_) => {
                    self.pending.pop_front();
                    discarded += 1;
                }
                PendingOp::Simple(_) => break,
            }
        }
        if discarded > 0 {
            debug!(
                connection_id = %self.connection_id,
                discarded,
                "discarded pipelined extended executions after ErrorResponse until Sync"
            );
        }
        if !saw_sync {
            self.in_error_skip = true;
        }
    }

    fn handle_ready_for_query(
        &mut self,
        tx_state: TxState,
        ts_ms: i64,
        outputs: &mut Vec<SessionOutput>,
    ) {
        self.tx_state = tx_state;
        self.last_parse_in_batch = None;
        self.in_error_skip = false;

        match self.pending.front() {
            Some(PendingOp::Simple(_)) => {
                if let Some(PendingOp::Simple(simple)) = self.pending.pop_front() {
                    let tag = join_tags(&simple.command_tags);
                    let event = self.finish_simple_event(simple, tx_state, ts_ms, tag, None);
                    outputs.push(SessionOutput::Query(Box::new(event)));
                }
            }
            Some(PendingOp::SyncMarker) => {
                self.pending.pop_front();
            }
            Some(PendingOp::Extended(_)) | None => {}
        }

        let state_event = ConnectionStateEvent {
            id: self.next_state_id(),
            capture_id: self.capture_id.clone(),
            connection_id: self.connection_id.clone(),
            tx_state,
            ts_ms,
        };
        outputs.push(SessionOutput::ConnectionState(state_event));
    }

    pub(super) fn finish_simple_event(
        &mut self,
        simple: PendingSimple,
        tx_state: TxState,
        end_ts_ms: i64,
        command_tag: Option<String>,
        error_message: Option<String>,
    ) -> QueryEvent {
        let id = self.next_query_id();
        let rows_affected = simple
            .rows_affected
            .or_else(|| (simple.data_rows > 0).then_some(simple.data_rows));
        let meta = IngestMeta {
            body_bytes: simple.copy_bytes_in.saturating_add(simple.copy_bytes_out),
            params_hmac: simple.params_hmac,
            sql_facts: simple.sql_facts,
            sqlcommenter: simple.sqlcommenter,
            ..IngestMeta::default()
        };

        QueryEvent {
            id,
            capture_id: self.capture_id.clone(),
            connection_id: self.connection_id.clone(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: simple.sql_normalized,
            sql_fingerprint: simple.sql_fingerprint,
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag,
            rows_affected,
            tx_state,
            error_message,
            parse_failed: simple.parse_failed,
            start_ts_ms: simple.start_ts_ms,
            end_ts_ms,
            duration_ms: non_negative_duration_ms(simple.start_ts_ms, end_ts_ms),
            traceparent: simple.traceparent,
            meta,
        }
    }

    pub(super) fn finish_extended_event(
        &mut self,
        ext: PendingExtended,
        command_tag: Option<String>,
        rows_affected: Option<u64>,
        tx_state: TxState,
        error_message: Option<String>,
        end_ts_ms: i64,
    ) -> QueryEvent {
        let id = self.next_query_id();
        let meta = IngestMeta {
            body_bytes: ext.copy_bytes_in.saturating_add(ext.copy_bytes_out),
            params_hmac: ext.params_hmac,
            sql_facts: ext.sql_facts,
            sqlcommenter: ext.sqlcommenter,
            ..IngestMeta::default()
        };

        QueryEvent {
            id,
            capture_id: self.capture_id.clone(),
            connection_id: self.connection_id.clone(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: ext.sql_normalized,
            sql_fingerprint: ext.sql_fingerprint,
            param_count: ext.param_count,
            param_types: ext.param_types,
            params_redacted: vec![REDACTED.to_owned(); ext.param_count],
            command_tag,
            rows_affected,
            tx_state,
            error_message,
            parse_failed: ext.parse_failed,
            start_ts_ms: ext.start_ts_ms,
            end_ts_ms,
            duration_ms: non_negative_duration_ms(ext.start_ts_ms, end_ts_ms),
            traceparent: ext.traceparent,
            meta,
        }
    }

    fn next_query_id(&mut self) -> String {
        self.query_seq += 1;
        format!("{}-q-{}", self.connection_id, self.query_seq)
    }

    fn next_state_id(&mut self) -> String {
        self.state_seq += 1;
        format!("{}-cs-{}", self.connection_id, self.state_seq)
    }
}

/// Parses row counts from PostgreSQL `CommandComplete` tags.
///
/// Handles `INSERT <oid> <rows>`, `SELECT <rows>`, `UPDATE <rows>`, `DELETE <rows>`,
/// `MERGE <rows>`, `MOVE <rows>`, `FETCH <rows>`, and `COPY <rows>`.
#[must_use]
pub fn parse_command_tag_rows(tag: &str) -> Option<u64> {
    let mut parts = tag.split_whitespace();
    let cmd = parts.next()?;
    match cmd {
        "INSERT" => {
            let _oid = parts.next()?;
            parts.next()?.parse::<u64>().ok()
        }
        "SELECT" | "UPDATE" | "DELETE" | "MERGE" | "MOVE" | "FETCH" | "COPY" => {
            parts.next()?.parse::<u64>().ok()
        }
        _ => None,
    }
}

fn join_tags(tags: &[String]) -> Option<String> {
    if tags.is_empty() {
        None
    } else {
        Some(tags.join("; "))
    }
}

fn should_backfill_param_types(existing: Option<&[u32]>) -> bool {
    match existing {
        None => true,
        Some(oids) => oids.is_empty() || oids.contains(&0),
    }
}

fn non_negative_duration_ms(start_ts_ms: i64, end_ts_ms: i64) -> u64 {
    let diff = end_ts_ms.saturating_sub(start_ts_ms);
    u64::try_from(diff).unwrap_or(0)
}
