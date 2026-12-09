//! Frontend message handlers for [`PgSession`].

use super::{
    BoundPortal, LastParsedInBatch, MAX_PENDING_OPS, MAX_PORTALS, MAX_PREPARED_STATEMENTS,
    PendingExtended, PendingOp, PendingSimple, PgSession, PreparedStatement, SessionOutput,
};
use crate::codec::{FrontendMessage, TargetKind};
use tracing::debug;
use vein_core::sql::{compute_params_hmac, extract_insert_literals};

impl PgSession {
    pub(super) fn dispatch_frontend(
        &mut self,
        msg: FrontendMessage,
        ts_ms: i64,
    ) -> Vec<SessionOutput> {
        let mut outputs = Vec::new();
        match msg {
            FrontendMessage::SslRequest | FrontendMessage::GssEncRequest => {
                self.backend_decoder.expect_negotiation_byte();
            }
            FrontendMessage::CancelRequest {
                process_id,
                secret_key,
            } => {
                outputs.push(SessionOutput::CancelRequested {
                    process_id,
                    secret_key,
                });
            }
            FrontendMessage::Startup { params, .. } => self.startup_params = params,
            FrontendMessage::Query { sql } => self.handle_simple_query(&sql, ts_ms),
            FrontendMessage::Parse {
                statement,
                sql,
                param_type_oids,
            } => {
                if !self.in_error_skip {
                    self.handle_parse(statement, &sql, param_type_oids, ts_ms);
                }
            }
            FrontendMessage::Bind {
                portal,
                statement,
                params,
                ..
            } => {
                if !self.in_error_skip {
                    self.handle_bind(portal, &statement, &params);
                }
            }
            FrontendMessage::Execute { portal, .. } => {
                if !self.in_error_skip {
                    self.handle_execute(&portal, ts_ms);
                }
            }
            FrontendMessage::Describe { target, name } => {
                if !self.in_error_skip && target == TargetKind::Statement {
                    self.pending_describes.push_back(name);
                }
            }
            FrontendMessage::Close { target, name } => {
                if !self.in_error_skip {
                    self.handle_close(target, &name);
                }
            }
            FrontendMessage::Sync => {
                self.in_error_skip = false;
                if self.pending.len() < MAX_PENDING_OPS {
                    self.pending.push_back(PendingOp::SyncMarker);
                }
            }
            FrontendMessage::CopyData { byte_len } => self.add_copy_bytes_in(byte_len),
            FrontendMessage::Flush
            | FrontendMessage::Terminate
            | FrontendMessage::CopyDone
            | FrontendMessage::CopyFail { .. }
            | FrontendMessage::AuthResponse { .. }
            | FrontendMessage::Unknown { .. } => {}
        }
        outputs
    }

    fn handle_close(&mut self, target: TargetKind, name: &str) {
        match target {
            TargetKind::Statement => {
                self.statements.remove(name);
            }
            TargetKind::Portal => {
                self.portals.remove(name);
            }
        }
    }

    fn add_copy_bytes_in(&mut self, byte_len: usize) {
        let added = u64::try_from(byte_len).unwrap_or(u64::MAX);
        let Some(front) = self.pending.front_mut() else {
            return;
        };
        match front {
            PendingOp::Simple(s) => s.copy_bytes_in = s.copy_bytes_in.saturating_add(added),
            PendingOp::Extended(e) => e.copy_bytes_in = e.copy_bytes_in.saturating_add(added),
            PendingOp::SyncMarker => {}
        }
    }

    fn handle_simple_query(&mut self, sql: &str, ts_ms: i64) {
        let analysis = self.analyzer.analyze(sql);
        let params_hmac = extract_insert_literals(sql).map(|literals| {
            let slices: Vec<Option<&[u8]>> = literals.iter().map(|opt| opt.as_deref()).collect();
            compute_params_hmac(self.hmac_key.as_bytes(), &slices)
        });

        if self.pending.len() < MAX_PENDING_OPS {
            let traceparent = analysis.commenter.traceparent().map(str::to_owned);
            let sqlcommenter = (!analysis.commenter.is_empty()).then_some(analysis.commenter);
            self.pending.push_back(PendingOp::Simple(PendingSimple {
                sql_normalized: analysis.sql_normalized,
                sql_fingerprint: analysis.sql_fingerprint,
                parse_failed: analysis.parse_failed,
                traceparent,
                sql_facts: analysis.facts,
                sqlcommenter,
                params_hmac,
                start_ts_ms: ts_ms,
                command_tags: Vec::new(),
                rows_affected: None,
                data_rows: 0,
                copy_bytes_in: 0,
                copy_bytes_out: 0,
            }));
        }
    }

    fn handle_parse(
        &mut self,
        statement: String,
        sql: &str,
        param_type_oids: Vec<u32>,
        ts_ms: i64,
    ) {
        let analysis = self.analyzer.analyze(sql);
        let param_types = if param_type_oids.is_empty() {
            None
        } else {
            Some(param_type_oids)
        };
        let traceparent = analysis.commenter.traceparent().map(str::to_owned);
        let sqlcommenter = (!analysis.commenter.is_empty()).then_some(analysis.commenter);

        let prepared = PreparedStatement {
            name: statement.clone(),
            sql_normalized: analysis.sql_normalized.clone(),
            sql_fingerprint: analysis.sql_fingerprint.clone(),
            parse_failed: analysis.parse_failed,
            traceparent: traceparent.clone(),
            param_types: param_types.clone(),
            sql_facts: analysis.facts.clone(),
            sqlcommenter: sqlcommenter.clone(),
        };

        self.insert_statement(statement, prepared);
        self.last_parse_in_batch = Some(LastParsedInBatch {
            sql_normalized: analysis.sql_normalized,
            sql_fingerprint: analysis.sql_fingerprint,
            parse_failed: analysis.parse_failed,
            traceparent,
            param_types,
            sql_facts: analysis.facts,
            sqlcommenter,
            ts_ms,
        });
    }

    fn handle_bind(&mut self, portal: String, statement: &str, params: &[Option<Vec<u8>>]) {
        let params_hmac = if params.is_empty() {
            None
        } else {
            let slices: Vec<Option<&[u8]>> = params.iter().map(|opt| opt.as_deref()).collect();
            Some(compute_params_hmac(self.hmac_key.as_bytes(), &slices))
        };

        let bound = match self.statements.get(statement) {
            Some(stmt) => BoundPortal {
                statement_name: stmt.name.clone(),
                sql_normalized: stmt.sql_normalized.clone(),
                sql_fingerprint: stmt.sql_fingerprint.clone(),
                parse_failed: stmt.parse_failed,
                traceparent: stmt.traceparent.clone(),
                param_types: stmt.param_types.clone(),
                sql_facts: stmt.sql_facts.clone(),
                sqlcommenter: stmt.sqlcommenter.clone(),
                param_count: params.len(),
                params_hmac,
            },
            None => {
                debug!(
                    connection_id = %self.connection_id,
                    statement = %statement,
                    "Bind referenced unknown prepared statement"
                );
                BoundPortal {
                    statement_name: statement.to_owned(),
                    sql_normalized: format!("<unknown statement:{statement}>"),
                    sql_fingerprint: String::new(),
                    parse_failed: true,
                    traceparent: None,
                    param_types: None,
                    sql_facts: None,
                    sqlcommenter: None,
                    param_count: params.len(),
                    params_hmac,
                }
            }
        };

        self.insert_portal(portal, bound);
    }

    fn handle_execute(&mut self, portal: &str, ts_ms: i64) {
        let pending = match self.portals.get(portal) {
            Some(bound) => PendingExtended {
                statement_name: bound.statement_name.clone(),
                sql_normalized: bound.sql_normalized.clone(),
                sql_fingerprint: bound.sql_fingerprint.clone(),
                parse_failed: bound.parse_failed,
                traceparent: bound.traceparent.clone(),
                param_types: bound.param_types.clone(),
                sql_facts: bound.sql_facts.clone(),
                sqlcommenter: bound.sqlcommenter.clone(),
                param_count: bound.param_count,
                params_hmac: bound.params_hmac.clone(),
                start_ts_ms: ts_ms,
                data_rows: 0,
                copy_bytes_in: 0,
                copy_bytes_out: 0,
            },
            None => {
                debug!(
                    connection_id = %self.connection_id,
                    portal = %portal,
                    "Execute referenced unknown portal"
                );
                PendingExtended {
                    statement_name: String::new(),
                    sql_normalized: format!("<unknown portal:{portal}>"),
                    sql_fingerprint: String::new(),
                    parse_failed: true,
                    traceparent: None,
                    param_types: None,
                    sql_facts: None,
                    sqlcommenter: None,
                    param_count: 0,
                    params_hmac: None,
                    start_ts_ms: ts_ms,
                    data_rows: 0,
                    copy_bytes_in: 0,
                    copy_bytes_out: 0,
                }
            }
        };

        if self.pending.len() < MAX_PENDING_OPS {
            self.pending.push_back(PendingOp::Extended(pending));
        }
    }

    fn insert_statement(&mut self, name: String, stmt: PreparedStatement) {
        if !self.statements.contains_key(&name) {
            if self.statements.len() >= MAX_PREPARED_STATEMENTS
                && let Some(oldest) = self.statement_order.pop_front()
            {
                self.statements.remove(&oldest);
            }
            self.statement_order.push_back(name.clone());
        }
        self.statements.insert(name, stmt);
    }

    fn insert_portal(&mut self, name: String, portal: BoundPortal) {
        if !self.portals.contains_key(&name) {
            if self.portals.len() >= MAX_PORTALS
                && let Some(oldest) = self.portal_order.pop_front()
            {
                self.portals.remove(&oldest);
            }
            self.portal_order.push_back(name.clone());
        }
        self.portals.insert(name, portal);
    }
}
