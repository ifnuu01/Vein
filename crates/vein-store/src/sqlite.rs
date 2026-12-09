//! SQLite-backed implementation of [`crate::Store`].

mod pruning;
#[cfg(test)]
mod tests;

use crate::captures;
use crate::migrations;
use crate::{
    CaptureSummary, PruneReport, PruningPolicy, ROLLING_CAPTURE_SENTINEL, SettledQueryUpdate,
    SettledRequestUpdate, SettlementWindowData, Store, StoreError, StoreStats, StoredRequestDetail,
};
use pruning::{compute_stats, prune_store};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;
use vein_core::compare::CaptureSnapshot;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, ConnectionStateEvent, Finding, HttpEvent, RuleClass,
};
use vein_core::redact::{RedactedHttpEvent, RedactedQueryEvent};
use vein_core::view::{RequestAggregates, TwinMetadata};

/// Thread-safe SQLite store supporting both disk-backed and in-memory databases.
pub struct SqliteStore {
    pub(crate) conn: Mutex<Connection>,
}

impl SqliteStore {
    /// Opens or creates a SQLite database at `path` and applies migrations.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        migrations::initialize(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an isolated in-memory SQLite database for fast tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let mut conn = Connection::open_in_memory()?;
        migrations::initialize(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Returns the configured SQLite `auto_vacuum` mode (`2` == `INCREMENTAL`).
    pub fn auto_vacuum_mode(&self) -> Result<i64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Returns the configured SQLite `journal_mode` string.
    pub fn journal_mode(&self) -> Result<String, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        Ok(mode)
    }
}

impl Store for SqliteStore {
    fn insert_request(&self, redacted: &RedactedHttpEvent) -> Result<(), StoreError> {
        let event = redacted.event();
        let req_headers_json = serde_json::to_string(&event.request_headers)?;
        let resp_headers_json = serde_json::to_string(&event.response_headers)?;
        let req_meta_json = serde_json::to_string(&event.request_meta)?;
        let resp_meta_json = serde_json::to_string(&event.response_meta)?;
        let duration_ms = i64::try_from(event.duration_ms)?;

        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO requests (
                id, capture_id, method, path, normalized_route, query_string, status,
                start_ts_ms, end_ts_ms, duration_ms,
                request_headers_json, response_headers_json,
                request_body, response_body,
                request_meta_json, response_meta_json,
                traceparent
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                event.id,
                event.capture_id,
                event.method,
                event.path,
                event.normalized_route,
                event.query_string,
                i64::from(event.status),
                event.start_ts_ms,
                event.end_ts_ms,
                duration_ms,
                req_headers_json,
                resp_headers_json,
                event.request_body,
                event.response_body,
                req_meta_json,
                resp_meta_json,
                event.traceparent,
            ],
        )?;
        Ok(())
    }

    fn insert_query(&self, redacted: &RedactedQueryEvent) -> Result<(), StoreError> {
        let event = redacted.event();
        let param_count = i64::try_from(event.param_count)?;
        let param_types_json = event
            .param_types
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let params_redacted_json = serde_json::to_string(&event.params_redacted)?;
        let rows_affected = event.rows_affected.map(i64::try_from).transpose()?;
        let duration_ms = i64::try_from(event.duration_ms)?;
        let meta_json = serde_json::to_string(&event.meta)?;

        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO queries (
                id, capture_id, connection_id, request_id, attribution,
                sql_normalized, sql_fingerprint, param_count, param_types_json,
                params_redacted_json, command_tag, rows_affected, tx_state,
                error_message, parse_failed, start_ts_ms, end_ts_ms, duration_ms,
                traceparent, meta_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17, ?18,
                ?19, ?20
            )",
            params![
                event.id,
                event.capture_id,
                event.connection_id,
                event.request_id,
                event.attribution.as_str(),
                event.sql_normalized,
                event.sql_fingerprint,
                param_count,
                param_types_json,
                params_redacted_json,
                event.command_tag,
                rows_affected,
                event.tx_state.as_str(),
                event.error_message,
                i64::from(event.parse_failed),
                event.start_ts_ms,
                event.end_ts_ms,
                duration_ms,
                event.traceparent,
                meta_json,
            ],
        )?;
        Ok(())
    }

    fn insert_connection_state(&self, event: &ConnectionStateEvent) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO connection_states (id, capture_id, connection_id, tx_state, ts_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event.id,
                event.capture_id,
                event.connection_id,
                event.tx_state.as_str(),
                event.ts_ms,
            ],
        )?;
        Ok(())
    }

    fn upsert_finding(&self, finding: &Finding) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        upsert_finding_in_tx(&tx, std::slice::from_ref(finding))?;
        tx.commit()?;
        Ok(())
    }

    fn upsert_findings(&self, findings: &[Finding]) -> Result<(), StoreError> {
        if findings.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        upsert_finding_in_tx(&tx, findings)?;
        tx.commit()?;
        Ok(())
    }

    fn create_capture(&self, capture: &Capture) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::create_capture(&conn, capture)
    }

    fn stop_capture(
        &self,
        capture_id: &str,
        stopped_ts_ms: i64,
        status: CaptureStatus,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::stop_capture(&conn, capture_id, stopped_ts_ms, status)
    }

    fn mark_stale_active_captures_stopped(&self, stopped_ts_ms: i64) -> Result<u64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::mark_stale_active_captures_stopped(&conn, stopped_ts_ms)
    }

    fn get_capture(&self, capture_id: &str) -> Result<Option<Capture>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::get_capture(&conn, capture_id)
    }

    fn get_active_capture(&self) -> Result<Option<Capture>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::get_active_capture(&conn)
    }

    fn set_capture_pinned(&self, capture_id: &str, pinned: bool) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::set_capture_pinned(&conn, capture_id, pinned)
    }

    fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::list_captures(&conn, limit)
    }

    fn list_findings(&self, capture_id: Option<&str>) -> Result<Vec<Finding>, StoreError> {
        self.list_findings_filtered(capture_id, None)
    }

    fn list_findings_filtered(
        &self,
        capture_id: Option<&str>,
        min_severity: Option<RuleClass>,
    ) -> Result<Vec<Finding>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::list_findings_filtered(&conn, capture_id, min_severity)
    }

    fn get_request(&self, id: &str) -> Result<Option<HttpEvent>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let row = conn
            .query_row(
                "SELECT id, capture_id, method, path, normalized_route, query_string, status,
                        start_ts_ms, end_ts_ms, duration_ms,
                        request_headers_json, response_headers_json,
                        request_body, response_body,
                        request_meta_json, response_meta_json,
                        traceparent
                 FROM requests
                 WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, Option<String>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, String>(14)?,
                        row.get::<_, String>(15)?,
                        row.get::<_, Option<String>>(16)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            id,
            capture_id,
            method,
            path,
            normalized_route,
            query_string,
            status_i64,
            start_ts_ms,
            end_ts_ms,
            duration_i64,
            req_headers_json,
            resp_headers_json,
            request_body,
            response_body,
            req_meta_json,
            resp_meta_json,
            traceparent,
        )) = row
        else {
            return Ok(None);
        };

        Ok(Some(HttpEvent {
            id,
            capture_id,
            method,
            path,
            normalized_route,
            query_string,
            status: u16::try_from(status_i64)?,
            start_ts_ms,
            end_ts_ms,
            duration_ms: u64::try_from(duration_i64)?,
            request_headers: serde_json::from_str(&req_headers_json)?,
            response_headers: serde_json::from_str(&resp_headers_json)?,
            request_body,
            response_body,
            request_meta: serde_json::from_str(&req_meta_json)?,
            response_meta: serde_json::from_str(&resp_meta_json)?,
            traceparent,
        }))
    }

    fn get_request_detail(&self, id: &str) -> Result<Option<StoredRequestDetail>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::get_request_detail(&conn, id)
    }

    fn capture_summary(&self, capture_id: &str) -> Result<Option<CaptureSummary>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::capture_summary(&conn, capture_id)
    }

    fn load_capture_snapshot(
        &self,
        capture_id: &str,
    ) -> Result<Option<CaptureSnapshot>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        captures::load_capture_snapshot(&conn, capture_id)
    }

    fn latest_unsettled_end_ts(&self) -> Result<Option<i64>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        crate::settlement::latest_unsettled_end_ts(&conn)
    }

    fn unsettled_window_bounds(
        &self,
        cutoff_ms: i64,
        limit: usize,
    ) -> Result<Option<(i64, i64)>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        crate::settlement::unsettled_window_bounds(&conn, cutoff_ms, limit)
    }

    fn load_settlement_window(
        &self,
        start_ts_ms: i64,
        end_ts_ms: i64,
        limit: usize,
    ) -> Result<SettlementWindowData, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        crate::settlement::load_settlement_window(&conn, start_ts_ms, end_ts_ms, limit)
    }

    fn apply_settlement_updates(
        &self,
        request_updates: &[SettledRequestUpdate],
        query_updates: &[SettledQueryUpdate],
        settled_at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        crate::settlement::apply_settlement_updates(
            &mut conn,
            request_updates,
            query_updates,
            settled_at_ms,
        )
    }

    fn get_request_settlement(
        &self,
        id: &str,
    ) -> Result<Option<(RequestAggregates, Option<TwinMetadata>, bool)>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        crate::settlement::get_request_settlement(&conn, id)
    }

    fn stats(&self) -> Result<StoreStats, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        compute_stats(&conn)
    }

    fn prune(&self, now_ms: i64, policy: &PruningPolicy) -> Result<PruneReport, StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        prune_store(&mut conn, now_ms, policy)
    }
}

fn upsert_finding_in_tx(
    tx: &rusqlite::Transaction<'_>,
    findings: &[Finding],
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "INSERT INTO findings (
            id, capture_id, rule_id, class, route, sql_fingerprint,
            attribution, summary, why, fix_direction, evidence_json,
            occurrences, first_seen_ts_ms, last_seen_ts_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
        ON CONFLICT(capture_id, rule_id, route, sql_fingerprint) DO UPDATE SET
            class = excluded.class,
            attribution = excluded.attribution,
            summary = excluded.summary,
            why = excluded.why,
            fix_direction = excluded.fix_direction,
            evidence_json = excluded.evidence_json,
            occurrences = findings.occurrences + excluded.occurrences,
            first_seen_ts_ms = MIN(findings.first_seen_ts_ms, excluded.first_seen_ts_ms),
            last_seen_ts_ms = MAX(findings.last_seen_ts_ms, excluded.last_seen_ts_ms)",
    )?;

    for finding in findings {
        let capture_key = finding
            .capture_id
            .as_deref()
            .unwrap_or(ROLLING_CAPTURE_SENTINEL);
        let evidence_json = serde_json::to_string(&finding.evidence)?;
        let occurrences = i64::try_from(finding.occurrences)?;
        let attribution = finding.attribution.map(Attribution::as_str);

        stmt.execute(params![
            finding.id,
            capture_key,
            finding.rule_id,
            finding.class.as_str(),
            finding.route,
            finding.sql_fingerprint,
            attribution,
            finding.summary,
            finding.why,
            finding.fix_direction,
            evidence_json,
            occurrences,
            finding.first_seen_ts_ms,
            finding.last_seen_ts_ms,
        ])?;
    }
    Ok(())
}

pub(crate) fn parse_rule_class(raw: &str) -> Result<RuleClass, StoreError> {
    match raw {
        "critical" => Ok(RuleClass::Critical),
        "high" => Ok(RuleClass::High),
        "performance" => Ok(RuleClass::Performance),
        other => Err(StoreError::InvalidEnum {
            column: "class",
            value: other.to_owned(),
        }),
    }
}

pub(crate) fn parse_attribution(raw: &str) -> Result<Attribution, StoreError> {
    match raw {
        "exact" => Ok(Attribution::Exact),
        "likely" => Ok(Attribution::Likely),
        "ambiguous" => Ok(Attribution::Ambiguous),
        "background" => Ok(Attribution::Background),
        other => Err(StoreError::InvalidEnum {
            column: "attribution",
            value: other.to_owned(),
        }),
    }
}
