//! SQLite-backed implementation of [`crate::Store`].

use crate::captures;
use crate::migrations;
use crate::{
    CaptureSummary, PruneReport, PruningPolicy, ROLLING_CAPTURE_SENTINEL, SettledQueryUpdate,
    SettledRequestUpdate, SettlementWindowData, Store, StoreError, StoreStats, StoredRequestDetail,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;
use vein_core::compare::CaptureSnapshot;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, ConnectionStateEvent, Finding, HttpEvent, RuleClass,
};
use vein_core::redact::{RedactedHttpEvent, RedactedQueryEvent};
use vein_core::view::{RequestAggregates, TwinMetadata};

const MAX_SIZE_PRUNE_ITERATIONS: usize = 1_000;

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
        let before = query_page_metrics(&conn)?;

        let cutoff_ms = now_ms.saturating_sub(policy.max_age_ms);
        let deleted_by_age = delete_older_than(&mut conn, cutoff_ms)?;

        let rolling_after_age = count_non_pinned_events(&conn)?;
        let deleted_by_count = if rolling_after_age > policy.max_events {
            let excess = usize::try_from(rolling_after_age - policy.max_events)?;
            delete_oldest_non_pinned(&mut conn, excess)?
        } else {
            0
        };

        let mut deleted_by_size = 0_u64;
        let batch_size = policy.batch_size.max(1);
        for _ in 0..MAX_SIZE_PRUNE_ITERATIONS {
            let metrics = query_page_metrics(&conn)?;
            if metrics.live_bytes <= policy.max_live_bytes {
                break;
            }
            let deleted = delete_oldest_non_pinned(&mut conn, batch_size)?;
            if deleted == 0 {
                break;
            }
            deleted_by_size = deleted_by_size.saturating_add(deleted);
        }

        let total_deleted = deleted_by_age
            .saturating_add(deleted_by_count)
            .saturating_add(deleted_by_size);
        let pre_vacuum = query_page_metrics(&conn)?;
        let vacuumed = if total_deleted > 0 || pre_vacuum.freelist_count > 0 {
            conn.execute_batch("PRAGMA incremental_vacuum;")?;
            // On file-backed WAL databases this truncates the WAL; on :memory: it is a no-op.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            true
        } else {
            false
        };

        let after = query_page_metrics(&conn)?;

        Ok(PruneReport {
            deleted_by_age,
            deleted_by_count,
            deleted_by_size,
            live_bytes_before: before.live_bytes,
            live_bytes_after: after.live_bytes,
            vacuumed,
        })
    }
}

struct PageMetrics {
    page_count: u64,
    freelist_count: u64,
    page_size: u64,
    live_bytes: u64,
}

fn query_page_metrics(conn: &Connection) -> Result<PageMetrics, StoreError> {
    let page_count_i64: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let freelist_i64: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let page_size_i64: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;

    let page_count = u64::try_from(page_count_i64.max(0))?;
    let freelist_count = u64::try_from(freelist_i64.max(0))?;
    let page_size = u64::try_from(page_size_i64.max(0))?;
    let live_bytes = page_count
        .saturating_sub(freelist_count)
        .saturating_mul(page_size);

    Ok(PageMetrics {
        page_count,
        freelist_count,
        page_size,
        live_bytes,
    })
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

fn compute_stats(conn: &Connection) -> Result<StoreStats, StoreError> {
    let request_count = fetch_count(conn, "SELECT COUNT(*) FROM requests")?;
    let query_count = fetch_count(conn, "SELECT COUNT(*) FROM queries")?;
    let connection_state_count = fetch_count(conn, "SELECT COUNT(*) FROM connection_states")?;
    let finding_count = fetch_count(conn, "SELECT COUNT(*) FROM findings")?;
    let rolling_event_count = count_non_pinned_events(conn)?;
    let sql_parse_failure_count =
        fetch_count(conn, "SELECT COUNT(*) FROM queries WHERE parse_failed = 1")?;
    let pages = query_page_metrics(conn)?;

    Ok(StoreStats {
        request_count,
        query_count,
        connection_state_count,
        finding_count,
        rolling_event_count,
        sql_parse_failure_count,
        live_bytes: pages.live_bytes,
        page_count: pages.page_count,
        freelist_count: pages.freelist_count,
        page_size: pages.page_size,
    })
}

fn fetch_count(conn: &Connection, sql: &str) -> Result<u64, StoreError> {
    let count: i64 = conn.query_row(sql, [], |r| r.get(0))?;
    Ok(u64::try_from(count.max(0))?)
}

fn count_non_pinned_events(conn: &Connection) -> Result<u64, StoreError> {
    let reqs = fetch_count(
        conn,
        "SELECT COUNT(*) FROM requests
         WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)",
    )?;
    let queries = fetch_count(
        conn,
        "SELECT COUNT(*) FROM queries
         WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)",
    )?;
    let conns = fetch_count(
        conn,
        "SELECT COUNT(*) FROM connection_states
         WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)",
    )?;
    Ok(reqs.saturating_add(queries).saturating_add(conns))
}

fn delete_older_than(conn: &mut Connection, cutoff_ms: i64) -> Result<u64, StoreError> {
    let tx = conn.transaction()?;
    let mut deleted = 0_u64;

    let d1 = tx.execute(
        "DELETE FROM requests
         WHERE end_ts_ms < ?1
           AND (capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))",
        [cutoff_ms],
    )?;
    let d2 = tx.execute(
        "DELETE FROM queries
         WHERE end_ts_ms < ?1
           AND (capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))",
        [cutoff_ms],
    )?;
    let d3 = tx.execute(
        "DELETE FROM connection_states
         WHERE ts_ms < ?1
           AND (capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))",
        [cutoff_ms],
    )?;
    let _d4 = tx.execute(
        "DELETE FROM findings
         WHERE last_seen_ts_ms < ?1
           AND (capture_id = '' OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))",
        [cutoff_ms],
    )?;

    tx.commit()?;
    deleted = deleted
        .saturating_add(u64::try_from(d1)?)
        .saturating_add(u64::try_from(d2)?)
        .saturating_add(u64::try_from(d3)?);
    Ok(deleted)
}

fn delete_oldest_non_pinned(conn: &mut Connection, limit: usize) -> Result<u64, StoreError> {
    let limit_i64 = i64::try_from(limit)?;
    let tx = conn.transaction()?;

    let targets: Vec<(String, String, i64)> = {
        let mut stmt = tx.prepare(
            "SELECT kind, id, ts FROM (
                SELECT 'r' AS kind, id, end_ts_ms AS ts FROM requests
                WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)
                UNION ALL
                SELECT 'q' AS kind, id, end_ts_ms AS ts FROM queries
                WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)
                UNION ALL
                SELECT 'c' AS kind, id, ts_ms AS ts FROM connection_states
                WHERE capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)
            )
            ORDER BY ts ASC
            LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit_i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    let max_deleted_event_ts = targets.iter().map(|(_, _, ts)| *ts).max();

    let mut deleted = 0_u64;
    if !targets.is_empty() {
        let mut del_req = tx.prepare("DELETE FROM requests WHERE id = ?1")?;
        let mut del_qry = tx.prepare("DELETE FROM queries WHERE id = ?1")?;
        let mut del_conn = tx.prepare("DELETE FROM connection_states WHERE id = ?1")?;

        for (kind, id, _) in &targets {
            let count = match kind.as_str() {
                "r" => del_req.execute([id])?,
                "q" => del_qry.execute([id])?,
                _ => del_conn.execute([id])?,
            };
            deleted = deleted.saturating_add(u64::try_from(count)?);
        }
    }

    let finding_targets: Vec<String> = match max_deleted_event_ts {
        Some(cutoff_ts) => {
            let mut stmt = tx.prepare(
                "SELECT id FROM findings
                 WHERE (capture_id = '' OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))
                   AND last_seen_ts_ms <= ?1
                 ORDER BY last_seen_ts_ms ASC
                 LIMIT ?2",
            )?;
            let rows =
                stmt.query_map(params![cutoff_ts, limit_i64], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        }
        None => {
            let mut stmt = tx.prepare(
                "SELECT id FROM findings
                 WHERE capture_id = '' OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1)
                 ORDER BY last_seen_ts_ms ASC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit_i64], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        }
    };

    if !finding_targets.is_empty() {
        let mut del_finding = tx.prepare("DELETE FROM findings WHERE id = ?1")?;
        for id in &finding_targets {
            let count = del_finding.execute([id])?;
            deleted = deleted.saturating_add(u64::try_from(count)?);
        }
    }

    tx.commit()?;
    Ok(deleted)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_MAX_AGE_MS;
    use tempfile::tempdir;
    use vein_core::event::{IngestMeta, QueryEvent, TxState};
    use vein_core::redact::{redact_http_event, redact_query_event};

    fn sample_http(
        id: &str,
        capture_id: Option<&str>,
        ts_ms: i64,
        body: Option<String>,
    ) -> HttpEvent {
        HttpEvent {
            id: id.to_owned(),
            capture_id: capture_id.map(ToOwned::to_owned),
            method: "POST".to_owned(),
            path: "/api/orders".to_owned(),
            normalized_route: "/api/orders".to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: ts_ms - 10,
            end_ts_ms: ts_ms,
            duration_ms: 10,
            request_headers: vec![("Authorization".to_owned(), "Bearer top-secret".to_owned())],
            response_headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            request_body: body,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        }
    }

    #[test]
    fn configures_incremental_auto_vacuum_and_wal_mode_on_disk() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vein.db");
        let store = SqliteStore::open(&db_path).unwrap();

        assert_eq!(store.auto_vacuum_mode().unwrap(), 2); // INCREMENTAL
        assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    }

    #[test]
    fn findings_upsert_is_idempotent_for_rolling_buffer_without_null_bug() {
        let store = SqliteStore::open_in_memory().unwrap();
        let f1 = Finding {
            id: "f-1".to_owned(),
            capture_id: None,
            rule_id: "n-plus-one".to_owned(),
            class: RuleClass::Performance,
            route: "/api/orders".to_owned(),
            sql_fingerprint: "SELECT * FROM items WHERE order_id = $1".to_owned(),
            attribution: Some(Attribution::Likely),
            summary: "N+1 detected".to_owned(),
            why: "Repeated query inside loop".to_owned(),
            fix_direction: "Batch with IN clause".to_owned(),
            evidence: serde_json::json!({"count": 7}),
            occurrences: 1,
            first_seen_ts_ms: 1_000,
            last_seen_ts_ms: 1_000,
        };
        let mut f2 = f1.clone();
        f2.id = "f-2".to_owned();
        f2.last_seen_ts_ms = 2_000;

        store.upsert_finding(&f1).unwrap();
        store.upsert_finding(&f2).unwrap();

        let findings = store.list_findings(None).unwrap();
        assert_eq!(
            findings.len(),
            1,
            "rolling-buffer findings must deduplicate"
        );
        assert_eq!(findings[0].capture_id, None);
        assert_eq!(findings[0].occurrences, 2);
        assert_eq!(findings[0].last_seen_ts_ms, 2_000);
    }

    #[test]
    fn pruning_shrinks_live_size_with_incremental_vacuum_and_keeps_pinned_captures() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vein.db");
        let store = SqliteStore::open(&db_path).unwrap();

        store
            .create_capture(&Capture {
                id: "cap-pinned".to_owned(),
                label: "baseline".to_owned(),
                started_ts_ms: 1_000,
                stopped_ts_ms: Some(2_000),
                status: CaptureStatus::Stopped,
                timeout_s: 300,
                pinned: true,
            })
            .unwrap();

        // Insert a pinned event that must survive pruning.
        let pinned_evt = redact_http_event(
            sample_http(
                "req-pinned",
                Some("cap-pinned"),
                1_500,
                Some("{\"ok\":true}".to_owned()),
            ),
            64 * 1024,
        );
        store.insert_request(&pinned_evt).unwrap();

        // Insert 200 large unpinned events to grow the live DB size well past 256 KB.
        let filler = "x".repeat(4_096);
        for i in 0..200_i64 {
            let body = serde_json::json!({ "payload": filler, "idx": i }).to_string();
            let evt = redact_http_event(
                sample_http(&format!("req-{i}"), None, 10_000 + i, Some(body)),
                64 * 1024,
            );
            store.insert_request(&evt).unwrap();
        }

        let before = store.stats().unwrap();
        assert!(
            before.live_bytes > 500 * 1024,
            "expected > 500 KB live bytes before prune, got {}",
            before.live_bytes
        );

        let policy = PruningPolicy {
            max_age_ms: DEFAULT_MAX_AGE_MS,
            max_events: 50_000,
            max_live_bytes: 128 * 1024,
            batch_size: 25,
        };
        let report = store.prune(20_000, &policy).unwrap();
        assert!(report.vacuumed);
        assert!(report.deleted_by_size > 0);
        assert!(
            report.live_bytes_after <= 128 * 1024,
            "expected live bytes <= 128 KB after prune, got {}",
            report.live_bytes_after
        );
        assert!(report.live_bytes_after < report.live_bytes_before);

        // Pinned request must still be intact.
        assert!(store.get_request("req-pinned").unwrap().is_some());

        // Pruning again when only pinned rows exceed a tiny threshold must terminate immediately.
        let tiny_policy = PruningPolicy {
            max_age_ms: 1,
            max_events: 0,
            max_live_bytes: 1,
            batch_size: 10,
        };
        let second = store.prune(999_999_999, &tiny_policy).unwrap();
        assert!(store.get_request("req-pinned").unwrap().is_some());
        assert_eq!(second.deleted_by_size, 0);
    }

    #[test]
    fn pruning_enforces_age_and_event_count_limits() {
        let store = SqliteStore::open_in_memory().unwrap();
        let now_ms = 100_000_000_i64;

        // 2 expired events (> 24h old)
        for i in 0..2_i64 {
            let evt = redact_http_event(
                sample_http(
                    &format!("old-{i}"),
                    None,
                    now_ms - DEFAULT_MAX_AGE_MS - 1_000 - i,
                    None,
                ),
                64 * 1024,
            );
            store.insert_request(&evt).unwrap();
        }
        // 5 recent events
        for i in 0..5_i64 {
            let evt = redact_http_event(
                sample_http(&format!("new-{i}"), None, now_ms - 10_000 + i * 100, None),
                64 * 1024,
            );
            store.insert_request(&evt).unwrap();
        }

        let policy = PruningPolicy {
            max_age_ms: DEFAULT_MAX_AGE_MS,
            max_events: 3,
            max_live_bytes: 200 * 1024 * 1024,
            batch_size: 10,
        };
        let report = store.prune(now_ms, &policy).unwrap();
        assert_eq!(report.deleted_by_age, 2);
        assert_eq!(report.deleted_by_count, 2);
        assert_eq!(store.stats().unwrap().request_count, 3);
        // The 3 newest survive.
        assert!(store.get_request("new-2").unwrap().is_some());
        assert!(store.get_request("new-3").unwrap().is_some());
        assert!(store.get_request("new-4").unwrap().is_some());
        assert!(store.get_request("new-0").unwrap().is_none());
    }

    #[test]
    fn tracks_sql_parse_failure_count_and_redacts_query_params() {
        let store = SqliteStore::open_in_memory().unwrap();
        let query = QueryEvent {
            id: "q-1".to_owned(),
            capture_id: None,
            connection_id: "conn-1".to_owned(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: "SELECT * FROM users WHERE email = $1".to_owned(),
            sql_fingerprint: "fp-1".to_owned(),
            param_count: 1,
            param_types: Some(vec![25]),
            params_redacted: vec!["sensitive@example.com".to_owned()],
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: true,
            start_ts_ms: 100,
            end_ts_ms: 120,
            duration_ms: 20,
            traceparent: None,
            meta: IngestMeta::default(),
        };

        let redacted = redact_query_event(query);
        store.insert_query(&redacted).unwrap();

        let stats = store.stats().unwrap();
        assert_eq!(stats.query_count, 1);
        assert_eq!(stats.sql_parse_failure_count, 1);
    }

    #[test]
    fn planted_secret_never_appears_in_sqlite_file_bytes() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vein.db");
        let store = SqliteStore::open(&db_path).unwrap();

        let planted_bearer = "PLANTED_BEARER_SECRET_9f8e7d6c";
        let planted_pw = "PLANTED_PASSWORD_SECRET_1a2b3c4d";
        let planted_aws = "AKIAIOSFODNN7EXAMPLE";

        let evt = HttpEvent {
            id: "req-secret".to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: "/api/auth".to_owned(),
            normalized_route: "/api/auth".to_owned(),
            query_string: Some(format!("token={planted_bearer}")),
            status: 200,
            start_ts_ms: 100,
            end_ts_ms: 150,
            duration_ms: 50,
            request_headers: vec![(
                "Authorization".to_owned(),
                format!("Bearer {planted_bearer}"),
            )],
            response_headers: vec![("X-Api-Key".to_owned(), planted_aws.to_owned())],
            request_body: Some(format!(
                r#"{{"password":"{planted_pw}","aws":"{planted_aws}"}}"#
            )),
            response_body: Some(format!(r#"{{"secret":"{planted_pw}"}}"#)),
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        };

        let redacted = redact_http_event(evt, 64 * 1024);
        store.insert_request(&redacted).unwrap();
        // Force WAL checkpoint so all bytes are flushed into vein.db too.
        let _ = store.prune(200, &PruningPolicy::default()).unwrap();
        drop(store);

        let db_bytes = std::fs::read(&db_path).unwrap();
        for secret in [planted_bearer, planted_pw, planted_aws] {
            assert!(
                !db_bytes
                    .windows(secret.len())
                    .any(|w| w == secret.as_bytes()),
                "found planted secret `{secret}` in SQLite file bytes!"
            );
        }
    }

    #[test]
    fn delete_oldest_non_pinned_prunes_old_non_pinned_findings_and_preserves_pinned() {
        let store = SqliteStore::open_in_memory().unwrap();

        store
            .create_capture(&Capture {
                id: "cap-pinned".to_owned(),
                label: "pinned".to_owned(),
                started_ts_ms: 100,
                stopped_ts_ms: Some(200),
                status: CaptureStatus::Stopped,
                timeout_s: 300,
                pinned: true,
            })
            .unwrap();

        let mk_finding = |id: &str, capture_id: Option<&str>, route: &str, ts_ms: i64| Finding {
            id: id.to_owned(),
            capture_id: capture_id.map(ToOwned::to_owned),
            rule_id: "mass-write".to_owned(),
            class: RuleClass::Critical,
            route: route.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            attribution: Some(Attribution::Exact),
            summary: "summary".to_owned(),
            why: "why".to_owned(),
            fix_direction: "fix".to_owned(),
            evidence: serde_json::json!({"ok": true}),
            occurrences: 1,
            first_seen_ts_ms: ts_ms,
            last_seen_ts_ms: ts_ms,
        };

        // Pinned finding with the oldest timestamp must survive pruning.
        store
            .upsert_finding(&mk_finding("f-pinned", Some("cap-pinned"), "/pinned", 50))
            .unwrap();
        // Rolling-buffer findings (non-pinned).
        store
            .upsert_finding(&mk_finding("f-old-1", None, "/r1", 100))
            .unwrap();
        store
            .upsert_finding(&mk_finding("f-old-2", None, "/r2", 200))
            .unwrap();
        store
            .upsert_finding(&mk_finding("f-new", None, "/r3", 900))
            .unwrap();
        store
            .upsert_finding(&mk_finding("f-newest", None, "/r4", 1_100))
            .unwrap();

        // Also insert 3 rolling requests so count pruning triggers `delete_oldest_non_pinned`.
        for (id, ts) in [("req-1", 150), ("req-2", 250), ("req-3", 950)] {
            let evt = redact_http_event(sample_http(id, None, ts, None), 64 * 1024);
            store.insert_request(&evt).unwrap();
        }

        let policy = PruningPolicy {
            max_age_ms: DEFAULT_MAX_AGE_MS,
            max_events: 1,
            max_live_bytes: 200 * 1024 * 1024,
            batch_size: 10,
        };
        let report = store.prune(1_200, &policy).unwrap();
        assert!(report.deleted_by_count >= 4);

        // Old rolling findings <= max pruned request ts (250) were pruned; new & pinned survive.
        let rolling = store.list_findings(None).unwrap();
        assert_eq!(rolling.len(), 2);
        assert!(rolling.iter().any(|f| f.id == "f-new"));
        assert!(rolling.iter().any(|f| f.id == "f-newest"));

        let pinned = store.list_findings(Some("cap-pinned")).unwrap();
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].id, "f-pinned");

        // Direct `delete_oldest_non_pinned` call prunes remaining event (req-3) + finding <= 950 (f-new),
        // and a subsequent call with 0 non-pinned events left still prunes `f-newest`.
        let mut conn = store.conn.lock().unwrap();
        let deleted_first = delete_oldest_non_pinned(&mut conn, 1).unwrap();
        assert_eq!(deleted_first, 2); // req-3 (950) + f-new (900)
        let deleted_second = delete_oldest_non_pinned(&mut conn, 1).unwrap();
        assert_eq!(deleted_second, 1); // f-newest (1100) with 0 events remaining
        drop(conn);

        assert!(store.list_findings(None).unwrap().is_empty());
        assert_eq!(store.list_findings(Some("cap-pinned")).unwrap().len(), 1);
    }
}
