//! SQLite helpers for capture lifecycle, filtered findings, request details,
//! capture summaries, and `compare_captures` snapshots.

use crate::settlement::{decode_stored_query, decode_stored_request};
use crate::sqlite::{parse_attribution, parse_rule_class};
use crate::{
    CaptureSummary, FindingsByClass, ROLLING_CAPTURE_SENTINEL, RouteLoadSummary, StoreError,
    StoredRequestDetail,
};
use rusqlite::{Connection, Row, params};
use vein_core::compare::{CaptureSnapshot, CompareRequestSample};
use vein_core::event::{Capture, CaptureStatus, Finding, RuleClass};

const MAX_REQUEST_DETAIL_QUERIES: i64 = 4_096;
const TOP_HEAVIEST_ROUTES_LIMIT: i64 = 5;

pub(crate) fn create_capture(conn: &Connection, capture: &Capture) -> Result<(), StoreError> {
    let timeout_s = i64::try_from(capture.timeout_s)?;
    conn.execute(
        "INSERT INTO captures (id, label, started_ts_ms, stopped_ts_ms, status, timeout_s, pinned)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            capture.id,
            capture.label,
            capture.started_ts_ms,
            capture.stopped_ts_ms,
            capture.status.as_str(),
            timeout_s,
            i64::from(capture.pinned),
        ],
    )?;
    Ok(())
}

pub(crate) fn stop_capture(
    conn: &Connection,
    capture_id: &str,
    stopped_ts_ms: i64,
    status: CaptureStatus,
) -> Result<bool, StoreError> {
    let changed = conn.execute(
        "UPDATE captures
         SET stopped_ts_ms = ?1, status = ?2
         WHERE id = ?3",
        params![stopped_ts_ms, status.as_str(), capture_id],
    )?;
    Ok(changed > 0)
}

pub(crate) fn mark_stale_active_captures_stopped(
    conn: &Connection,
    stopped_ts_ms: i64,
) -> Result<u64, StoreError> {
    let changed = conn.execute(
        "UPDATE captures
         SET stopped_ts_ms = COALESCE(stopped_ts_ms, ?1), status = 'stopped'
         WHERE status = 'active'",
        [stopped_ts_ms],
    )?;
    Ok(u64::try_from(changed)?)
}

pub(crate) fn set_capture_pinned(
    conn: &Connection,
    capture_id: &str,
    pinned: bool,
) -> Result<bool, StoreError> {
    let changed = conn.execute(
        "UPDATE captures SET pinned = ?1 WHERE id = ?2",
        params![i64::from(pinned), capture_id],
    )?;
    Ok(changed > 0)
}

pub(crate) fn get_capture(
    conn: &Connection,
    capture_id: &str,
) -> Result<Option<Capture>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, label, started_ts_ms, stopped_ts_ms, status, timeout_s, pinned
         FROM captures
         WHERE id = ?1",
    )?;
    let mut rows = stmt.query([capture_id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(decode_capture_row(row)?))
}

pub(crate) fn get_active_capture(conn: &Connection) -> Result<Option<Capture>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, label, started_ts_ms, stopped_ts_ms, status, timeout_s, pinned
         FROM captures
         WHERE status = 'active'
         ORDER BY started_ts_ms DESC, id DESC
         LIMIT 1",
    )?;
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(decode_capture_row(row)?))
}

pub(crate) fn list_captures(conn: &Connection, limit: usize) -> Result<Vec<Capture>, StoreError> {
    let limit_i64 = i64::try_from(limit.max(1))?;
    let mut stmt = conn.prepare(
        "SELECT id, label, started_ts_ms, stopped_ts_ms, status, timeout_s, pinned
         FROM captures
         ORDER BY started_ts_ms DESC, id DESC
         LIMIT ?1",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut captures = Vec::new();
    while let Some(row) = rows.next()? {
        captures.push(decode_capture_row(row)?);
    }
    Ok(captures)
}

pub(crate) fn list_findings_filtered(
    conn: &Connection,
    capture_id: Option<&str>,
    min_severity: Option<RuleClass>,
) -> Result<Vec<Finding>, StoreError> {
    let capture_key = capture_id.unwrap_or(ROLLING_CAPTURE_SENTINEL);
    let max_rank: i64 = match min_severity {
        Some(RuleClass::Critical) => 0,
        Some(RuleClass::High) => 1,
        Some(RuleClass::Performance) | None => 2,
    };

    let mut stmt = conn.prepare(
        "SELECT id, capture_id, rule_id, class, route, sql_fingerprint,
                attribution, summary, why, fix_direction, evidence_json,
                occurrences, first_seen_ts_ms, last_seen_ts_ms
         FROM findings
         WHERE capture_id = ?1
           AND (
               CASE class
                   WHEN 'critical' THEN 0
                   WHEN 'high' THEN 1
                   ELSE 2
               END
           ) <= ?2
         ORDER BY
            CASE class
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                ELSE 2
            END ASC,
            last_seen_ts_ms DESC,
            rule_id ASC,
            route ASC,
            sql_fingerprint ASC",
    )?;

    let mut rows = stmt.query(params![capture_key, max_rank])?;
    let mut findings = Vec::new();
    while let Some(row) = rows.next()? {
        let raw_capture: String = row.get(1)?;
        let class_str: String = row.get(3)?;
        let attr_str: Option<String> = row.get(6)?;
        let evidence_str: String = row.get(10)?;
        let occurrences_i64: i64 = row.get(11)?;

        findings.push(Finding {
            id: row.get(0)?,
            capture_id: if raw_capture == ROLLING_CAPTURE_SENTINEL {
                None
            } else {
                Some(raw_capture)
            },
            rule_id: row.get(2)?,
            class: parse_rule_class(&class_str)?,
            route: row.get(4)?,
            sql_fingerprint: row.get(5)?,
            attribution: attr_str.as_deref().map(parse_attribution).transpose()?,
            summary: row.get(7)?,
            why: row.get(8)?,
            fix_direction: row.get(9)?,
            evidence: serde_json::from_str(&evidence_str)?,
            occurrences: u64::try_from(occurrences_i64.max(0))?,
            first_seen_ts_ms: row.get(12)?,
            last_seen_ts_ms: row.get(13)?,
        });
    }
    Ok(findings)
}

pub(crate) fn get_request_detail(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<StoredRequestDetail>, StoreError> {
    let mut req_stmt = conn.prepare(
        "SELECT id, capture_id, method, path, normalized_route, query_string, status,
                start_ts_ms, end_ts_ms, duration_ms,
                request_headers_json, response_headers_json,
                request_body, response_body,
                request_meta_json, response_meta_json, traceparent,
                settled, db_total_ms, query_count, rows_read, rows_written,
                final_tx_state, twin_group_id, twin_role, twin_peer_id, twin_delta_ms
         FROM requests
         WHERE id = ?1",
    )?;
    let mut req_rows = req_stmt.query([request_id])?;
    let Some(req_row) = req_rows.next()? else {
        return Ok(None);
    };
    let stored_req = decode_stored_request(req_row)?;

    let mut stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, request_id, attribution,
                sql_normalized, sql_fingerprint, param_count, param_types_json,
                params_redacted_json, command_tag, rows_affected, tx_state,
                error_message, parse_failed, start_ts_ms, end_ts_ms, duration_ms,
                traceparent, meta_json, settled, attribution_candidates_json
         FROM queries
         WHERE request_id = ?1
         ORDER BY start_ts_ms ASC, id ASC
         LIMIT ?2",
    )?;
    let mut rows = stmt.query(params![request_id, MAX_REQUEST_DETAIL_QUERIES])?;
    let mut queries = Vec::new();
    while let Some(row) = rows.next()? {
        queries.push(decode_stored_query(row)?.event);
    }

    Ok(Some(StoredRequestDetail {
        request: stored_req.event,
        aggregates: stored_req.aggregates,
        twin: stored_req.twin,
        queries,
    }))
}

pub(crate) fn capture_summary(
    conn: &Connection,
    capture_id: &str,
) -> Result<Option<CaptureSummary>, StoreError> {
    let Some(capture) = get_capture(conn, capture_id)? else {
        return Ok(None);
    };

    let request_count_i64: i64 = conn.query_row(
        "SELECT COUNT(*) FROM requests WHERE capture_id = ?1",
        [capture_id],
        |r| r.get(0),
    )?;
    let query_count_i64: i64 = conn.query_row(
        "SELECT COUNT(*) FROM queries WHERE capture_id = ?1",
        [capture_id],
        |r| r.get(0),
    )?;

    let mut findings_by_class = FindingsByClass::default();
    let mut class_stmt =
        conn.prepare("SELECT class, COUNT(*) FROM findings WHERE capture_id = ?1 GROUP BY class")?;
    let mut class_rows = class_stmt.query([capture_id])?;
    while let Some(row) = class_rows.next()? {
        let class_str: String = row.get(0)?;
        let count_i64: i64 = row.get(1)?;
        let count = u64::try_from(count_i64.max(0))?;
        match parse_rule_class(&class_str)? {
            RuleClass::Critical => {
                findings_by_class.critical = findings_by_class.critical.saturating_add(count);
            }
            RuleClass::High => {
                findings_by_class.high = findings_by_class.high.saturating_add(count);
            }
            RuleClass::Performance => {
                findings_by_class.performance = findings_by_class.performance.saturating_add(count);
            }
        }
    }

    let mut top_stmt = conn.prepare(
        "SELECT normalized_route,
                COUNT(*) AS req_cnt,
                COALESCE(SUM(query_count), 0) AS qry_cnt,
                COALESCE(SUM(duration_ms), 0) AS total_dur,
                COALESCE(MAX(duration_ms), 0) AS max_dur
         FROM requests
         WHERE capture_id = ?1
         GROUP BY normalized_route
         ORDER BY qry_cnt DESC, total_dur DESC, normalized_route ASC
         LIMIT ?2",
    )?;
    let mut top_rows = top_stmt.query(params![capture_id, TOP_HEAVIEST_ROUTES_LIMIT])?;
    let mut top_routes = Vec::new();
    while let Some(row) = top_rows.next()? {
        let req_cnt = u64::try_from(row.get::<_, i64>(1)?.max(0))?;
        let qry_cnt = u64::try_from(row.get::<_, i64>(2)?.max(0))?;
        let total_dur = u64::try_from(row.get::<_, i64>(3)?.max(0))?;
        let max_dur = u64::try_from(row.get::<_, i64>(4)?.max(0))?;
        top_routes.push(RouteLoadSummary {
            route: row.get(0)?,
            request_count: req_cnt,
            query_count: qry_cnt,
            avg_queries_per_req: safe_avg(qry_cnt, req_cnt),
            total_duration_ms: total_dur,
            max_duration_ms: max_dur,
        });
    }

    Ok(Some(CaptureSummary {
        capture,
        request_count: u64::try_from(request_count_i64.max(0))?,
        query_count: u64::try_from(query_count_i64.max(0))?,
        findings_by_class,
        top_routes,
    }))
}

pub(crate) fn load_capture_snapshot(
    conn: &Connection,
    capture_id: &str,
) -> Result<Option<CaptureSnapshot>, StoreError> {
    let Some(capture) = get_capture(conn, capture_id)? else {
        return Ok(None);
    };

    let mut stmt = conn.prepare(
        "SELECT normalized_route, duration_ms, query_count, rows_written
         FROM requests
         WHERE capture_id = ?1
         ORDER BY start_ts_ms ASC, id ASC",
    )?;
    let mut rows = stmt.query([capture_id])?;
    let mut requests = Vec::new();
    while let Some(row) = rows.next()? {
        requests.push(CompareRequestSample {
            normalized_route: row.get(0)?,
            duration_ms: u64::try_from(row.get::<_, i64>(1)?.max(0))?,
            query_count: u64::try_from(row.get::<_, i64>(2)?.max(0))?,
            rows_written: u64::try_from(row.get::<_, i64>(3)?.max(0))?,
        });
    }

    let findings = list_findings_filtered(conn, Some(capture_id), None)?;

    Ok(Some(CaptureSnapshot {
        capture_id: capture.id,
        label: capture.label,
        requests,
        findings,
    }))
}

fn decode_capture_row(row: &Row<'_>) -> Result<Capture, StoreError> {
    let status_str: String = row.get(4)?;
    let timeout_i64: i64 = row.get(5)?;
    let pinned_int: i64 = row.get(6)?;
    Ok(Capture {
        id: row.get(0)?,
        label: row.get(1)?,
        started_ts_ms: row.get(2)?,
        stopped_ts_ms: row.get(3)?,
        status: parse_capture_status(&status_str)?,
        timeout_s: u64::try_from(timeout_i64.max(0))?,
        pinned: pinned_int != 0,
    })
}

fn parse_capture_status(raw: &str) -> Result<CaptureStatus, StoreError> {
    match raw {
        "active" => Ok(CaptureStatus::Active),
        "stopped" => Ok(CaptureStatus::Stopped),
        "auto-stopped" => Ok(CaptureStatus::AutoStopped),
        other => Err(StoreError::InvalidEnum {
            column: "status",
            value: other.to_owned(),
        }),
    }
}

fn safe_avg(total: u64, count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    let total_f = u64_to_f64(total);
    let count_f = u64_to_f64(count);
    let rounded = ((total_f / count_f) * 100.0).round() / 100.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn u64_to_f64(val: u64) -> f64 {
    let hi = f64::from(u32::try_from(val >> 32).unwrap_or(0));
    let lo = f64::from(u32::try_from(val & 0xffff_ffff).unwrap_or(0));
    hi * 4_294_967_296.0 + lo
}

#[cfg(test)]
mod tests {
    use crate::{SettledQueryUpdate, SettledRequestUpdate, SqliteStore, Store};
    use serde_json::json;
    use vein_core::event::{
        Attribution, Capture, CaptureStatus, Finding, HttpEvent, IngestMeta, QueryEvent, RuleClass,
        TxState,
    };
    use vein_core::redact::{redact_http_event, redact_query_event};
    use vein_core::view::RequestAggregates;

    #[test]
    fn capture_lifecycle_summary_snapshot_and_filtered_findings_roundtrip() {
        let store = SqliteStore::open_in_memory().unwrap();

        let cap1 = Capture {
            id: "cap-1".to_owned(),
            label: "before".to_owned(),
            started_ts_ms: 1_000,
            stopped_ts_ms: None,
            status: CaptureStatus::Active,
            timeout_s: 300,
            pinned: false,
        };
        store.create_capture(&cap1).unwrap();
        assert_eq!(
            store.get_active_capture().unwrap().map(|c| c.id),
            Some("cap-1".to_owned())
        );

        let req = HttpEvent {
            id: "r1".to_owned(),
            capture_id: Some("cap-1".to_owned()),
            method: "GET".to_owned(),
            path: "/api/orders/1".to_owned(),
            normalized_route: "/api/orders/:id".to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: 1_100,
            end_ts_ms: 1_140,
            duration_ms: 40,
            request_headers: vec![("authorization".to_owned(), "Bearer tok".to_owned())],
            response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            request_body: None,
            response_body: Some(r#"{"ok":true}"#.to_owned()),
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        };
        let qry = QueryEvent {
            id: "q1".to_owned(),
            capture_id: Some("cap-1".to_owned()),
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Likely,
            sql_normalized: "SELECT * FROM orders WHERE id = $1".to_owned(),
            sql_fingerprint: "fp-orders".to_owned(),
            param_count: 1,
            param_types: Some(vec![23]),
            params_redacted: vec!["1".to_owned()],
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 1_110,
            end_ts_ms: 1_120,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        };
        store
            .insert_request(&redact_http_event(req, 64 * 1024))
            .unwrap();
        store.insert_query(&redact_query_event(qry)).unwrap();
        store
            .apply_settlement_updates(
                &[SettledRequestUpdate {
                    request_id: "r1".to_owned(),
                    aggregates: RequestAggregates {
                        http_total_ms: 40,
                        db_total_ms: 10,
                        query_count: 1,
                        rows_read: 1,
                        rows_written: 0,
                        final_tx_state: TxState::Idle,
                    },
                    twin: None,
                }],
                &[SettledQueryUpdate {
                    query_id: "q1".to_owned(),
                    request_id: Some("r1".to_owned()),
                    attribution: Attribution::Likely,
                    candidates: Vec::new(),
                }],
                1_200,
            )
            .unwrap();

        let f_crit = Finding {
            id: "f1".to_owned(),
            capture_id: Some("cap-1".to_owned()),
            rule_id: "mass-write".to_owned(),
            class: RuleClass::Critical,
            route: "/api/orders/:id".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            attribution: Some(Attribution::Likely),
            summary: "crit".to_owned(),
            why: "w".to_owned(),
            fix_direction: "f".to_owned(),
            evidence: json!({}),
            occurrences: 1,
            first_seen_ts_ms: 1_110,
            last_seen_ts_ms: 1_120,
        };
        let mut f_perf = f_crit.clone();
        f_perf.id = "f2".to_owned();
        f_perf.rule_id = "n-plus-one".to_owned();
        f_perf.class = RuleClass::Performance;
        f_perf.sql_fingerprint = "fp2".to_owned();
        store.upsert_findings(&[f_crit, f_perf]).unwrap();

        assert!(
            store
                .stop_capture("cap-1", 2_000, CaptureStatus::AutoStopped)
                .unwrap()
        );
        assert!(store.get_active_capture().unwrap().is_none());
        assert!(store.set_capture_pinned("cap-1", true).unwrap());

        let captures = store.list_captures(10).unwrap();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].status, CaptureStatus::AutoStopped);
        assert!(captures[0].pinned);

        let crit_only = store
            .list_findings_filtered(Some("cap-1"), Some(RuleClass::Critical))
            .unwrap();
        assert_eq!(crit_only.len(), 1);
        assert_eq!(crit_only[0].rule_id, "mass-write");

        let detail = store.get_request_detail("r1").unwrap().unwrap();
        assert_eq!(detail.queries.len(), 1);
        assert_eq!(detail.aggregates.query_count, 1);

        let summary = store.capture_summary("cap-1").unwrap().unwrap();
        assert_eq!(summary.request_count, 1);
        assert_eq!(summary.query_count, 1);
        assert_eq!(summary.findings_by_class.critical, 1);
        assert_eq!(summary.findings_by_class.performance, 1);
        assert_eq!(summary.top_routes.len(), 1);

        let snap = store.load_capture_snapshot("cap-1").unwrap().unwrap();
        assert_eq!(snap.requests.len(), 1);
        assert_eq!(snap.findings.len(), 2);
    }
}
