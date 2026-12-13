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

pub(crate) fn rename_capture(
    conn: &Connection,
    capture_id: &str,
    label: &str,
) -> Result<Option<Capture>, StoreError> {
    let changed = conn.execute(
        "UPDATE captures SET label = ?1 WHERE id = ?2",
        params![label, capture_id],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    get_capture(conn, capture_id)
}

pub(crate) fn delete_capture(conn: &mut Connection, capture_id: &str) -> Result<bool, StoreError> {
    let Some(capture) = get_capture(conn, capture_id)? else {
        return Ok(false);
    };
    if capture.pinned {
        return Err(StoreError::CapturePinned {
            id: capture_id.to_owned(),
        });
    }
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM queries WHERE capture_id = ?1", [capture_id])?;
    tx.execute(
        "DELETE FROM connection_states WHERE capture_id = ?1",
        [capture_id],
    )?;
    tx.execute("DELETE FROM requests WHERE capture_id = ?1", [capture_id])?;
    tx.execute("DELETE FROM findings WHERE capture_id = ?1", [capture_id])?;
    let changed = tx.execute("DELETE FROM captures WHERE id = ?1", [capture_id])?;
    tx.commit()?;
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
        "SELECT id, capture_id, rule_id, class, method, route, sql_fingerprint,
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
            method ASC,
            route ASC,
            sql_fingerprint ASC",
    )?;

    let mut rows = stmt.query(params![capture_key, max_rank])?;
    let mut findings = Vec::new();
    while let Some(row) = rows.next()? {
        findings.push(decode_finding_row(row)?);
    }
    Ok(findings)
}

pub(crate) fn decode_finding_row(row: &Row<'_>) -> Result<Finding, StoreError> {
    let raw_capture: String = row.get(1)?;
    let class_str: String = row.get(3)?;
    let attr_str: Option<String> = row.get(7)?;
    let evidence_str: String = row.get(11)?;
    let occurrences_i64: i64 = row.get(12)?;

    Ok(Finding {
        id: row.get(0)?,
        capture_id: if raw_capture == ROLLING_CAPTURE_SENTINEL {
            None
        } else {
            Some(raw_capture)
        },
        rule_id: row.get(2)?,
        class: parse_rule_class(&class_str)?,
        method: row.get(4)?,
        route: row.get(5)?,
        sql_fingerprint: row.get(6)?,
        attribution: attr_str.as_deref().map(parse_attribution).transpose()?,
        summary: row.get(8)?,
        why: row.get(9)?,
        fix_direction: row.get(10)?,
        evidence: serde_json::from_str(&evidence_str)?,
        occurrences: u64::try_from(occurrences_i64.max(0))?,
        first_seen_ts_ms: row.get(13)?,
        last_seen_ts_ms: row.get(14)?,
    })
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

pub(crate) fn capture_counts(
    conn: &Connection,
    capture_ids: &[String],
) -> Result<std::collections::HashMap<String, crate::CaptureCounts>, StoreError> {
    let mut out: std::collections::HashMap<String, crate::CaptureCounts> =
        std::collections::HashMap::new();
    if capture_ids.is_empty() {
        return Ok(out);
    }
    let placeholders = vec!["?"; capture_ids.len()].join(", ");
    for (table, is_requests) in [("requests", true), ("findings", false)] {
        let sql = format!(
            "SELECT capture_id, COUNT(*) FROM {table}
             WHERE capture_id IN ({placeholders})
             GROUP BY capture_id"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(capture_ids.iter()))?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let count = u64::try_from(row.get::<_, i64>(1)?.max(0))?;
            let entry = out.entry(id).or_default();
            if is_requests {
                entry.request_count = count;
            } else {
                entry.findings_count = count;
            }
        }
    }
    Ok(out)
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
        "SELECT method, normalized_route, duration_ms, db_total_ms, query_count, rows_written
         FROM requests
         WHERE capture_id = ?1
         ORDER BY start_ts_ms ASC, id ASC",
    )?;
    let mut rows = stmt.query([capture_id])?;
    let mut requests = Vec::new();
    while let Some(row) = rows.next()? {
        requests.push(CompareRequestSample {
            method: row.get(0)?,
            normalized_route: row.get(1)?,
            duration_ms: u64::try_from(row.get::<_, i64>(2)?.max(0))?,
            db_total_ms: u64::try_from(row.get::<_, i64>(3)?.max(0))?,
            query_count: u64::try_from(row.get::<_, i64>(4)?.max(0))?,
            rows_written: u64::try_from(row.get::<_, i64>(5)?.max(0))?,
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
mod tests;
