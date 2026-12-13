//! Bounded SQLite loader for OTLP capture trace export.

use crate::captures::{get_capture, list_findings_filtered};
use crate::settlement::{decode_stored_query, decode_stored_request};
use crate::{CaptureTraceData, StoreError};
use rusqlite::{Connection, params};

const MAX_EXPORT_REQUESTS: i64 = 50_000;
const MAX_EXPORT_QUERIES: i64 = 100_000;

pub(crate) fn load_capture_trace_data(
    conn: &Connection,
    capture_id: &str,
) -> Result<Option<CaptureTraceData>, StoreError> {
    let Some(capture) = get_capture(conn, capture_id)? else {
        return Ok(None);
    };

    let mut req_stmt = conn.prepare(
        "SELECT id, capture_id, method, path, normalized_route, query_string, status,
                start_ts_ms, end_ts_ms, duration_ms,
                request_headers_json, response_headers_json,
                request_body, response_body,
                request_meta_json, response_meta_json, traceparent,
                settled, db_total_ms, query_count, rows_read, rows_written,
                final_tx_state, twin_group_id, twin_role, twin_peer_id, twin_delta_ms
         FROM requests
         WHERE capture_id = ?1
         ORDER BY start_ts_ms ASC, id ASC
         LIMIT ?2",
    )?;
    let mut req_rows = req_stmt.query(params![capture_id, MAX_EXPORT_REQUESTS])?;
    let mut requests = Vec::new();
    while let Some(row) = req_rows.next()? {
        requests.push(decode_stored_request(row)?.event);
    }

    let mut qry_stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, request_id, attribution,
                sql_normalized, sql_fingerprint, param_count, param_types_json,
                params_redacted_json, command_tag, rows_affected, tx_state,
                error_message, parse_failed, start_ts_ms, end_ts_ms, duration_ms,
                traceparent, meta_json, settled, attribution_candidates_json
         FROM queries
         WHERE capture_id = ?1
         ORDER BY start_ts_ms ASC, id ASC
         LIMIT ?2",
    )?;
    let mut qry_rows = qry_stmt.query(params![capture_id, MAX_EXPORT_QUERIES])?;
    let mut queries = Vec::new();
    while let Some(row) = qry_rows.next()? {
        queries.push(decode_stored_query(row)?.event);
    }

    let findings = list_findings_filtered(conn, Some(capture_id), None)?;

    Ok(Some(CaptureTraceData {
        capture,
        requests,
        queries,
        findings,
    }))
}
