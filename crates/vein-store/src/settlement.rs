//! SQLite query and update helpers supporting the settlement loop and `flush()`.

use crate::sqlite::parse_attribution;
use crate::{
    SettledQueryUpdate, SettledRequestUpdate, SettlementWindowData, StoreError, StoredQuery,
    StoredRequest,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use vein_core::event::{ConnectionStateEvent, HttpEvent, QueryEvent, TxState};
use vein_core::view::{CandidateScore, RequestAggregates, TwinMetadata, TwinRole};

pub(crate) fn latest_unsettled_end_ts(conn: &Connection) -> Result<Option<i64>, StoreError> {
    let req_max: Option<i64> = conn.query_row(
        "SELECT MAX(end_ts_ms) FROM requests WHERE settled = 0",
        [],
        |r| r.get(0),
    )?;
    let qry_max: Option<i64> = conn.query_row(
        "SELECT MAX(end_ts_ms) FROM queries WHERE settled = 0",
        [],
        |r| r.get(0),
    )?;

    Ok(match (req_max, qry_max) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    })
}

pub(crate) fn unsettled_window_bounds(
    conn: &Connection,
    cutoff_ms: i64,
    limit: usize,
) -> Result<Option<(i64, i64)>, StoreError> {
    let limit_i64 = i64::try_from(limit.max(1))?;
    let (req_min, req_max): (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT MIN(start_ts_ms), MAX(end_ts_ms) FROM (
            SELECT start_ts_ms, end_ts_ms
            FROM requests
            WHERE settled = 0 AND end_ts_ms <= ?1
            ORDER BY end_ts_ms ASC, start_ts_ms ASC
            LIMIT ?2
        )",
        params![cutoff_ms, limit_i64],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let (qry_min, qry_max): (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT MIN(start_ts_ms), MAX(end_ts_ms) FROM (
            SELECT start_ts_ms, end_ts_ms
            FROM queries
            WHERE settled = 0 AND end_ts_ms <= ?1
            ORDER BY end_ts_ms ASC, start_ts_ms ASC
            LIMIT ?2
        )",
        params![cutoff_ms, limit_i64],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let min_start = match (req_min, qry_min) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let max_end = match (req_max, qry_max) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    Ok(match (min_start, max_end) {
        (Some(s), Some(e)) => Some((s, e.max(s))),
        _ => None,
    })
}

pub(crate) fn load_settlement_window(
    conn: &Connection,
    start_ts_ms: i64,
    end_ts_ms: i64,
    limit: usize,
) -> Result<SettlementWindowData, StoreError> {
    let limit_i64 = i64::try_from(limit.max(1))?;
    let requests = load_window_requests(conn, start_ts_ms, end_ts_ms, limit_i64)?;
    let queries = load_window_queries(conn, start_ts_ms, end_ts_ms, limit_i64)?;
    let connection_states = load_window_connection_states(conn, start_ts_ms, end_ts_ms, limit_i64)?;

    Ok(SettlementWindowData {
        requests,
        queries,
        connection_states,
    })
}

pub(crate) fn apply_settlement_updates(
    conn: &mut Connection,
    request_updates: &[SettledRequestUpdate],
    query_updates: &[SettledQueryUpdate],
    settled_at_ms: i64,
) -> Result<(), StoreError> {
    if request_updates.is_empty() && query_updates.is_empty() {
        return Ok(());
    }

    let tx = conn.transaction()?;

    {
        let mut req_stmt = tx.prepare(
            "UPDATE requests SET
                db_total_ms = ?1,
                query_count = ?2,
                rows_read = ?3,
                rows_written = ?4,
                final_tx_state = ?5,
                twin_group_id = ?6,
                twin_role = ?7,
                twin_peer_id = ?8,
                twin_delta_ms = ?9,
                settled = 1,
                settled_at_ms = ?10
             WHERE id = ?11",
        )?;

        for upd in request_updates {
            let db_total_ms = i64::try_from(upd.aggregates.db_total_ms)?;
            let query_count = i64::try_from(upd.aggregates.query_count)?;
            let rows_read = i64::try_from(upd.aggregates.rows_read)?;
            let rows_written = i64::try_from(upd.aggregates.rows_written)?;
            let final_tx = upd.aggregates.final_tx_state.as_str();
            let twin_group = upd.twin.as_ref().map(|t| t.group_id.as_str());
            let twin_role = upd.twin.as_ref().map(|t| t.role.as_str());
            let twin_peer = upd.twin.as_ref().map(|t| t.peer_request_id.as_str());
            let twin_delta = upd
                .twin
                .as_ref()
                .map(|t| i64::try_from(t.delta_ms))
                .transpose()?;

            req_stmt.execute(params![
                db_total_ms,
                query_count,
                rows_read,
                rows_written,
                final_tx,
                twin_group,
                twin_role,
                twin_peer,
                twin_delta,
                settled_at_ms,
                upd.request_id,
            ])?;
        }
    }

    {
        let mut qry_stmt = tx.prepare(
            "UPDATE queries SET
                request_id = ?1,
                attribution = ?2,
                attribution_candidates_json = ?3,
                settled = 1
             WHERE id = ?4",
        )?;

        for upd in query_updates {
            let candidates_json = if upd.candidates.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&upd.candidates)?)
            };
            qry_stmt.execute(params![
                upd.request_id,
                upd.attribution.as_str(),
                candidates_json,
                upd.query_id,
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

pub(crate) fn get_request_settlement(
    conn: &Connection,
    id: &str,
) -> Result<Option<(RequestAggregates, Option<TwinMetadata>, bool)>, StoreError> {
    let row = conn
        .query_row(
            "SELECT duration_ms, db_total_ms, query_count, rows_read, rows_written,
                    final_tx_state, twin_group_id, twin_role, twin_peer_id,
                    twin_delta_ms, settled
             FROM requests
             WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()?;

    let Some((
        duration_ms,
        db_total_ms,
        query_count,
        rows_read,
        rows_written,
        final_tx_str,
        twin_group_id,
        twin_role,
        twin_peer_id,
        twin_delta_ms,
        settled_int,
    )) = row
    else {
        return Ok(None);
    };

    let aggregates = RequestAggregates {
        http_total_ms: u64::try_from(duration_ms.max(0))?,
        db_total_ms: u64::try_from(db_total_ms.max(0))?,
        query_count: u64::try_from(query_count.max(0))?,
        rows_read: u64::try_from(rows_read.max(0))?,
        rows_written: u64::try_from(rows_written.max(0))?,
        final_tx_state: parse_tx_state(&final_tx_str)?,
    };

    let twin = build_twin_metadata(twin_group_id, twin_role, twin_peer_id, twin_delta_ms)?;
    Ok(Some((aggregates, twin, settled_int != 0)))
}

fn load_window_requests(
    conn: &Connection,
    start_ts_ms: i64,
    end_ts_ms: i64,
    limit: i64,
) -> Result<Vec<StoredRequest>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, capture_id, method, path, normalized_route, query_string, status,
                start_ts_ms, end_ts_ms, duration_ms,
                request_headers_json, response_headers_json,
                request_body, response_body,
                request_meta_json, response_meta_json, traceparent,
                settled, db_total_ms, query_count, rows_read, rows_written,
                final_tx_state, twin_group_id, twin_role, twin_peer_id, twin_delta_ms
         FROM requests
         WHERE end_ts_ms >= ?1 AND start_ts_ms <= ?2
         ORDER BY start_ts_ms ASC, end_ts_ms ASC, id ASC
         LIMIT ?3",
    )?;

    let mut rows = stmt.query(params![start_ts_ms, end_ts_ms, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_stored_request(row)?);
    }
    Ok(out)
}

pub(crate) fn decode_stored_request(row: &Row<'_>) -> Result<StoredRequest, StoreError> {
    let req_headers_json: String = row.get(10)?;
    let resp_headers_json: String = row.get(11)?;
    let req_meta_json: String = row.get(14)?;
    let resp_meta_json: String = row.get(15)?;
    let status_i64: i64 = row.get(6)?;
    let duration_i64: i64 = row.get(9)?;
    let settled_i64: i64 = row.get(17)?;
    let db_total_i64: i64 = row.get(18)?;
    let query_count_i64: i64 = row.get(19)?;
    let rows_read_i64: i64 = row.get(20)?;
    let rows_written_i64: i64 = row.get(21)?;
    let final_tx_str: String = row.get(22)?;
    let twin_group_id: Option<String> = row.get(23)?;
    let twin_role: Option<String> = row.get(24)?;
    let twin_peer_id: Option<String> = row.get(25)?;
    let twin_delta_ms: Option<i64> = row.get(26)?;

    let duration_ms = u64::try_from(duration_i64.max(0))?;
    let event = HttpEvent {
        id: row.get(0)?,
        capture_id: row.get(1)?,
        method: row.get(2)?,
        path: row.get(3)?,
        normalized_route: row.get(4)?,
        query_string: row.get(5)?,
        status: u16::try_from(status_i64)?,
        start_ts_ms: row.get(7)?,
        end_ts_ms: row.get(8)?,
        duration_ms,
        request_headers: serde_json::from_str(&req_headers_json)?,
        response_headers: serde_json::from_str(&resp_headers_json)?,
        request_body: row.get(12)?,
        response_body: row.get(13)?,
        request_meta: serde_json::from_str(&req_meta_json)?,
        response_meta: serde_json::from_str(&resp_meta_json)?,
        traceparent: row.get(16)?,
    };

    let aggregates = RequestAggregates {
        http_total_ms: duration_ms,
        db_total_ms: u64::try_from(db_total_i64.max(0))?,
        query_count: u64::try_from(query_count_i64.max(0))?,
        rows_read: u64::try_from(rows_read_i64.max(0))?,
        rows_written: u64::try_from(rows_written_i64.max(0))?,
        final_tx_state: parse_tx_state(&final_tx_str)?,
    };

    let twin = build_twin_metadata(twin_group_id, twin_role, twin_peer_id, twin_delta_ms)?;

    Ok(StoredRequest {
        event,
        settled: settled_i64 != 0,
        aggregates,
        twin,
    })
}

fn load_window_queries(
    conn: &Connection,
    start_ts_ms: i64,
    end_ts_ms: i64,
    limit: i64,
) -> Result<Vec<StoredQuery>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, request_id, attribution,
                sql_normalized, sql_fingerprint, param_count, param_types_json,
                params_redacted_json, command_tag, rows_affected, tx_state,
                error_message, parse_failed, start_ts_ms, end_ts_ms, duration_ms,
                traceparent, meta_json, settled, attribution_candidates_json
         FROM queries
         WHERE end_ts_ms >= ?1 AND start_ts_ms <= ?2
         ORDER BY start_ts_ms ASC, end_ts_ms ASC, id ASC
         LIMIT ?3",
    )?;

    let mut rows = stmt.query(params![start_ts_ms, end_ts_ms, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_stored_query(row)?);
    }
    Ok(out)
}

pub(crate) fn decode_stored_query(row: &Row<'_>) -> Result<StoredQuery, StoreError> {
    let attr_str: String = row.get(4)?;
    let param_count_i64: i64 = row.get(7)?;
    let param_types_json: Option<String> = row.get(8)?;
    let params_redacted_json: String = row.get(9)?;
    let rows_affected_i64: Option<i64> = row.get(11)?;
    let tx_str: String = row.get(12)?;
    let parse_failed_i64: i64 = row.get(14)?;
    let duration_i64: i64 = row.get(17)?;
    let meta_json: String = row.get(19)?;
    let settled_i64: i64 = row.get(20)?;
    let candidates_json: Option<String> = row.get(21)?;

    let param_types = param_types_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;
    let rows_affected = rows_affected_i64
        .map(|v| u64::try_from(v.max(0)))
        .transpose()?;
    let candidates: Vec<CandidateScore> = match candidates_json.as_deref() {
        Some(raw) => serde_json::from_str(raw)?,
        None => Vec::new(),
    };

    let event = QueryEvent {
        id: row.get(0)?,
        capture_id: row.get(1)?,
        connection_id: row.get(2)?,
        request_id: row.get(3)?,
        attribution: parse_attribution(&attr_str)?,
        sql_normalized: row.get(5)?,
        sql_fingerprint: row.get(6)?,
        param_count: usize::try_from(param_count_i64.max(0))?,
        param_types,
        params_redacted: serde_json::from_str(&params_redacted_json)?,
        command_tag: row.get(10)?,
        rows_affected,
        tx_state: parse_tx_state(&tx_str)?,
        error_message: row.get(13)?,
        parse_failed: parse_failed_i64 != 0,
        start_ts_ms: row.get(15)?,
        end_ts_ms: row.get(16)?,
        duration_ms: u64::try_from(duration_i64.max(0))?,
        traceparent: row.get(18)?,
        meta: serde_json::from_str(&meta_json)?,
    };

    Ok(StoredQuery {
        event,
        settled: settled_i64 != 0,
        candidates,
    })
}

fn load_window_connection_states(
    conn: &Connection,
    start_ts_ms: i64,
    end_ts_ms: i64,
    limit: i64,
) -> Result<Vec<ConnectionStateEvent>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, tx_state, ts_ms
         FROM connection_states
         WHERE ts_ms >= ?1 AND ts_ms <= ?2
         ORDER BY ts_ms ASC, id ASC
         LIMIT ?3",
    )?;

    let mut rows = stmt.query(params![start_ts_ms, end_ts_ms, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let tx_str: String = row.get(3)?;
        out.push(ConnectionStateEvent {
            id: row.get(0)?,
            capture_id: row.get(1)?,
            connection_id: row.get(2)?,
            tx_state: parse_tx_state(&tx_str)?,
            ts_ms: row.get(4)?,
        });
    }
    Ok(out)
}

fn build_twin_metadata(
    group_id: Option<String>,
    role: Option<String>,
    peer_id: Option<String>,
    delta_ms: Option<i64>,
) -> Result<Option<TwinMetadata>, StoreError> {
    let (Some(group_id), Some(role_str), Some(peer_request_id)) = (group_id, role, peer_id) else {
        return Ok(None);
    };
    let delta = u64::try_from(delta_ms.unwrap_or(0).max(0))?;
    Ok(Some(TwinMetadata {
        group_id,
        role: parse_twin_role(&role_str)?,
        peer_request_id,
        delta_ms: delta,
    }))
}

fn parse_tx_state(raw: &str) -> Result<TxState, StoreError> {
    match raw {
        "idle" => Ok(TxState::Idle),
        "in_transaction" => Ok(TxState::InTransaction),
        "failed" => Ok(TxState::Failed),
        other => Err(StoreError::InvalidEnum {
            column: "tx_state",
            value: other.to_owned(),
        }),
    }
}

fn parse_twin_role(raw: &str) -> Result<TwinRole, StoreError> {
    match raw {
        "primary" => Ok(TwinRole::Primary),
        "secondary" => Ok(TwinRole::Secondary),
        other => Err(StoreError::InvalidEnum {
            column: "twin_role",
            value: other.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use crate::{SettledQueryUpdate, SettledRequestUpdate, SqliteStore, Store};
    use vein_core::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
    use vein_core::redact::{redact_http_event, redact_query_event};
    use vein_core::view::{CandidateScore, RequestAggregates, TwinMetadata, TwinRole};

    #[test]
    fn settlement_roundtrip_updates_aggregates_twins_and_candidates() {
        let store = SqliteStore::open_in_memory().unwrap();
        let req = HttpEvent {
            id: "req-1".to_owned(),
            capture_id: None,
            method: "GET".to_owned(),
            path: "/api/orders".to_owned(),
            normalized_route: "/api/orders".to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: 1_000,
            end_ts_ms: 1_100,
            duration_ms: 100,
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        };
        let qry = QueryEvent {
            id: "qry-1".to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: "select * from orders".to_owned(),
            sql_fingerprint: "fp-1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 5".to_owned()),
            rows_affected: Some(5),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 1_010,
            end_ts_ms: 1_040,
            duration_ms: 30,
            traceparent: None,
            meta: IngestMeta::default(),
        };

        store
            .insert_request(&redact_http_event(req, 64 * 1024))
            .unwrap();
        store.insert_query(&redact_query_event(qry)).unwrap();

        assert_eq!(store.latest_unsettled_end_ts().unwrap(), Some(1_100));
        assert_eq!(
            store.unsettled_window_bounds(1_100, 100).unwrap(),
            Some((1_000, 1_100))
        );

        let aggs = RequestAggregates {
            http_total_ms: 100,
            db_total_ms: 30,
            query_count: 1,
            rows_read: 5,
            rows_written: 0,
            final_tx_state: TxState::Idle,
        };
        let twin = Some(TwinMetadata {
            group_id: "twin-1".to_owned(),
            role: TwinRole::Primary,
            peer_request_id: "req-2".to_owned(),
            delta_ms: 25,
        });
        let cand = CandidateScore {
            request_id: "req-1".to_owned(),
            normalized_route: "/api/orders".to_owned(),
            overlap_ms: 30,
            share_bps: 10_000,
            tightness_bps: 3_000,
        };

        store
            .apply_settlement_updates(
                &[SettledRequestUpdate {
                    request_id: "req-1".to_owned(),
                    aggregates: aggs,
                    twin: twin.clone(),
                }],
                &[SettledQueryUpdate {
                    query_id: "qry-1".to_owned(),
                    request_id: Some("req-1".to_owned()),
                    attribution: Attribution::Likely,
                    candidates: vec![cand.clone()],
                }],
                2_000,
            )
            .unwrap();

        assert_eq!(store.latest_unsettled_end_ts().unwrap(), None);
        assert_eq!(store.unsettled_window_bounds(2_000, 100).unwrap(), None);
        let (got_aggs, got_twin, settled) = store.get_request_settlement("req-1").unwrap().unwrap();
        assert!(settled);
        assert_eq!(got_aggs, aggs);
        assert_eq!(got_twin, twin);

        let loaded = store.load_settlement_window(900, 1_200, 100).unwrap();
        assert_eq!(loaded.queries[0].candidates, vec![cand]);
    }
}
