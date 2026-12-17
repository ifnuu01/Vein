//! SQLite persistence and settlement queries for Redis RESP2/RESP3 telemetry.

use crate::StoreError;
use crate::sqlite::parse_attribution;
use rusqlite::{Connection, Row, params};
use vein_core::event::{Attribution, RedisEvent};

pub(crate) fn insert_redis_event(conn: &Connection, event: &RedisEvent) -> Result<(), StoreError> {
    let payload_bytes = i64::try_from(event.payload_bytes)?;
    let duration_ms = i64::try_from(event.duration_ms)?;
    let is_hit_i: Option<i64> = event.is_hit.map(|h| if h { 1 } else { 0 });

    conn.execute(
        "INSERT OR REPLACE INTO redis_events (
            id, capture_id, connection_id, request_id, attribution,
            command, key_redacted, key_pattern, payload_bytes,
            has_ttl, has_count, is_hit, error_message,
            start_ts_ms, end_ts_ms, duration_ms, settled
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 0)",
        params![
            event.id,
            event.capture_id,
            event.connection_id,
            event.request_id,
            event.attribution.as_str(),
            event.command,
            event.key_redacted,
            event.key_pattern,
            payload_bytes,
            if event.has_ttl { 1_i64 } else { 0_i64 },
            if event.has_count { 1_i64 } else { 0_i64 },
            is_hit_i,
            event.error_message,
            event.start_ts_ms,
            event.end_ts_ms,
            duration_ms,
        ],
    )?;
    Ok(())
}

pub(crate) fn unsettled_redis_bounds(
    conn: &Connection,
    cutoff_ms: i64,
    limit: usize,
) -> Result<Option<(i64, i64)>, StoreError> {
    let limit_i64 = i64::try_from(limit.max(1))?;
    let mut stmt = conn.prepare(
        "SELECT MIN(start_ts_ms), MAX(end_ts_ms) FROM (
            SELECT start_ts_ms, end_ts_ms FROM redis_events
            WHERE settled = 0 AND end_ts_ms <= ?1
            ORDER BY end_ts_ms ASC
            LIMIT ?2
        )",
    )?;
    let bounds = stmt.query_row(params![cutoff_ms, limit_i64], |row| {
        Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?))
    })?;
    Ok(match bounds {
        (Some(min_s), Some(max_e)) => Some((min_s, max_e)),
        _ => None,
    })
}

pub(crate) fn list_redis_events_in_window(
    conn: &Connection,
    start_ts_ms: i64,
    end_ts_ms: i64,
    limit: usize,
) -> Result<Vec<RedisEvent>, StoreError> {
    let limit_i64 = i64::try_from(limit.max(1))?;
    let mut stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, request_id, attribution,
                command, key_redacted, key_pattern, payload_bytes,
                has_ttl, has_count, is_hit, error_message,
                start_ts_ms, end_ts_ms, duration_ms
         FROM redis_events
         WHERE end_ts_ms >= ?1 AND start_ts_ms <= ?2
         ORDER BY start_ts_ms ASC, id ASC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![start_ts_ms, end_ts_ms, limit_i64], decode_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn apply_redis_settlement(
    conn: &mut Connection,
    updates: &[(String, Option<String>, Attribution)],
) -> Result<(), StoreError> {
    if updates.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "UPDATE redis_events
             SET request_id = ?2, attribution = ?3, settled = 1
             WHERE id = ?1",
        )?;
        for (id, request_id, attr) in updates {
            stmt.execute(params![id, request_id, attr.as_str()])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn list_redis_events_for_request(
    conn: &Connection,
    request_id: &str,
) -> Result<Vec<RedisEvent>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, capture_id, connection_id, request_id, attribution,
                command, key_redacted, key_pattern, payload_bytes,
                has_ttl, has_count, is_hit, error_message,
                start_ts_ms, end_ts_ms, duration_ms
         FROM redis_events
         WHERE request_id = ?1
         ORDER BY start_ts_ms ASC, id ASC",
    )?;
    let rows = stmt.query_map([request_id], decode_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn decode_row(row: &Row<'_>) -> rusqlite::Result<RedisEvent> {
    let attr_str: String = row.get(4)?;
    let attribution = parse_attribution(&attr_str).unwrap_or(Attribution::Background);
    let payload_i: i64 = row.get(8)?;
    let has_ttl_i: i64 = row.get(9)?;
    let has_count_i: i64 = row.get(10)?;
    let is_hit_i: Option<i64> = row.get(11)?;
    let duration_i: i64 = row.get(15)?;

    Ok(RedisEvent {
        id: row.get(0)?,
        capture_id: row.get(1)?,
        connection_id: row.get(2)?,
        request_id: row.get(3)?,
        attribution,
        command: row.get(5)?,
        key_redacted: row.get(6)?,
        key_pattern: row.get(7)?,
        payload_bytes: u64::try_from(payload_i.max(0)).unwrap_or(0),
        has_ttl: has_ttl_i != 0,
        has_count: has_count_i != 0,
        is_hit: is_hit_i.map(|v| v != 0),
        error_message: row.get(12)?,
        start_ts_ms: row.get(13)?,
        end_ts_ms: row.get(14)?,
        duration_ms: u64::try_from(duration_i.max(0)).unwrap_or(0),
    })
}
