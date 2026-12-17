//! Rolling-buffer retention pruning, incremental vacuum, and store metrics.

use crate::{PruneReport, PruningPolicy, StoreError, StoreStats};
use rusqlite::{Connection, params};

const MAX_SIZE_PRUNE_ITERATIONS: usize = 1_000;

struct PageMetrics {
    page_count: u64,
    freelist_count: u64,
    page_size: u64,
    live_bytes: u64,
}

pub(super) fn prune_store(
    conn: &mut Connection,
    now_ms: i64,
    policy: &PruningPolicy,
) -> Result<PruneReport, StoreError> {
    let before = query_page_metrics(conn)?;

    let cutoff_ms = now_ms.saturating_sub(policy.max_age_ms);
    let deleted_by_age = delete_older_than(conn, cutoff_ms)?;

    let rolling_after_age = count_non_pinned_events(conn)?;
    let deleted_by_count = if rolling_after_age > policy.max_events {
        let excess = usize::try_from(rolling_after_age - policy.max_events)?;
        delete_oldest_non_pinned(conn, excess)?
    } else {
        0
    };

    let mut deleted_by_size = 0_u64;
    let batch_size = policy.batch_size.max(1);
    for _ in 0..MAX_SIZE_PRUNE_ITERATIONS {
        let metrics = query_page_metrics(conn)?;
        if metrics.live_bytes <= policy.max_live_bytes {
            break;
        }
        let deleted = delete_oldest_non_pinned(conn, batch_size)?;
        if deleted == 0 {
            break;
        }
        deleted_by_size = deleted_by_size.saturating_add(deleted);
    }

    let total_deleted = deleted_by_age
        .saturating_add(deleted_by_count)
        .saturating_add(deleted_by_size);
    let pre_vacuum = query_page_metrics(conn)?;
    let vacuumed = if total_deleted > 0 || pre_vacuum.freelist_count > 0 {
        conn.execute_batch("PRAGMA incremental_vacuum;")?;
        // On file-backed WAL databases this truncates the WAL; on :memory: it is a no-op.
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        true
    } else {
        false
    };

    let after = query_page_metrics(conn)?;

    Ok(PruneReport {
        deleted_by_age,
        deleted_by_count,
        deleted_by_size,
        live_bytes_before: before.live_bytes,
        live_bytes_after: after.live_bytes,
        vacuumed,
    })
}

pub(super) fn compute_stats(conn: &Connection) -> Result<StoreStats, StoreError> {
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
    let d_redis = tx.execute(
        "DELETE FROM redis_events
         WHERE end_ts_ms < ?1
           AND (capture_id IS NULL OR capture_id NOT IN (SELECT id FROM captures WHERE pinned = 1))",
        [cutoff_ms],
    )?;

    tx.commit()?;
    deleted = deleted
        .saturating_add(u64::try_from(d1)?)
        .saturating_add(u64::try_from(d2)?)
        .saturating_add(u64::try_from(d3)?)
        .saturating_add(u64::try_from(d_redis)?);
    Ok(deleted)
}

pub(super) fn delete_oldest_non_pinned(
    conn: &mut Connection,
    limit: usize,
) -> Result<u64, StoreError> {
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
