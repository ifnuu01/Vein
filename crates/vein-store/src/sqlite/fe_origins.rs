//! SQLite persistence helpers for `fe_origins` recorded by the Vein Browser Bridge.

use crate::StoreError;
use rusqlite::{Connection, Row, params, params_from_iter, types::Value};
use vein_core::event::FeOrigin;

const MAX_FE_ORIGINS_LIMIT: usize = 500;

pub(crate) fn insert_fe_origin(conn: &Connection, origin: &FeOrigin) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO fe_origins (
            id, trace_id, capture_id, page, action, element,
            component, call_site, dom_effect, ts_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            origin.id,
            origin.trace_id,
            origin.capture_id,
            origin.page,
            origin.action,
            origin.element,
            origin.component,
            origin.call_site,
            origin.dom_effect,
            origin.ts_ms,
        ],
    )?;
    Ok(())
}

pub(crate) fn list_fe_origins(
    conn: &Connection,
    capture_id: Option<&str>,
    trace_id: Option<&str>,
    limit: usize,
) -> Result<Vec<FeOrigin>, StoreError> {
    let mut clauses = Vec::new();
    let mut params: Vec<Value> = Vec::new();

    if let Some(cid) = capture_id.map(str::trim).filter(|s| !s.is_empty()) {
        params.push(Value::Text(cid.to_owned()));
        clauses.push(format!("capture_id = ?{}", params.len()));
    }
    if let Some(tid) = trace_id.map(str::trim).filter(|s| !s.is_empty()) {
        params.push(Value::Text(tid.to_owned()));
        clauses.push(format!("trace_id = ?{}", params.len()));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let clamped_limit = i64::try_from(limit.clamp(1, MAX_FE_ORIGINS_LIMIT))?;
    params.push(Value::Integer(clamped_limit));
    let limit_idx = params.len();

    let sql = format!(
        "SELECT id, trace_id, capture_id, page, action, element,
                component, call_site, dom_effect, ts_ms
         FROM fe_origins
         {where_sql}
         ORDER BY ts_ms DESC, id DESC
         LIMIT ?{limit_idx}"
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params.iter()))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_fe_origin_row(row)?);
    }
    Ok(out)
}

fn decode_fe_origin_row(row: &Row<'_>) -> Result<FeOrigin, StoreError> {
    Ok(FeOrigin {
        id: row.get(0)?,
        trace_id: row.get(1)?,
        capture_id: row.get(2)?,
        page: row.get(3)?,
        action: row.get(4)?,
        element: row.get(5)?,
        component: row.get(6)?,
        call_site: row.get(7)?,
        dom_effect: row.get(8)?,
        ts_ms: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SqliteStore, Store};

    fn mk_origin(id: &str, trace_id: &str, capture_id: Option<&str>, ts_ms: i64) -> FeOrigin {
        FeOrigin {
            id: id.to_owned(),
            trace_id: trace_id.to_owned(),
            capture_id: capture_id.map(ToOwned::to_owned),
            page: "/orders".to_owned(),
            action: "click".to_owned(),
            element: "button Submit".to_owned(),
            component: Some("CheckoutBtn".to_owned()),
            call_site: Some("src/Checkout.tsx:12".to_owned()),
            dom_effect: Some("+1 node".to_owned()),
            ts_ms,
        }
    }

    #[test]
    fn fe_origins_roundtrip_and_filters() {
        let store = SqliteStore::open_in_memory().unwrap();
        let o1 = mk_origin("fe-1", "trace-a", Some("cap-1"), 1_000);
        let o2 = mk_origin("fe-2", "trace-b", Some("cap-1"), 2_000);
        let o3 = mk_origin("fe-3", "trace-a", Some("cap-2"), 3_000);

        store.insert_fe_origin(&o1).unwrap();
        store.insert_fe_origin(&o2).unwrap();
        store.insert_fe_origin(&o3).unwrap();

        let all = store.list_fe_origins(None, None, 10).unwrap();
        assert_eq!(all, vec![o3.clone(), o2.clone(), o1.clone()]);

        let cap1 = store.list_fe_origins(Some("cap-1"), None, 10).unwrap();
        assert_eq!(cap1, vec![o2, o1.clone()]);

        let trace_a = store.list_fe_origins(None, Some("trace-a"), 10).unwrap();
        assert_eq!(trace_a, vec![o3, o1.clone()]);

        let both = store
            .list_fe_origins(Some("cap-1"), Some("trace-a"), 10)
            .unwrap();
        assert_eq!(both, vec![o1]);

        let limited = store.list_fe_origins(None, None, 2).unwrap();
        assert_eq!(limited.len(), 2);
    }

    #[test]
    fn migration_v4_to_v5_creates_fe_origins_table_and_indexes() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY);
             INSERT INTO schema_migrations (version) VALUES (1), (2), (3), (4);
             CREATE TABLE captures (id TEXT PRIMARY KEY, label TEXT NOT NULL, started_ts_ms INTEGER NOT NULL, stopped_ts_ms INTEGER, status TEXT NOT NULL DEFAULT 'active', timeout_s INTEGER NOT NULL DEFAULT 300, pinned INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE requests (id TEXT PRIMARY KEY, capture_id TEXT, method TEXT NOT NULL, path TEXT NOT NULL, normalized_route TEXT NOT NULL, query_string TEXT, status INTEGER NOT NULL, start_ts_ms INTEGER NOT NULL, end_ts_ms INTEGER NOT NULL, duration_ms INTEGER NOT NULL, request_headers_json TEXT NOT NULL, response_headers_json TEXT NOT NULL, request_body TEXT, response_body TEXT, request_meta_json TEXT NOT NULL, response_meta_json TEXT NOT NULL, traceparent TEXT, settled INTEGER NOT NULL DEFAULT 0, db_total_ms INTEGER NOT NULL DEFAULT 0, query_count INTEGER NOT NULL DEFAULT 0, rows_read INTEGER NOT NULL DEFAULT 0, rows_written INTEGER NOT NULL DEFAULT 0, final_tx_state TEXT NOT NULL DEFAULT 'idle', twin_group_id TEXT, twin_role TEXT, twin_peer_id TEXT, twin_delta_ms INTEGER, settled_at_ms INTEGER);
             CREATE TABLE queries (id TEXT PRIMARY KEY, capture_id TEXT, connection_id TEXT NOT NULL, request_id TEXT, attribution TEXT NOT NULL, sql_normalized TEXT NOT NULL, sql_fingerprint TEXT NOT NULL, param_count INTEGER NOT NULL, param_types_json TEXT, params_redacted_json TEXT NOT NULL, command_tag TEXT, rows_affected INTEGER, tx_state TEXT NOT NULL, error_message TEXT, parse_failed INTEGER NOT NULL DEFAULT 0, start_ts_ms INTEGER NOT NULL, end_ts_ms INTEGER NOT NULL, duration_ms INTEGER NOT NULL, traceparent TEXT, meta_json TEXT NOT NULL, settled INTEGER NOT NULL DEFAULT 0, attribution_candidates_json TEXT);
             CREATE TABLE findings (id TEXT PRIMARY KEY, capture_id TEXT NOT NULL DEFAULT '', rule_id TEXT NOT NULL, class TEXT NOT NULL, method TEXT NOT NULL DEFAULT '', route TEXT NOT NULL, sql_fingerprint TEXT NOT NULL DEFAULT '', attribution TEXT, summary TEXT NOT NULL, why TEXT NOT NULL, fix_direction TEXT NOT NULL, evidence_json TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1, first_seen_ts_ms INTEGER NOT NULL, last_seen_ts_ms INTEGER NOT NULL, UNIQUE(capture_id, rule_id, method, route, sql_fingerprint));
             CREATE TABLE feature_flows (id TEXT PRIMARY KEY, title TEXT NOT NULL, capture_id TEXT, steps_json TEXT NOT NULL, layout_json TEXT, created_ts_ms INTEGER NOT NULL, updated_ts_ms INTEGER NOT NULL);"
        ).unwrap();

        crate::migrations::initialize(&mut conn).unwrap();

        let version: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(version, 6);

        let origin = mk_origin("fe-mig", "trace-mig", Some("cap-mig"), 4_200);
        insert_fe_origin(&conn, &origin).unwrap();
        let rows = list_fe_origins(&conn, Some("cap-mig"), None, 10).unwrap();
        assert_eq!(rows, vec![origin]);
    }
}
