//! Embedded SQLite schema migrations.

use crate::StoreError;
use rusqlite::Connection;

struct Migration {
    version: i64,
    sql: &'static str,
}

const MIGRATIONS: [Migration; 6] = [
    Migration {
        version: 1,
        sql: r#"
CREATE TABLE IF NOT EXISTS captures (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    started_ts_ms INTEGER NOT NULL,
    stopped_ts_ms INTEGER,
    pinned INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    capture_id TEXT,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    normalized_route TEXT NOT NULL,
    query_string TEXT,
    status INTEGER NOT NULL,
    start_ts_ms INTEGER NOT NULL,
    end_ts_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    request_headers_json TEXT NOT NULL,
    response_headers_json TEXT NOT NULL,
    request_body TEXT,
    response_body TEXT,
    request_meta_json TEXT NOT NULL,
    response_meta_json TEXT NOT NULL,
    traceparent TEXT,
    settled INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_requests_end_ts ON requests (end_ts_ms);
CREATE INDEX IF NOT EXISTS idx_requests_capture ON requests (capture_id);
CREATE INDEX IF NOT EXISTS idx_requests_settled ON requests (settled, end_ts_ms);

CREATE TABLE IF NOT EXISTS queries (
    id TEXT PRIMARY KEY,
    capture_id TEXT,
    connection_id TEXT NOT NULL,
    request_id TEXT,
    attribution TEXT NOT NULL,
    sql_normalized TEXT NOT NULL,
    sql_fingerprint TEXT NOT NULL,
    param_count INTEGER NOT NULL,
    param_types_json TEXT,
    params_redacted_json TEXT NOT NULL,
    command_tag TEXT,
    rows_affected INTEGER,
    tx_state TEXT NOT NULL,
    error_message TEXT,
    parse_failed INTEGER NOT NULL DEFAULT 0,
    start_ts_ms INTEGER NOT NULL,
    end_ts_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    traceparent TEXT,
    meta_json TEXT NOT NULL,
    settled INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_queries_end_ts ON queries (end_ts_ms);
CREATE INDEX IF NOT EXISTS idx_queries_capture ON queries (capture_id);
CREATE INDEX IF NOT EXISTS idx_queries_request ON queries (request_id);
CREATE INDEX IF NOT EXISTS idx_queries_parse_failed ON queries (parse_failed);

CREATE TABLE IF NOT EXISTS connection_states (
    id TEXT PRIMARY KEY,
    capture_id TEXT,
    connection_id TEXT NOT NULL,
    tx_state TEXT NOT NULL,
    ts_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conn_states_ts ON connection_states (ts_ms);
CREATE INDEX IF NOT EXISTS idx_conn_states_conn_ts ON connection_states (connection_id, ts_ms);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    capture_id TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL,
    class TEXT NOT NULL,
    route TEXT NOT NULL,
    sql_fingerprint TEXT NOT NULL DEFAULT '',
    attribution TEXT,
    summary TEXT NOT NULL,
    why TEXT NOT NULL,
    fix_direction TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    first_seen_ts_ms INTEGER NOT NULL,
    last_seen_ts_ms INTEGER NOT NULL,
    UNIQUE(capture_id, rule_id, route, sql_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_findings_capture ON findings (capture_id);
CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON findings (last_seen_ts_ms);
"#,
    },
    Migration {
        version: 2,
        sql: r#"
ALTER TABLE requests ADD COLUMN db_total_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN query_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN rows_read INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN rows_written INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN final_tx_state TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE requests ADD COLUMN twin_group_id TEXT;
ALTER TABLE requests ADD COLUMN twin_role TEXT;
ALTER TABLE requests ADD COLUMN twin_peer_id TEXT;
ALTER TABLE requests ADD COLUMN twin_delta_ms INTEGER;
ALTER TABLE requests ADD COLUMN settled_at_ms INTEGER;

ALTER TABLE queries ADD COLUMN attribution_candidates_json TEXT;

CREATE INDEX IF NOT EXISTS idx_queries_settled ON queries (settled, end_ts_ms);
"#,
    },
    Migration {
        version: 3,
        sql: r#"
ALTER TABLE captures ADD COLUMN status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE captures ADD COLUMN timeout_s INTEGER NOT NULL DEFAULT 300;
UPDATE captures SET status = 'stopped' WHERE stopped_ts_ms IS NOT NULL;
"#,
    },
    Migration {
        version: 4,
        sql: r#"
CREATE TABLE findings_v4 (
    id TEXT PRIMARY KEY,
    capture_id TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL,
    class TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT '',
    route TEXT NOT NULL,
    sql_fingerprint TEXT NOT NULL DEFAULT '',
    attribution TEXT,
    summary TEXT NOT NULL,
    why TEXT NOT NULL,
    fix_direction TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    first_seen_ts_ms INTEGER NOT NULL,
    last_seen_ts_ms INTEGER NOT NULL,
    UNIQUE(capture_id, rule_id, method, route, sql_fingerprint)
);

INSERT INTO findings_v4 (
    id, capture_id, rule_id, class, method, route, sql_fingerprint,
    attribution, summary, why, fix_direction, evidence_json,
    occurrences, first_seen_ts_ms, last_seen_ts_ms
)
SELECT
    id,
    capture_id,
    rule_id,
    class,
    COALESCE(
        (
            SELECT r.method
            FROM requests r
            WHERE ((findings.capture_id = '' AND r.capture_id IS NULL) OR r.capture_id = findings.capture_id)
              AND r.normalized_route = findings.route
            ORDER BY r.end_ts_ms DESC
            LIMIT 1
        ),
        ''
    ),
    route,
    sql_fingerprint,
    attribution,
    summary,
    why,
    fix_direction,
    evidence_json,
    occurrences,
    first_seen_ts_ms,
    last_seen_ts_ms
FROM findings;

DROP TABLE findings;
ALTER TABLE findings_v4 RENAME TO findings;

CREATE INDEX IF NOT EXISTS idx_findings_capture ON findings (capture_id);
CREATE INDEX IF NOT EXISTS idx_findings_last_seen ON findings (last_seen_ts_ms);
CREATE INDEX IF NOT EXISTS idx_findings_ep ON findings (capture_id, method, route);

CREATE TABLE IF NOT EXISTS feature_flows (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    capture_id TEXT,
    steps_json TEXT NOT NULL,
    layout_json TEXT,
    created_ts_ms INTEGER NOT NULL,
    updated_ts_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feature_flows_updated ON feature_flows (updated_ts_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_requests_capture_end_id ON requests (capture_id, end_ts_ms DESC, id DESC);
"#,
    },
    Migration {
        version: 5,
        sql: r#"
CREATE TABLE IF NOT EXISTS fe_origins (
    id TEXT PRIMARY KEY,
    trace_id TEXT NOT NULL,
    capture_id TEXT,
    page TEXT NOT NULL,
    action TEXT NOT NULL,
    element TEXT NOT NULL,
    component TEXT,
    call_site TEXT,
    dom_effect TEXT,
    ts_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fe_origins_capture_ts ON fe_origins (capture_id, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_fe_origins_trace ON fe_origins (trace_id);
"#,
    },
    Migration {
        version: 6,
        sql: r#"
CREATE TABLE IF NOT EXISTS redis_events (
    id TEXT PRIMARY KEY,
    capture_id TEXT,
    connection_id TEXT NOT NULL,
    request_id TEXT,
    attribution TEXT NOT NULL,
    command TEXT NOT NULL,
    key_redacted TEXT,
    key_pattern TEXT,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    has_ttl INTEGER NOT NULL DEFAULT 0,
    has_count INTEGER NOT NULL DEFAULT 0,
    is_hit INTEGER,
    error_message TEXT,
    start_ts_ms INTEGER NOT NULL,
    end_ts_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    settled INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_redis_end_ts ON redis_events (end_ts_ms);
CREATE INDEX IF NOT EXISTS idx_redis_capture ON redis_events (capture_id);
CREATE INDEX IF NOT EXISTS idx_redis_request ON redis_events (request_id);
CREATE INDEX IF NOT EXISTS idx_redis_settled ON redis_events (settled, end_ts_ms);
"#,
    },
];

/// Configures required PRAGMAs (`auto_vacuum = INCREMENTAL` BEFORE any table
/// creation, and `journal_mode = WAL`) and applies pending schema migrations.
pub(crate) fn initialize(conn: &mut Connection) -> Result<(), StoreError> {
    // CRITICAL: auto_vacuum = INCREMENTAL must be configured before creating
    // the first table so SQLite enables incremental vacuuming on page 1.
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;\n\
         PRAGMA journal_mode = WAL;\n\
         PRAGMA foreign_keys = ON;\n\
         PRAGMA synchronous = NORMAL;\n\
         PRAGMA busy_timeout = 5000;",
    )?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY
         );",
    )?;

    let current_version: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;

    for migration in MIGRATIONS {
        if migration.version > current_version {
            let tx = conn.transaction()?;
            tx.execute_batch(migration.sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version) VALUES (?1)",
                [migration.version],
            )?;
            tx.commit()?;
        }
    }

    Ok(())
}
