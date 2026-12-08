//! Embedded SQLite schema migrations.

use crate::StoreError;
use rusqlite::Connection;

struct Migration {
    version: i64,
    sql: &'static str,
}

const MIGRATIONS: [Migration; 3] = [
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
