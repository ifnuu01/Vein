//! Cross-ticket hardening & security regression tests (TKT-VEIN-06b).

use reqwest::header::AUTHORIZATION;
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::sync::watch;
use vein_cli::daemon::{DaemonOptions, DaemonStatusResponse, StartOutcome, start_daemon};
use vein_cli::settlement::{
    RuleEngineObserver, SettlementOptions, spawn_settlement_loop_with_options,
};
use vein_cli::status::{collect_status, format_status};
use vein_core::config::{TenancyConfig, VeinConfig};
use vein_core::correlate::CorrelationConfig;
use vein_core::event::{Attribution, HttpEvent, IngestMeta, QueryEvent};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_core::sql::SqlAnalyzer;
use vein_pg::session::{ParamsHmacKey, PgSession, SessionOutput};
use vein_store::{SqliteStore, Store};

fn len_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or_else(|err| panic!("test frame length overflow ({n}): {err}"))
}

fn len_i16(n: usize) -> i16 {
    i16::try_from(n).unwrap_or_else(|err| panic!("test count overflow ({n}): {err}"))
}

fn encode_tagged(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = len_i32(4 + payload.len());
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn encode_cstr(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn encode_startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608_u32.to_be_bytes());
    for (k, v) in params {
        encode_cstr(&mut payload, k);
        encode_cstr(&mut payload, v);
    }
    payload.push(0);
    let len = len_i32(4 + payload.len());
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&payload);
    buf
}

fn encode_auth_ok() -> Vec<u8> {
    encode_tagged(b'R', &0_i32.to_be_bytes())
}

fn encode_simple_query(sql: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, sql);
    encode_tagged(b'Q', &p)
}

fn encode_parse(stmt: &str, sql: &str, oids: &[u32]) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, stmt);
    encode_cstr(&mut p, sql);
    p.extend_from_slice(&len_i16(oids.len()).to_be_bytes());
    for oid in oids {
        p.extend_from_slice(&oid.to_be_bytes());
    }
    encode_tagged(b'P', &p)
}

fn encode_bind(portal: &str, stmt: &str, params: &[Option<&[u8]>]) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, portal);
    encode_cstr(&mut p, stmt);
    p.extend_from_slice(&0_i16.to_be_bytes()); // text format codes
    p.extend_from_slice(&len_i16(params.len()).to_be_bytes());
    for param in params {
        match param {
            None => p.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                p.extend_from_slice(&len_i32(bytes.len()).to_be_bytes());
                p.extend_from_slice(bytes);
            }
        }
    }
    p.extend_from_slice(&0_i16.to_be_bytes()); // text result formats
    encode_tagged(b'B', &p)
}

fn encode_execute(portal: &str, max_rows: i32) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, portal);
    p.extend_from_slice(&max_rows.to_be_bytes());
    encode_tagged(b'E', &p)
}

fn encode_sync() -> Vec<u8> {
    encode_tagged(b'S', &[])
}

fn encode_command_complete(tag: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, tag);
    encode_tagged(b'C', &p)
}

fn encode_ready_for_query(tx_byte: u8) -> Vec<u8> {
    encode_tagged(b'Z', &[tx_byte])
}

fn extract_queries(outputs: Vec<SessionOutput>) -> Vec<QueryEvent> {
    outputs
        .into_iter()
        .filter_map(|o| match o {
            SessionOutput::Query(q) => Some(*q),
            SessionOutput::ConnectionState(_)
            | SessionOutput::BackendKey { .. }
            | SessionOutput::CancelRequested { .. } => None,
        })
        .collect()
}

#[tokio::test]
async fn pg_session_to_sqlite_to_correlator_to_rule_engine_handles_in_clause_and_sqlcommenter() {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let analyzer = Arc::new(SqlAnalyzer::new());
    let mut session = PgSession::with_hmac_key(
        "conn-e2e-06b",
        Arc::clone(&analyzer),
        ParamsHmacKey::from_bytes([7_u8; 32]),
    );

    let base = 500_000_i64;
    session
        .feed_frontend(
            &encode_startup(&[("user", "app"), ("database", "prod")]),
            base - 10,
        )
        .unwrap();
    let mut be_startup = encode_auth_ok();
    be_startup.extend_from_slice(&encode_ready_for_query(b'I'));
    session.feed_backend(&be_startup, base - 5).unwrap();

    // Two overlapping HTTP requests at the exact same window: only `sqlcommenter` disambiguates `Exact`.
    let req_orders = HttpEvent {
        id: "req-orders".to_owned(),
        capture_id: None,
        method: "POST".to_owned(),
        path: "/api/orders".to_owned(),
        normalized_route: "/api/orders".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: base,
        end_ts_ms: base + 400,
        duration_ms: 400,
        request_headers: vec![("Authorization".to_owned(), "Bearer tok-ok".to_owned())],
        response_headers: Vec::new(),
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };
    let req_other = HttpEvent {
        id: "req-other".to_owned(),
        capture_id: None,
        method: "GET".to_owned(),
        path: "/api/health".to_owned(),
        normalized_route: "/api/health".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: base,
        end_ts_ms: base + 400,
        duration_ms: 400,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };
    store
        .insert_request(&redact_http_event(req_orders, 64 * 1024))
        .unwrap();
    store
        .insert_request(&redact_http_event(req_other, 64 * 1024))
        .unwrap();

    // 1. Extended protocol SELECT with `IN ($1, $2, $3)` -> `in (?+)`, > 5000 rows, missing `company_id`,
    //    and `/*route='/api/orders'*/`.
    let mut fe_select = Vec::new();
    fe_select.extend_from_slice(&encode_parse(
        "s_sel",
        "SELECT id, total FROM orders WHERE id IN ($1, $2, $3) /*route='/api/orders'*/",
        &[23, 23, 23],
    ));
    fe_select.extend_from_slice(&encode_bind(
        "",
        "s_sel",
        &[Some(b"1"), Some(b"2"), Some(b"3")],
    ));
    fe_select.extend_from_slice(&encode_execute("", 0));
    fe_select.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe_select, base + 50).unwrap();

    let mut be_select = Vec::new();
    be_select.extend_from_slice(&encode_tagged(b'1', &[])); // ParseComplete
    be_select.extend_from_slice(&encode_tagged(b'2', &[])); // BindComplete
    be_select.extend_from_slice(&encode_command_complete("SELECT 5001"));
    be_select.extend_from_slice(&encode_ready_for_query(b'I'));
    let q_select = extract_queries(session.feed_backend(&be_select, base + 90).unwrap())
        .into_iter()
        .next()
        .unwrap();

    assert!(!q_select.parse_failed);
    assert!(q_select.sql_normalized.contains("in (?+)"));
    assert!(q_select.meta.sql_facts.is_some());
    assert_eq!(
        q_select.meta.sqlcommenter.as_ref().and_then(|c| c.route()),
        Some("/api/orders")
    );

    // 2. Simple protocol UPDATE with `IN (10, 20, 30)` -> `in (?+)` in autocommit (`I`).
    session
        .feed_frontend(
            &encode_simple_query(
                "UPDATE orders SET status = 'cancelled' WHERE id IN (10, 20, 30) /*route='/api/orders'*/",
            ),
            base + 120,
        )
        .unwrap();
    let mut be_update = Vec::new();
    be_update.extend_from_slice(&encode_command_complete("UPDATE 3"));
    be_update.extend_from_slice(&encode_ready_for_query(b'I'));
    let q_update = extract_queries(session.feed_backend(&be_update, base + 150).unwrap())
        .into_iter()
        .next()
        .unwrap();
    assert!(q_update.sql_normalized.contains("in (?+)"));
    assert!(q_update.meta.sql_facts.is_some());

    // 3. Extended protocol DELETE on second table `invoices` with `IN ($1, $2, $3)` in autocommit (`I`),
    //    which combined with `UPDATE orders` triggers `write-without-tx`.
    let mut fe_delete = Vec::new();
    fe_delete.extend_from_slice(&encode_parse(
        "s_del",
        "DELETE FROM invoices WHERE id IN ($1, $2, $3) /*route='/api/orders'*/",
        &[23, 23, 23],
    ));
    fe_delete.extend_from_slice(&encode_bind(
        "",
        "s_del",
        &[Some(b"4"), Some(b"5"), Some(b"6")],
    ));
    fe_delete.extend_from_slice(&encode_execute("", 0));
    fe_delete.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe_delete, base + 180).unwrap();

    let mut be_delete = Vec::new();
    be_delete.extend_from_slice(&encode_tagged(b'1', &[]));
    be_delete.extend_from_slice(&encode_tagged(b'2', &[]));
    be_delete.extend_from_slice(&encode_command_complete("DELETE 2"));
    be_delete.extend_from_slice(&encode_ready_for_query(b'I'));
    let q_delete = extract_queries(session.feed_backend(&be_delete, base + 220).unwrap())
        .into_iter()
        .next()
        .unwrap();
    assert!(q_delete.sql_normalized.contains("in (?+)"));
    assert!(q_delete.meta.sql_facts.is_some());

    for q in [q_select, q_update, q_delete] {
        store.insert_query(&redact_query_event(q)).unwrap();
    }

    let config = VeinConfig {
        tenancy: TenancyConfig {
            column: Some("company_id".to_owned()),
            tables: vec!["orders".to_owned(), "invoices".to_owned()],
        },
        ..VeinConfig::default()
    };

    let observer = Arc::new(RuleEngineObserver::new(Arc::clone(&store), config.clone()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (handle, join) = spawn_settlement_loop_with_options(
        Arc::clone(&store),
        SettlementOptions {
            correlation: CorrelationConfig::from_vein_config(&config),
            observer: Some(observer),
        },
        shutdown_rx,
    );

    let report = handle.flush().await.unwrap();
    assert_eq!(report.requests_settled, 2);
    assert_eq!(report.queries_settled, 3);

    // Every query must be attributed `Exact` to `req-orders` via persisted `sqlcommenter`.
    let detail = store
        .get_request_detail("req-orders")
        .unwrap()
        .expect("req-orders detail must exist");
    assert_eq!(detail.queries.len(), 3);
    for q in &detail.queries {
        assert_eq!(q.attribution, Attribution::Exact);
        assert_eq!(q.request_id.as_deref(), Some("req-orders"));
    }

    // All three AST-dependent rules must fire on `in (?+)` queries via cached `SqlFacts`.
    let findings = store.list_findings(None).unwrap();
    let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains(&"unbounded-select"),
        "expected unbounded-select in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"tenant-filter-missing"),
        "expected tenant-filter-missing in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"write-without-tx"),
        "expected write-without-tx in {rule_ids:?}"
    );
    for f in &findings {
        if matches!(
            f.rule_id.as_str(),
            "unbounded-select" | "tenant-filter-missing" | "write-without-tx"
        ) {
            assert_eq!(f.route, "/api/orders");
            assert_eq!(f.attribution, Some(Attribution::Exact));
        }
    }

    let _ = shutdown_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn status_api_and_format_status_never_expose_upstream_credentials() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    let pg_secret = "PG_SUPER_SECRET_123";
    let app_secret = "APP_SECRET_PASS_999";
    let app_qs_token = "APP_QS_SECRET_888";
    let pg_qs_token = "PG_QS_TOKEN_777";

    fs::write(
        ws.path().join("vein.yml"),
        format!(
            "upstream:\n  \
             app: http://svc:{app_secret}@127.0.0.1:3000/api?token={app_qs_token}\n  \
             postgres: postgres://veinuser:{pg_secret}%40%3A%2F@db.example.com:5432/prod?token={pg_qs_token}\n  \
             tls: auto\n"
        ),
    )
    .unwrap();

    let opts = DaemonOptions {
        start_dir: ws.path().to_path_buf(),
        global_vein_dir: Some(global_ca.path().to_path_buf()),
        home_dir_override: Some(global_ca.path().to_path_buf()),
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        insecure_upstream: false,
    };

    let StartOutcome::Started { daemon, .. } = start_daemon(opts).await.unwrap() else {
        panic!("expected daemon to start");
    };

    // 1. Live `GET /api/status` must redact all passwords and query-string secrets.
    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://127.0.0.1:{}/api/status",
            daemon.info.ports.ui
        ))
        .header(AUTHORIZATION, format!("Bearer {}", daemon.info.token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body_text = resp.text().await.unwrap();
    for secret in [pg_secret, app_secret, app_qs_token, pg_qs_token] {
        assert!(
            !body_text.contains(secret),
            "GET /api/status leaked `{secret}`: {body_text}"
        );
    }
    let parsed: DaemonStatusResponse = serde_json::from_str(&body_text).unwrap();
    assert_eq!(
        parsed.upstream_postgres.as_deref(),
        Some("postgres://veinuser:[REDACTED]@db.example.com:5432/prod?token=[REDACTED]")
    );
    assert_eq!(
        parsed.upstream_app.as_deref(),
        Some("http://svc:[REDACTED]@127.0.0.1:3000/api?token=[REDACTED]")
    );

    // 2. Live `collect_status` + `format_status` must scrub all secrets.
    let live_snapshot = collect_status(ws.path()).await.unwrap();
    let live_formatted = format_status(&live_snapshot);
    for secret in [pg_secret, app_secret, app_qs_token, pg_qs_token] {
        assert!(
            !live_formatted.contains(secret),
            "live format_status leaked `{secret}`: {live_formatted}"
        );
    }
    assert!(live_formatted.contains("postgres://veinuser:[REDACTED]@db.example.com:5432/prod"));

    daemon.shutdown().await;

    // 3. Offline `collect_status` + `format_status` must also scrub all secrets from `vein.yml`.
    let offline_snapshot = collect_status(ws.path()).await.unwrap();
    let offline_formatted = format_status(&offline_snapshot);
    for secret in [pg_secret, app_secret, app_qs_token, pg_qs_token] {
        assert!(
            !offline_formatted.contains(secret),
            "offline format_status leaked `{secret}`: {offline_formatted}"
        );
    }
    assert!(offline_formatted.contains("postgres://veinuser:[REDACTED]@db.example.com:5432/prod"));
}
