//! Instant offline `vein demo` sandbox with realistic `before` vs `after` captures.

use crate::daemon::{DaemonOptions, RunningDaemon, StartOutcome, start_daemon};
use crate::ui_server::routes::create_flow_from_capture_sync;
use chrono::Utc;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use vein_core::event::{
    Attribution, EventSink, FeOrigin, HttpEvent, IngestMeta, QueryEvent, TxState,
};
use vein_core::sql::SqlAnalyzer;
use vein_store::Store;

const DEMO_CONFIG_YAML: &str = r#"client_facing:
  routes:
    - "/api/portal/**"
    - "/api/orders"
  forbidden_fields:
    - "vendorCost"
    - "internalMargin"
"#;

/// Configuration options for `vein demo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DemoOptions {
    pub no_open: bool,
    pub port: Option<u16>,
}

/// Active in-process demo server owning an isolated temporary workspace.
pub struct RunningDemo {
    pub daemon: RunningDaemon,
    pub temp_dir: TempDir,
    pub before_capture_id: String,
    pub after_capture_id: String,
    pub ui_url: String,
}

/// Starts an offline demo daemon seeded with `before` (buggy) and `after` (fixed) captures.
pub async fn start_demo(options: DemoOptions) -> Result<RunningDemo, String> {
    if let Some(requested_port) = options.port
        && requested_port != 0
    {
        let probe_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, requested_port));
        let listener = TcpListener::bind(probe_addr).await.map_err(|err| {
            format!("cannot bind requested demo UI port 127.0.0.1:{requested_port}: {err}")
        })?;
        drop(listener);
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("vein-demo-")
        .tempdir()
        .map_err(|err| format!("failed to create temporary demo directory: {err}"))?;

    let ws_root = temp_dir.path().join("workspace");
    let global_dir = temp_dir.path().join("global");
    let home_dir = temp_dir.path().join("home");
    std::fs::create_dir_all(&ws_root)
        .map_err(|err| format!("failed to initialize demo workspace: {err}"))?;
    std::fs::write(ws_root.join("vein.yml"), DEMO_CONFIG_YAML)
        .map_err(|err| format!("failed to write demo vein.yml: {err}"))?;

    let outcome = start_daemon(DaemonOptions {
        start_dir: ws_root,
        global_vein_dir: Some(global_dir),
        home_dir_override: Some(home_dir),
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(options.port.unwrap_or(0)),
        insecure_upstream: false,
    })
    .await
    .map_err(|err| format!("failed to start demo daemon: {err}"))?;

    let daemon = match outcome {
        StartOutcome::Started { daemon, .. } => *daemon,
        StartOutcome::AlreadyRunning(_) => {
            return Err("unexpected daemon already running inside fresh demo directory".to_owned());
        }
    };

    if let Some(requested_port) = options.port
        && requested_port != 0
        && daemon.info.ports.ui != requested_port
    {
        daemon.shutdown().await;
        return Err(format!(
            "requested demo UI port 127.0.0.1:{requested_port} is unavailable"
        ));
    }

    let (before_capture_id, after_capture_id) = seed_demo_captures(&daemon).await?;
    let ui_url = format!(
        "http://127.0.0.1:{}/?token={}",
        daemon.info.ports.ui, daemon.info.token
    );

    Ok(RunningDemo {
        daemon,
        temp_dir,
        before_capture_id,
        after_capture_id,
        ui_url,
    })
}

/// Runs `vein demo`, opening the UI URL unless `--no-open` is passed, and cleans up on shutdown.
pub async fn run_demo_command(options: DemoOptions) -> Result<(), String> {
    let demo = start_demo(options).await?;

    println!(
        "Vein Demo ready at {}\n  before capture: {}\n  after capture:  {}\nTemp workspace: {}\nPress Ctrl+C to stop and remove the temporary demo workspace.",
        demo.ui_url,
        demo.before_capture_id,
        demo.after_capture_id,
        demo.temp_dir.path().display()
    );

    if !options.no_open
        && let Err(err) = open_browser_best_effort(&demo.ui_url)
    {
        eprintln!("Note: could not launch browser automatically ({err}). Open the URL above.");
    }

    let RunningDemo {
        daemon,
        temp_dir,
        before_capture_id: _,
        after_capture_id: _,
        ui_url: _,
    } = demo;

    daemon.run_until_signal().await;
    cleanup_temp_dir(temp_dir);
    Ok(())
}

fn cleanup_temp_dir(temp_dir: TempDir) {
    let path = temp_dir.path().to_path_buf();
    if let Err(err) = temp_dir.close() {
        eprintln!(
            "Note: temporary demo workspace `{}` could not be fully removed: {err}",
            path.display()
        );
    }
}

async fn seed_demo_captures(daemon: &RunningDaemon) -> Result<(String, String), String> {
    let analyzer = &daemon.pg_analyzer;
    let now = Utc::now().timestamp_millis();

    // 1. Seed `before` capture with realistic N+1, client-field-leak, leading-wildcard LIKE,
    // unparameterized SQL, and write-without-tx findings.
    let before_start = daemon
        .captures
        .start_capture("before-buggy", 300, &daemon.settlement)
        .await
        .map_err(|err| format!("failed to start before demo capture: {err}"))?;
    let before_id = before_start.capture.id;
    let t0 = now + 50;

    seed_before_events(daemon, analyzer, &before_id, t0).await?;

    let before_summary = daemon
        .captures
        .stop_capture(&daemon.settlement)
        .await
        .map_err(|err| format!("failed to stop before demo capture: {err}"))?;
    let store_before = Arc::clone(&daemon.store);
    let before_id_for_flow = before_id.clone();
    let before_label_for_flow = before_summary.capture.label;
    let _ = tokio::task::spawn_blocking(move || {
        create_flow_from_capture_sync(
            store_before.as_ref(),
            &before_id_for_flow,
            &before_label_for_flow,
        )
    })
    .await
    .map_err(|err| err.to_string())?
    .map_err(|err| err.to_string())?;

    // 2. Seed `after` capture with optimized batched/parameterized/transactional requests.
    let after_start = daemon
        .captures
        .start_capture("after-fixed", 300, &daemon.settlement)
        .await
        .map_err(|err| format!("failed to start after demo capture: {err}"))?;
    let after_id = after_start.capture.id;
    let t1 = now + 2_000;

    seed_after_events(daemon, analyzer, &after_id, t1).await?;

    let after_summary = daemon
        .captures
        .stop_capture(&daemon.settlement)
        .await
        .map_err(|err| format!("failed to stop after demo capture: {err}"))?;
    let store_after = Arc::clone(&daemon.store);
    let after_id_for_flow = after_id.clone();
    let after_label_for_flow = after_summary.capture.label;
    let _ = tokio::task::spawn_blocking(move || {
        create_flow_from_capture_sync(
            store_after.as_ref(),
            &after_id_for_flow,
            &after_label_for_flow,
        )
    })
    .await
    .map_err(|err| err.to_string())?
    .map_err(|err| err.to_string())?;

    Ok((before_id, after_id))
}

async fn seed_before_events(
    daemon: &RunningDaemon,
    analyzer: &SqlAnalyzer,
    capture_id: &str,
    t0: i64,
) -> Result<(), String> {
    let trace_orders = "00-demo0000000000000000000000000001-demo000000000001-01";
    let trace_search = "00-demo0000000000000000000000000002-demo000000000002-01";
    let trace_checkout = "00-demo0000000000000000000000000003-demo000000000003-01";

    let fe_origins = [
        mk_fe_origin(
            "demo-fe-1",
            "demo0000000000000000000000000001",
            capture_id,
            "/orders",
            "click",
            "button#load-orders",
            Some("OrdersTable"),
            t0 - 20,
        ),
        mk_fe_origin(
            "demo-fe-2",
            "demo0000000000000000000000000002",
            capture_id,
            "/users",
            "input",
            "input#user-search",
            Some("UserSearchBox"),
            t0 + 280,
        ),
        mk_fe_origin(
            "demo-fe-3",
            "demo0000000000000000000000000003",
            capture_id,
            "/checkout",
            "submit",
            "form#checkout-form",
            Some("CheckoutSubmit"),
            t0 + 580,
        ),
    ];
    for origin in fe_origins {
        let store = Arc::clone(&daemon.store);
        tokio::task::spawn_blocking(move || store.insert_fe_origin(&origin))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }

    // Route 1: GET /api/orders -> client-field-leak + n-plus-one
    let mut http_orders = mk_demo_http(
        "demo-b-req-orders",
        capture_id,
        "GET",
        "/api/portal/orders",
        "/api/portal/orders",
        200,
        t0,
        t0 + 180,
        Some(trace_orders),
    );
    http_orders.response_meta.json_key_paths = vec![
        "items[].id".to_owned(),
        "items[].total".to_owned(),
        "items[].vendorCost".to_owned(),
        "items[].internalMargin".to_owned(),
    ];
    http_orders.response_meta.body_bytes = 4_096;
    daemon
        .sink
        .record_http(http_orders)
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-b-q-orders-list",
            capture_id,
            "conn-demo-1",
            "SELECT id, customer_id, total FROM orders ORDER BY created_at DESC LIMIT 20",
            0,
            Some("SELECT 6"),
            Some(6),
            TxState::Idle,
            t0 + 10,
            t0 + 25,
        ))
        .await
        .map_err(|e| e.to_string())?;

    for idx in 0..6_i64 {
        let qs = t0 + 30 + idx * 18;
        daemon
            .sink
            .record_query(mk_demo_query(
                analyzer,
                &format!("demo-b-q-cust-{idx}"),
                capture_id,
                "conn-demo-1",
                "SELECT id, name FROM customers WHERE id = $1",
                1,
                Some("SELECT 1"),
                Some(1),
                TxState::Idle,
                qs,
                qs + 10,
            ))
            .await
            .map_err(|e| e.to_string())?;
    }

    // Route 2: GET /api/users/search -> leading-wildcard-like + unparameterized-sql
    let mut http_search = mk_demo_http(
        "demo-b-req-search",
        capture_id,
        "GET",
        "/api/users/search?q=alice",
        "/api/users/search",
        200,
        t0 + 300,
        t0 + 420,
        Some(trace_search),
    );
    http_search.query_string = Some("q=alice".to_owned());
    http_search.response_meta.body_bytes = 1_024;
    daemon
        .sink
        .record_http(http_search)
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-b-q-search",
            capture_id,
            "conn-demo-1",
            "SELECT id, name, email FROM users WHERE email ILIKE '%alice%' LIMIT 25",
            0,
            Some("SELECT 2"),
            Some(2),
            TxState::Idle,
            t0 + 315,
            t0 + 390,
        ))
        .await
        .map_err(|e| e.to_string())?;

    // Route 3: POST /api/checkout -> write-without-tx
    let http_checkout = mk_demo_http(
        "demo-b-req-checkout",
        capture_id,
        "POST",
        "/api/checkout",
        "/api/checkout",
        201,
        t0 + 600,
        t0 + 700,
        Some(trace_checkout),
    );
    daemon
        .sink
        .record_http(http_checkout)
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-b-q-checkout-1",
            capture_id,
            "conn-demo-2",
            "INSERT INTO orders (customer_id, total) VALUES ($1, $2)",
            2,
            Some("INSERT 0 1"),
            Some(1),
            TxState::Idle,
            t0 + 615,
            t0 + 640,
        ))
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-b-q-checkout-2",
            capture_id,
            "conn-demo-2",
            "INSERT INTO order_items (order_id, sku, qty) VALUES ($1, $2, $3)",
            3,
            Some("INSERT 0 1"),
            Some(1),
            TxState::Idle,
            t0 + 650,
            t0 + 680,
        ))
        .await
        .map_err(|e| e.to_string())?;

    Ok(())
}

async fn seed_after_events(
    daemon: &RunningDaemon,
    analyzer: &SqlAnalyzer,
    capture_id: &str,
    t0: i64,
) -> Result<(), String> {
    let trace_orders = "00-demo0000000000000000000000000011-demo000000000011-01";
    let trace_search = "00-demo0000000000000000000000000012-demo000000000012-01";
    let trace_checkout = "00-demo0000000000000000000000000013-demo000000000013-01";

    // Fixed Route 1: Single batched JOIN, no vendorCost / internalMargin leak
    let mut http_orders = mk_demo_http(
        "demo-a-req-orders",
        capture_id,
        "GET",
        "/api/portal/orders",
        "/api/portal/orders",
        200,
        t0,
        t0 + 45,
        Some(trace_orders),
    );
    http_orders.response_meta.json_key_paths = vec![
        "items[].id".to_owned(),
        "items[].total".to_owned(),
        "items[].customerName".to_owned(),
    ];
    http_orders.response_meta.body_bytes = 2_048;
    daemon
        .sink
        .record_http(http_orders)
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-a-q-orders-join",
            capture_id,
            "conn-demo-3",
            "SELECT o.id, o.total, c.name FROM orders o JOIN customers c ON c.id = o.customer_id ORDER BY o.created_at DESC LIMIT 20",
            0,
            Some("SELECT 6"),
            Some(6),
            TxState::Idle,
            t0 + 10,
            t0 + 30,
        ))
        .await
        .map_err(|e| e.to_string())?;

    // Fixed Route 2: Parameterized prefix search
    let mut http_search = mk_demo_http(
        "demo-a-req-search",
        capture_id,
        "GET",
        "/api/users/search?q=alice",
        "/api/users/search",
        200,
        t0 + 150,
        t0 + 190,
        Some(trace_search),
    );
    http_search.query_string = Some("q=alice".to_owned());
    http_search.response_meta.body_bytes = 768;
    daemon
        .sink
        .record_http(http_search)
        .await
        .map_err(|e| e.to_string())?;

    daemon
        .sink
        .record_query(mk_demo_query(
            analyzer,
            "demo-a-q-search",
            capture_id,
            "conn-demo-3",
            "SELECT id, name, email FROM users WHERE email ILIKE $1 LIMIT 25",
            1,
            Some("SELECT 2"),
            Some(2),
            TxState::Idle,
            t0 + 160,
            t0 + 178,
        ))
        .await
        .map_err(|e| e.to_string())?;

    // Fixed Route 3: Transactional checkout (BEGIN -> writes -> COMMIT)
    let http_checkout = mk_demo_http(
        "demo-a-req-checkout",
        capture_id,
        "POST",
        "/api/checkout",
        "/api/checkout",
        201,
        t0 + 300,
        t0 + 380,
        Some(trace_checkout),
    );
    daemon
        .sink
        .record_http(http_checkout)
        .await
        .map_err(|e| e.to_string())?;

    for (qid, sql, params, tag, rows, tx, ts_off) in [
        (
            "demo-a-q-tx-0",
            "BEGIN",
            0,
            Some("BEGIN"),
            None,
            TxState::InTransaction,
            305,
        ),
        (
            "demo-a-q-tx-1",
            "INSERT INTO orders (customer_id, total) VALUES ($1, $2)",
            2,
            Some("INSERT 0 1"),
            Some(1),
            TxState::InTransaction,
            315,
        ),
        (
            "demo-a-q-tx-2",
            "INSERT INTO order_items (order_id, sku, qty) VALUES ($1, $2, $3)",
            3,
            Some("INSERT 0 1"),
            Some(1),
            TxState::InTransaction,
            335,
        ),
        (
            "demo-a-q-tx-3",
            "COMMIT",
            0,
            Some("COMMIT"),
            None,
            TxState::Idle,
            360,
        ),
    ] {
        daemon
            .sink
            .record_query(mk_demo_query(
                analyzer,
                qid,
                capture_id,
                "conn-demo-4",
                sql,
                params,
                tag,
                rows,
                tx,
                t0 + ts_off,
                t0 + ts_off + 10,
            ))
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn mk_fe_origin(
    id: &str,
    trace_id: &str,
    capture_id: &str,
    page: &str,
    action: &str,
    element: &str,
    component: Option<&str>,
    ts_ms: i64,
) -> FeOrigin {
    FeOrigin {
        id: id.to_owned(),
        trace_id: trace_id.to_owned(),
        capture_id: Some(capture_id.to_owned()),
        page: page.to_owned(),
        action: action.to_owned(),
        element: element.to_owned(),
        component: component.map(ToOwned::to_owned),
        call_site: None,
        dom_effect: Some("network_fetch".to_owned()),
        ts_ms,
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_demo_http(
    id: &str,
    capture_id: &str,
    method: &str,
    path: &str,
    normalized_route: &str,
    status: u16,
    start_ts_ms: i64,
    end_ts_ms: i64,
    traceparent: Option<&str>,
) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: Some(capture_id.to_owned()),
        method: method.to_owned(),
        path: path.to_owned(),
        normalized_route: normalized_route.to_owned(),
        query_string: None,
        status,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        request_headers: vec![("authorization".to_owned(), "[REDACTED]".to_owned())],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: traceparent.map(ToOwned::to_owned),
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_demo_query(
    analyzer: &SqlAnalyzer,
    id: &str,
    capture_id: &str,
    connection_id: &str,
    raw_sql: &str,
    param_count: usize,
    command_tag: Option<&str>,
    rows_affected: Option<u64>,
    tx_state: TxState,
    start_ts_ms: i64,
    end_ts_ms: i64,
) -> QueryEvent {
    let analysis = analyzer.analyze(raw_sql);
    let meta = IngestMeta {
        sql_facts: analysis.facts,
        ..IngestMeta::default()
    };
    QueryEvent {
        id: id.to_owned(),
        capture_id: Some(capture_id.to_owned()),
        connection_id: connection_id.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        param_count,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: command_tag.map(ToOwned::to_owned),
        rows_affected,
        tx_state,
        error_message: None,
        parse_failed: analysis.parse_failed,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        traceparent: None,
        meta,
    }
}

fn open_browser_best_effort(url: &str) -> Result<(), String> {
    if cfg!(target_os = "windows") {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    if cfg!(target_os = "macos") {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let _ = Path::new("/usr/bin/xdg-open");
    std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}
