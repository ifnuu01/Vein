//! Real-daemon seed for the Svelte UI (TKT-VEIN-07b-1).
//!
//! Starts an isolated daemon, records a deterministic `before-fix` / `after-fix` scenario through
//! the real ingest sink (correlator, rule engine and settlement all run), then:
//! - `--dump <dir>`: writes every JSON response the UI consumes, so `ui/` contract tests compare
//!   TypeScript types with what the daemon actually serves (not with a hand-written fixture);
//! - `--hold`: prints `{"ui_port":..,"token":..}` on one stdout line and keeps serving until killed
//!   (Playwright end-to-end runs use this). While holding, a capture started with a label that
//!   begins with `e2e-live` gets the live scenario of `ui_seed/live.rs` recorded into it.
//!
//! Usage: `cargo run -p vein-cli --example ui_seed -- [--dump ui/tests/fixtures/live] [--hold]`

use chrono::Utc;
use reqwest::Client;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vein_cli::daemon::{DaemonOptions, RunningDaemon, StartOutcome, start_daemon};
use vein_core::event::{
    Attribution, EventSink, FieldSize, HttpEvent, IngestMeta, QueryEvent, TxState,
};
use vein_core::sql::extract_sql_facts;

#[path = "ui_seed/live.rs"]
mod live;

const XSS_ROUTE: &str = "/api/search/<script>alert(1)</script>";

struct Ctx {
    client: Client,
    base: String,
    auth: String,
}

impl Ctx {
    async fn get(&self, path: &str) -> Value {
        let resp = self
            .client
            .get(format!("{}{path}", self.base))
            .header("Authorization", &self.auth)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"));
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|e| panic!("GET {path} json: {e}"));
        assert!(status.is_success(), "GET {path} -> {status}: {body}");
        body
    }

    async fn get_text(&self, path: &str) -> String {
        self.client
            .get(format!("{}{path}", self.base))
            .header("Authorization", &self.auth)
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"))
            .text()
            .await
            .unwrap_or_else(|e| panic!("GET {path} text: {e}"))
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let resp = self
            .client
            .post(format!("{}{path}", self.base))
            .header("Authorization", &self.auth)
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST {path}: {e}"));
        let status = resp.status();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "POST {path} -> {status}: {val}");
        val
    }

    async fn patch(&self, path: &str, body: Value) -> Value {
        self.client
            .patch(format!("{}{path}", self.base))
            .header("Authorization", &self.auth)
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("PATCH {path}: {e}"))
            .json()
            .await
            .unwrap_or(Value::Null)
    }
}

fn body_meta(body: &str, keys: &[&str], sizes: &[(&str, usize)]) -> IngestMeta {
    IngestMeta {
        json_key_paths: keys.iter().map(|k| (*k).to_owned()).collect(),
        field_sizes: sizes
            .iter()
            .map(|(p, b)| FieldSize {
                path: (*p).to_owned(),
                bytes: *b,
            })
            .collect(),
        body_bytes: body.len() as u64,
        ..IngestMeta::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn http(
    id: &str,
    method: &str,
    route: &str,
    status: u16,
    start: i64,
    dur: i64,
    traceparent: Option<&str>,
    body: &str,
) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: method.to_owned(),
        path: route.replace("{id}", "42"),
        normalized_route: route.to_owned(),
        query_string: None,
        status,
        start_ts_ms: start,
        end_ts_ms: start + dur,
        duration_ms: dur as u64,
        request_headers: vec![
            ("accept".to_owned(), "application/json".to_owned()),
            (
                "authorization".to_owned(),
                "Bearer secret-token-123".to_owned(),
            ),
            (
                "x-tenant-id".to_owned(),
                "\"><img src=x onerror=alert(1)>".to_owned(),
            ),
        ],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        request_body: None,
        response_body: Some(body.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: body_meta(
            body,
            &["items", "items[].id", "items[].name", "items[].price"],
            &[
                ("items", body.len().saturating_sub(12)),
                ("items[].name", 18),
            ],
        ),
        traceparent: traceparent.map(ToOwned::to_owned),
    }
}

#[allow(clippy::too_many_arguments)]
fn query(
    id: &str,
    conn: &str,
    sql: &str,
    start: i64,
    dur: i64,
    rows: u64,
    traceparent: Option<&str>,
) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: conn.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: sql.to_owned(),
        param_count: sql.matches('$').count(),
        param_types: None,
        params_redacted: vec!["[REDACTED]".to_owned(); sql.matches('$').count()],
        command_tag: Some(
            sql.split_whitespace()
                .next()
                .unwrap_or("SELECT")
                .to_uppercase(),
        ),
        rows_affected: Some(rows),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: start,
        end_ts_ms: start + dur,
        duration_ms: dur as u64,
        traceparent: traceparent.map(ToOwned::to_owned),
        meta: IngestMeta {
            sql_facts: extract_sql_facts(sql),
            ..IngestMeta::default()
        },
    }
}

fn tp(n: u8) -> String {
    format!("00-{:032x}-{:016x}-01", u128::from(n) + 1, u64::from(n) + 1)
}

/// Records one capture window. `fixed` = the after-fix variant of the app.
async fn record_scenario(d: &RunningDaemon, prefix: &str, fixed: bool) -> i64 {
    let sink = &d.sink;
    let t = Utc::now().timestamp_millis() + 50;
    let products_body = r#"{"items":[{"id":1,"name":"Kopi","price":12000}]}"#;

    // 1. GET /api/products: N+1 (6x identical SELECT) before; one batched SELECT after. Exact via traceparent.
    let tp1 = tp(if fixed { 11 } else { 1 });
    sink.record_http(http(
        &format!("{prefix}_products"),
        "GET",
        "/api/products",
        200,
        t,
        120,
        Some(&tp1),
        products_body,
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    if fixed {
        sink.record_query(query(
            &format!("{prefix}_q_products"),
            "c1",
            "SELECT id, name, price FROM products WHERE id = ANY($1)",
            t + 10,
            4,
            6,
            Some(&tp1),
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    } else {
        for i in 0..6 {
            sink.record_query(query(
                &format!("{prefix}_q_products_{i}"),
                "c1",
                "SELECT id, name, price FROM products WHERE id = $1",
                t + 10 + i * 8,
                3,
                1,
                Some(&tp1),
            ))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        }
    }

    // 2. POST /api/orders: UPDATE without WHERE (mass-write, Critical) before; guarded after.
    let t2 = t + 1_500;
    let tp2 = tp(if fixed { 12 } else { 2 });
    sink.record_http(http(
        &format!("{prefix}_orders"),
        "POST",
        "/api/orders",
        201,
        t2,
        80,
        Some(&tp2),
        r#"{"id":42,"status":"created"}"#,
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let sql_orders = if fixed {
        "UPDATE inventory SET reserved_qty = reserved_qty + $1 WHERE product_id = $2"
    } else {
        "UPDATE inventory SET reserved_qty = $1"
    };
    sink.record_query(query(
        &format!("{prefix}_q_orders"),
        "c2",
        sql_orders,
        t2 + 10,
        9,
        if fixed { 1 } else { 1_800 },
        Some(&tp2),
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    // 3. Ambiguous: two overlapping requests on different routes share one untagged query.
    let t3 = t + 3_000;
    for (rid, route) in [("invoices", "/api/invoices"), ("me", "/api/me")] {
        sink.record_http(http(
            &format!("{prefix}_{rid}"),
            "GET",
            route,
            200,
            t3,
            90,
            None,
            r#"{"ok":true}"#,
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    }
    sink.record_query(query(
        &format!("{prefix}_q_ambiguous"),
        "c3",
        "SELECT id, total FROM invoices WHERE customer_id = $1 LIMIT 50",
        t3 + 20,
        6,
        3,
        None,
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    // 4. Before only: slow export (slow-db, Performance). Not exercised in the after capture.
    if !fixed {
        let t4 = t + 4_500;
        let tp4 = tp(4);
        sink.record_http(http(
            &format!("{prefix}_export"),
            "GET",
            "/api/reports/export",
            200,
            t4,
            420,
            Some(&tp4),
            r#"{"rows":[]}"#,
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        sink.record_query(query(
            &format!("{prefix}_q_export"),
            "c4",
            "SELECT * FROM orders WHERE created_at > $1 LIMIT 1000",
            t4 + 20,
            350,
            900,
            Some(&tp4),
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    }

    // 5. After only: new route with a fresh regression (unbounded DELETE).
    if fixed {
        let t5 = t + 4_500;
        let tp5 = tp(15);
        sink.record_http(http(
            &format!("{prefix}_cart"),
            "DELETE",
            "/api/cart",
            204,
            t5,
            60,
            Some(&tp5),
            "",
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        sink.record_query(query(
            &format!("{prefix}_q_cart"),
            "c5",
            "DELETE FROM cart_items",
            t5 + 10,
            7,
            320,
            Some(&tp5),
        ))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    }

    // 6. Hostile route text (XSS fixture): must render as inert text in the UI.
    let t6 = t + 6_000;
    let tp6 = tp(if fixed { 16 } else { 6 });
    sink.record_http(http(
        &format!("{prefix}_xss"),
        "GET",
        XSS_ROUTE,
        200,
        t6,
        40,
        Some(&tp6),
        r#"{"q":"<script>alert('x')</script>"}"#,
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    sink.record_query(query(
        &format!("{prefix}_q_xss"),
        "c6",
        "SELECT id FROM products WHERE name ILIKE $1 LIMIT 20",
        t6 + 5,
        5,
        2,
        Some(&tp6),
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    // 7. Background job (no covering request).
    sink.record_query(query(
        &format!("{prefix}_q_bg"),
        "c9",
        "DELETE FROM sessions WHERE expires_at < $1",
        t + 7_000,
        4,
        12,
        None,
    ))
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    t + 7_100
}

async fn wait_until(ts_ms: i64) {
    let now = Utc::now().timestamp_millis();
    if ts_ms > now {
        tokio::time::sleep(Duration::from_millis((ts_ms - now) as u64)).await;
    }
}

async fn run_capture(ctx: &Ctx, d: &RunningDaemon, label: &str, fixed: bool) -> String {
    let started = ctx
        .post("/api/captures/start", json!({ "label": label }))
        .await;
    let cap = started["capture"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no capture id: {started}"))
        .to_owned();
    let prefix = if fixed { "a" } else { "b" };
    let last = record_scenario(d, prefix, fixed).await;
    wait_until(last + 100).await;
    let _ = ctx.post("/api/flush", json!({})).await;
    let _ = ctx
        .post("/api/captures/stop", json!({ "create_flow": true }))
        .await;
    cap
}

fn write_json(dir: &Path, name: &str, v: &Value) {
    let pretty = serde_json::to_string_pretty(v).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(dir.join(name), pretty + "\n").unwrap_or_else(|e| panic!("{name}: {e}"));
}

async fn dump(ctx: &Ctx, dir: &Path, before: &str, after: &str) {
    std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{e}"));
    write_json(dir, "status.json", &ctx.get("/api/status").await);
    write_json(dir, "captures.json", &ctx.get("/api/captures").await);
    write_json(dir, "findings.json", &ctx.get("/api/findings").await);
    write_json(
        dir,
        "findings_before.json",
        &ctx.get(&format!("/api/findings?capture_id={before}")).await,
    );
    let req_before = ctx.get(&format!("/api/requests?capture_id={before}")).await;
    write_json(dir, "requests_before.json", &req_before);
    write_json(
        dir,
        "requests_after.json",
        &ctx.get(&format!("/api/requests?capture_id={after}")).await,
    );
    write_json(
        dir,
        "requests_route_products.json",
        &ctx.get("/api/requests?route=/api/products").await,
    );
    for id in ["b_products", "b_orders", "b_invoices", "b_xss"] {
        write_json(
            dir,
            &format!("request_{id}.json"),
            &ctx.get(&format!("/api/requests/{id}")).await,
        );
    }
    write_json(dir, "map.json", &ctx.get("/api/map").await);
    write_json(
        dir,
        "map_before.json",
        &ctx.get(&format!("/api/map?capture_id={before}")).await,
    );
    write_json(
        dir,
        "compare_before_after.json",
        &ctx.get(&format!("/api/compare?before={before}&after={after}"))
            .await,
    );
    write_json(
        dir,
        "compare_after_before.json",
        &ctx.get(&format!("/api/compare?before={after}&after={before}"))
            .await,
    );
    write_json(dir, "flows.json", &ctx.get("/api/flows").await);
    let report = ctx
        .get_text(&format!("/api/report?capture={before}&vs={after}"))
        .await;
    std::fs::write(dir.join("report_before_after.md"), report).unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dump_dir = args
        .iter()
        .position(|a| a == "--dump")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let hold = args.iter().any(|a| a == "--hold");

    let ws = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let global = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let outcome = start_daemon(DaemonOptions {
        start_dir: ws.path().to_path_buf(),
        global_vein_dir: Some(global.path().to_path_buf()),
        home_dir_override: None,
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        insecure_upstream: false,
    })
    .await
    .unwrap_or_else(|e| panic!("start daemon: {e}"));
    let StartOutcome::Started { daemon, .. } = outcome else {
        panic!("expected a fresh daemon");
    };
    let d = *daemon;
    let ctx = Ctx {
        client: Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|e| panic!("{e}")),
        base: format!("http://127.0.0.1:{}", d.info.ports.ui),
        auth: format!("Bearer {}", d.info.token),
    };

    let before = run_capture(&ctx, &d, "before-fix", false).await;
    let after = run_capture(&ctx, &d, "after-fix", true).await;
    let _ = ctx
        .patch(
            &format!("/api/captures/{before}"),
            json!({ "label": "before-fix" }),
        )
        .await;
    let _ = ctx
        .post(
            &format!("/api/captures/{before}/pin"),
            json!({ "pinned": true }),
        )
        .await;

    if let Some(dir) = &dump_dir {
        dump(&ctx, dir, &before, &after).await;
        eprintln!("ui_seed: dumped live API responses to {}", dir.display());
    }

    if hold {
        tokio::spawn(live::drive(Arc::clone(&d.sink), Arc::clone(&d.store)));
        println!(
            "{}",
            json!({
                "ui_port": d.info.ports.ui,
                "token": d.info.token,
                "workspace_id": d.info.workspace_id,
                "before": before,
                "after": after,
            })
        );
        d.run_until_signal().await;
    } else {
        d.shutdown().await;
    }
}
