use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;
use tempfile::tempdir;
use tokio::process::Command;
use vein_cli::daemon::{DaemonOptions, StartOutcome, start_daemon};
use vein_core::event::{Attribution, EventSink, HttpEvent, IngestMeta, QueryEvent, TxState};
use vein_core::sql::extract_sql_facts;

async fn spin_up_daemon(
    ws_dir: &std::path::Path,
) -> (vein_cli::daemon::RunningDaemon, tempfile::TempDir) {
    let Ok(global_dir) = tempdir() else {
        panic!("failed to create tempdir");
    };
    let Ok(outcome) = start_daemon(DaemonOptions {
        start_dir: ws_dir.to_path_buf(),
        global_vein_dir: Some(global_dir.path().to_path_buf()),
        home_dir_override: None,
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        insecure_upstream: false,
    })
    .await
    else {
        panic!("failed to start daemon");
    };
    match outcome {
        StartOutcome::Started { daemon, .. } => (*daemon, global_dir),
        StartOutcome::AlreadyRunning(_) => panic!("expected fresh daemon"),
    }
}

fn mk_http(id: &str, method: &str, route: &str, status: u16, ts: i64) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: method.to_owned(),
        path: route.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status,
        start_ts_ms: ts,
        end_ts_ms: ts + 25,
        duration_ms: 25,
        request_headers: vec![("accept".to_owned(), "application/json".to_owned())],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        request_body: None,
        response_body: Some(r#"{"ok":true}"#.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

fn mk_query(id: &str, sql: &str, fp: &str, ts: i64) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: "conn-1".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: fp.to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["[REDACTED]".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: ts,
        end_ts_ms: ts + 6,
        duration_ms: 6,
        traceparent: None,
        meta: IngestMeta {
            sql_facts: extract_sql_facts(sql),
            ..IngestMeta::default()
        },
    }
}

#[tokio::test]
async fn check_api_and_cli_gate_enforce_budgets_and_exit_codes() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("vein.yml"),
        r#"
budgets:
  fail_on: high
  routes:
    "GET /api/orders":
      max_sql: 2
      max_db_ms: 50
"#,
    )
    .unwrap();

    let (daemon, _gd) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Unauthenticated GET /api/check -> 401
    let unauth = client
        .get(format!("{base}/api/check"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Capture 1 (baseline, clean)
    let c1: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "baseline" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_base = c1["capture"]["id"].as_str().unwrap().to_owned();

    let ts0 = Utc::now().timestamp_millis() - 5_000;
    daemon
        .sink
        .record_http(mk_http("req-clean", "GET", "/api/orders", 200, ts0))
        .await
        .unwrap();
    daemon
        .sink
        .record_query(mk_query(
            "q-clean-1",
            "SELECT id FROM orders LIMIT 10",
            "fp-ord-1",
            ts0 + 2,
        ))
        .await
        .unwrap();

    let stop1 = client
        .post(format!("{base}/api/captures/stop"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(stop1.status(), StatusCode::OK);

    // 3. Capture 2 (violates max_sql=2 on GET /api/orders)
    let c2: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "regressed" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_bad = c2["capture"]["id"].as_str().unwrap().to_owned();

    let ts1 = ts0 + 1_000;
    daemon
        .sink
        .record_http(mk_http("req-bad", "GET", "/api/orders", 200, ts1))
        .await
        .unwrap();
    for i in 0..4_i64 {
        let mut q = mk_query(
            &format!("q-bad-{i}"),
            "SELECT * FROM order_items WHERE order_id = $1",
            "fp-item-loop",
            ts1 + 2 + i * 3,
        );
        q.duration_ms = 2;
        q.end_ts_ms = q.start_ts_ms + 2;
        daemon.sink.record_query(q).await.unwrap();
    }

    let stop2 = client
        .post(format!("{base}/api/captures/stop"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(stop2.status(), StatusCode::OK);

    // 4. GET /api/check on baseline passes; GET /api/check on bad capture fails
    let pass_api: Value = client
        .get(format!("{base}/api/check?capture_id={cap_base}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pass_api["passed"], true);

    let fail_api: Value = client
        .get(format!(
            "{base}/api/check?capture_id={cap_bad}&baseline_id={cap_base}"
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fail_api["passed"], false);
    assert!(!fail_api["violations"].as_array().unwrap().is_empty());

    // 5. CLI `vein check` returns exit code 0 on pass and exit code 1 on fail (clean stdout)
    let bin = env!("CARGO_BIN_EXE_vein");
    let cli_pass = Command::new(bin)
        .args(["check", "--capture", &cap_base, "--json"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert_eq!(cli_pass.status.code(), Some(0));
    let cli_pass_json: Value = serde_json::from_slice(&cli_pass.stdout).unwrap();
    assert_eq!(cli_pass_json["passed"], true);

    let cli_fail = Command::new(bin)
        .args(["check", "--capture", &cap_bad, "--json"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert_eq!(cli_fail.status.code(), Some(1));
    assert!(
        !String::from_utf8_lossy(&cli_fail.stderr).contains("error:"),
        "unexpected stderr on formatted check failure: {}",
        String::from_utf8_lossy(&cli_fail.stderr)
    );
    let cli_fail_json: Value = serde_json::from_slice(&cli_fail.stdout).unwrap();
    assert_eq!(cli_fail_json["passed"], false);

    // 6. Shutdown daemon and verify offline `vein check --markdown` defaults to latest capture (cap_bad -> exit 1)
    daemon.shutdown().await;
    let offline_md = Command::new(bin)
        .args(["check", "--markdown"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert_eq!(offline_md.status.code(), Some(1));
    let md_text = String::from_utf8_lossy(&offline_md.stdout);
    assert!(md_text.contains("# Vein Check: FAIL"));
    assert!(md_text.contains("Budget Violations"));
}
