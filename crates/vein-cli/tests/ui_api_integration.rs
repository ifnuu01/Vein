use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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

async fn connect_ws(port: u16, token: &str) -> (TcpStream, Vec<u8>) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
        panic!("ws connect failed");
    };
    let req = format!(
        "GET /api/ws?token={token} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    if let Err(err) = stream.write_all(req.as_bytes()).await {
        panic!("ws write failed: {err}");
    }

    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    loop {
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp)).await
        else {
            panic!("ws handshake read failed");
        };
        assert!(n > 0, "EOF during WS handshake");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&buf[..pos]);
            assert!(
                hdr.contains("101 Switching Protocols"),
                "bad WS handshake: {hdr}"
            );
            let leftover = buf[pos + 4..].to_vec();
            return (stream, leftover);
        }
    }
}

async fn read_ws_json(stream: &mut TcpStream, leftover: &mut Vec<u8>) -> Value {
    loop {
        while leftover.len() < 2 {
            let mut tmp = [0_u8; 1024];
            let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await
            else {
                panic!("ws frame header read failed");
            };
            assert!(n > 0, "unexpected WS EOF");
            leftover.extend_from_slice(&tmp[..n]);
        }
        let opcode = leftover[0] & 0x0f;
        let len_byte = leftover[1] & 0x7f;
        let (header_len, payload_len) = match len_byte {
            0..=125 => (2_usize, usize::from(len_byte)),
            126 => {
                while leftover.len() < 4 {
                    let mut tmp = [0_u8; 1024];
                    let Ok(n) = stream.read(&mut tmp).await else {
                        panic!("ws len read failed");
                    };
                    leftover.extend_from_slice(&tmp[..n]);
                }
                let len = u16::from_be_bytes([leftover[2], leftover[3]]);
                (4, usize::from(len))
            }
            _ => panic!("unexpected 64-bit frame in test"),
        };
        while leftover.len() < header_len + payload_len {
            let mut tmp = [0_u8; 1024];
            let Ok(n) = stream.read(&mut tmp).await else {
                panic!("ws payload read failed");
            };
            leftover.extend_from_slice(&tmp[..n]);
        }
        let payload = leftover[header_len..header_len + payload_len].to_vec();
        leftover.drain(..header_len + payload_len);
        if opcode == 0x1 {
            let Ok(val) = serde_json::from_slice(&payload) else {
                panic!("invalid JSON in WS frame");
            };
            return val;
        }
    }
}

#[tokio::test]
async fn ui_auth_dual_workspace_cookies_csp_and_path_traversal_work() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let (daemon_a, _ga) = spin_up_daemon(dir_a.path()).await;
    let (daemon_b, _gb) = spin_up_daemon(dir_b.path()).await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Unauthenticated request -> 401 + CSP + vein status hint
    let unauth_html = client
        .get(format!("http://127.0.0.1:{}/", daemon_a.info.ports.ui))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_html.status(), StatusCode::UNAUTHORIZED);
    assert!(
        unauth_html
            .headers()
            .contains_key("content-security-policy")
    );
    let unauth_text = unauth_html.text().await.unwrap();
    assert!(unauth_text.contains("vein status"));

    // 2. Authenticate BOTH workspaces and collect their Set-Cookie headers
    let login_a = client
        .get(format!(
            "http://127.0.0.1:{}/?token={}",
            daemon_a.info.ports.ui, daemon_a.info.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(login_a.status(), StatusCode::OK);
    let csp = login_a
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'self'"));
    let cookie_a = login_a
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie_a.starts_with(&format!("vein_{}=", daemon_a.info.workspace_id)));
    let body_a = login_a.text().await.unwrap();
    // Embedded Svelte bundle when `ui/dist` was built, plain fallback page otherwise (07b-1).
    assert!(
        body_a.contains("<div id=\"app\">") || body_a.contains("Vein daemon is running"),
        "unexpected index body: {body_a}"
    );

    let login_b = client
        .get(format!(
            "http://127.0.0.1:{}/?token={}",
            daemon_b.info.ports.ui, daemon_b.info.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(login_b.status(), StatusCode::OK);
    let cookie_b = login_b
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie_b.starts_with(&format!("vein_{}=", daemon_b.info.workspace_id)));
    assert_ne!(
        cookie_a.split('=').next(),
        cookie_b.split('=').next(),
        "workspace cookies must have distinct names"
    );

    // Simulate browser sending both workspace cookies on localhost
    let combined_cookies = format!("{cookie_a}; {cookie_b}");
    let status_a = client
        .get(format!(
            "http://127.0.0.1:{}/api/status",
            daemon_a.info.ports.ui
        ))
        .header("Cookie", &combined_cookies)
        .send()
        .await
        .unwrap();
    assert_eq!(status_a.status(), StatusCode::OK);
    let status_b = client
        .get(format!(
            "http://127.0.0.1:{}/api/status",
            daemon_b.info.ports.ui
        ))
        .header("Cookie", &combined_cookies)
        .send()
        .await
        .unwrap();
    assert_eq!(status_b.status(), StatusCode::OK);

    // 3. Path traversal on /assets must be rejected
    let trav = client
        .get(format!(
            "http://127.0.0.1:{}/assets/..%2f..%2fetc%2fpasswd",
            daemon_a.info.ports.ui
        ))
        .header("Cookie", &combined_cookies)
        .send()
        .await
        .unwrap();
    assert!(matches!(
        trav.status(),
        StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
    ));

    daemon_a.shutdown().await;
    daemon_b.shutdown().await;
}

#[tokio::test]
async fn ui_api_ws_flows_capture_lifecycle_and_report_end_to_end() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Connect WebSocket listener
    let (mut ws, mut ws_buf) = connect_ws(daemon.info.ports.ui, &daemon.info.token).await;

    // 1. Start capture "before-fix" -> expect capture_started over WS
    let start_resp: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "before-initial" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_before = start_resp["capture"]["id"].as_str().unwrap().to_owned();

    let ev_start = read_ws_json(&mut ws, &mut ws_buf).await;
    assert_eq!(ev_start["type"], "capture_started");
    assert_eq!(ev_start["capture_id"], cap_before);

    // Rename capture via PATCH
    let renamed: Value = client
        .patch(format!("{base}/api/captures/{cap_before}"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "before-fix" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(renamed["label"], "before-fix");

    // Ingest clean request + attributed query + background query
    let t0 = Utc::now().timestamp_millis() - 1_000;
    daemon
        .sink
        .record_http(mk_http("req-clean", "GET", "/api/products", 200, t0))
        .await
        .unwrap();
    daemon
        .sink
        .record_query(mk_query(
            "qry-prod",
            "SELECT * FROM products WHERE id = $1",
            "fp-prod",
            t0 + 5,
        ))
        .await
        .unwrap();
    daemon
        .sink
        .record_query(mk_query(
            "qry-bg",
            "DELETE FROM sessions WHERE expires_at < $1",
            "fp-bg",
            t0 + 200,
        ))
        .await
        .unwrap();

    // Wait for request_completed + request_settled(findings_count: 0, revision: 1) over WS
    let mut saw_completed = false;
    let mut saw_settled_rev1 = false;
    for _ in 0..8 {
        if saw_completed && saw_settled_rev1 {
            break;
        }
        let ev = read_ws_json(&mut ws, &mut ws_buf).await;
        match ev["type"].as_str() {
            Some("request_completed") if ev["request_id"] == "req-clean" => {
                saw_completed = true;
            }
            Some("request_settled") if ev["request_id"] == "req-clean" => {
                assert_eq!(ev["findings_count"], 0);
                assert_eq!(ev["revision"], 1);
                saw_settled_rev1 = true;
            }
            _ => {}
        }
    }
    assert!(saw_completed, "missing request_completed event");
    assert!(
        saw_settled_rev1,
        "missing request_settled(revision: 1, findings_count: 0)"
    );

    // Stop capture with create_flow: true -> flow_id returned + capture_stopped emitted
    let stop_resp: Value = client
        .post(format!("{base}/api/captures/stop"))
        .header("Authorization", &auth)
        .json(&json!({ "create_flow": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let flow_id = stop_resp["flow_id"].as_str().unwrap().to_owned();
    assert!(!flow_id.is_empty());

    // 07b-2 C0: the stored flow uses the shared step rule (lanes + request ids), and the capture
    // list carries its totals.
    let created_flow: Value = client
        .get(format!("{base}/api/flows/{flow_id}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lane = &created_flow["steps"][0]["lanes"][0];
    assert_eq!(lane["endpoint"], "GET /api/products");
    assert_eq!(lane["request_ids"], json!(["req-clean"]));
    assert_eq!(created_flow["steps"][0]["start_ts_ms"], t0);
    let caps: Value = client
        .get(format!("{base}/api/captures"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let listed = caps
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cap_before.as_str())
        .expect("stopped capture is listed");
    assert_eq!(listed["request_count"], 1);
    assert_eq!(listed["findings_count"], 0);

    // Query /api/requests, /api/requests/{id}, and /api/map
    let reqs_page: Value = client
        .get(format!("{base}/api/requests?capture_id={cap_before}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reqs_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(reqs_page["background_queries_count"], 1);

    let req_detail: Value = client
        .get(format!("{base}/api/requests/req-clean"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(req_detail["attribution_mix"].is_object());
    assert_eq!(req_detail["queries"].as_array().unwrap().len(), 1);

    let map_val: Value = client
        .get(format!("{base}/api/map?capture_id={cap_before}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!map_val["endpoints"].as_array().unwrap().is_empty());
    assert!(!map_val["tables"].as_array().unwrap().is_empty());

    // PUT flow layout with canvas_texts, pin -> 409 delete -> unpin -> 200 delete -> flow capture_status = expired
    let put_flow = client
        .put(format!("{base}/api/flows/{flow_id}"))
        .header("Authorization", &auth)
        .json(&json!({
            "title": "Products Flow",
            "capture_id": cap_before,
            "steps": [{"order": 1, "method": "GET", "normalized_route": "/api/products"}],
            "layout": {"canvas_texts": [{"id": "t1", "x": 100, "y": 50, "text": "Header"}]}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_flow.status(), StatusCode::OK);

    // Pin capture before starting second capture
    let pin_resp = client
        .post(format!("{base}/api/captures/{cap_before}/pin"))
        .header("Authorization", &auth)
        .json(&json!({ "pinned": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(pin_resp.status(), StatusCode::OK);

    let conflict_del = client
        .delete(format!("{base}/api/captures/{cap_before}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_del.status(), StatusCode::CONFLICT);
    let conflict_json: Value = conflict_del.json().await.unwrap();
    assert_eq!(conflict_json["error"], "unpin first");

    // Start + stop empty second capture and generate compare report via HTTP & CLI
    let start_after: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "after-fix" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_after = start_after["capture"]["id"].as_str().unwrap().to_owned();
    let _ = client
        .post(format!("{base}/api/captures/stop"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();

    let report_md = client
        .get(format!(
            "{base}/api/report?capture={cap_before}&vs={cap_after}"
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(report_md.contains("# Vein report: `before-fix` vs `after-fix`"));
    assert!(report_md.contains("**Verdict:** clean."));

    let report_out_path = dir.path().join("out").join("report.md");
    let bin = env!("CARGO_BIN_EXE_vein");
    let cli_out = Command::new(bin)
        .args([
            "report",
            &cap_before,
            "--vs",
            &cap_after,
            "--output",
            report_out_path.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let written = std::fs::read_to_string(&report_out_path).unwrap();
    assert!(written.contains("before-fix"));

    // Unpin + delete cap_before -> flow remains with capture_status == "expired"
    let _ = client
        .post(format!("{base}/api/captures/{cap_before}/pin"))
        .header("Authorization", &auth)
        .json(&json!({ "pinned": false }))
        .send()
        .await
        .unwrap();
    let del_ok = client
        .delete(format!("{base}/api/captures/{cap_before}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);

    let flow_after: Value = client
        .get(format!("{base}/api/flows/{flow_id}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(flow_after["capture_status"], "expired");

    daemon.shutdown().await;
}

#[tokio::test]
async fn fresh_query_token_overrides_stale_workspace_cookie() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let stale_cookie = format!(
        "vein_{}=stale-old-token-from-previous-daemon",
        daemon.info.workspace_id
    );
    let resp = client
        .get(format!("{base}/api/status?token={}", daemon.info.token))
        .header("Cookie", stale_cookie)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        set_cookie.contains(&format!(
            "vein_{}={}",
            daemon.info.workspace_id, daemon.info.token
        )),
        "expected Set-Cookie to refresh token, got: {set_cookie}"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn rules_catalog_findings_pack_filter_and_cli_pack_work() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unauthenticated `/api/rules` is rejected.
    let unauth = client
        .get(format!("{base}/api/rules"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated `/api/rules` returns 64 registered rules with pack & standards.
    let rules_resp = client
        .get(format!("{base}/api/rules"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(rules_resp.status(), StatusCode::OK);
    let rules: Value = rules_resp.json().await.unwrap();
    let rules_arr = rules.as_array().expect("/api/rules must return array");
    assert_eq!(rules_arr.len(), 64);
    assert_eq!(
        rules_arr
            .iter()
            .filter(|r| r["pack"] == "ai_agentic")
            .count(),
        6
    );
    assert!(rules_arr.iter().any(|r| {
        r["id"] == "mass-write" && r["pack"] == "integrity" && r["standards"].is_array()
    }));

    // Trigger a live finding (`mass-write` -> integrity) and verify enrichment + pack filter.
    let t0 = Utc::now().timestamp_millis() - 1_000;
    daemon
        .sink
        .record_http(mk_http("req-mw", "DELETE", "/api/orders/cleanup", 200, t0))
        .await
        .unwrap();
    let mut qry = mk_query("qry-mw", "DELETE FROM draft_orders", "fp-mw", t0 + 5);
    qry.command_tag = Some("DELETE 120".to_owned());
    qry.rows_affected = Some(120);
    daemon.sink.record_query(qry).await.unwrap();
    daemon.settlement.flush().await.unwrap();

    let all_findings: Value = client
        .get(format!("{base}/api/findings"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let all_arr = all_findings.as_array().unwrap();
    assert!(
        all_arr
            .iter()
            .any(|f| f["rule_id"] == "mass-write" && f["pack"] == "integrity")
    );

    let integrity_findings: Value = client
        .get(format!("{base}/api/findings?pack=integrity"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!integrity_findings.as_array().unwrap().is_empty());

    let ai_findings: Value = client
        .get(format!("{base}/api/findings?pack=ai-agentic"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ai_findings.as_array().unwrap().is_empty());

    let bad_pack = client
        .get(format!("{base}/api/findings?pack=nonexistent"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pack.status(), StatusCode::BAD_REQUEST);

    // CLI `vein findings --pack integrity --json` returns enriched findings.
    let bin = env!("CARGO_BIN_EXE_vein");
    let cli_out = Command::new(bin)
        .args(["findings", "--pack", "integrity", "--json"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert!(
        cli_json
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "mass-write" && f["pack"] == "integrity")
    );

    // Trigger a live AI Agentic finding (`unthrottled-llm-endpoint`) and verify `vein findings --pack ai-agentic --json`.
    let mut llm_req = mk_http("req-llm", "POST", "/api/chat", 200, t0 + 100);
    llm_req.request_headers = Vec::new();
    daemon.sink.record_http(llm_req).await.unwrap();
    daemon.settlement.flush().await.unwrap();

    let ai_cli_out = Command::new(bin)
        .args(["findings", "--pack", "ai-agentic", "--json"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        ai_cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ai_cli_out.stderr)
    );
    let ai_cli_json: Value = serde_json::from_slice(&ai_cli_out.stdout).unwrap();
    assert!(
        ai_cli_json
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "unthrottled-llm-endpoint" && f["pack"] == "ai_agentic")
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn bridge_js_post_events_redaction_auth_and_list_fe_origins_work() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Unauthenticated /bridge.js and /api/fe-origins are rejected.
    let unauth_js = client
        .get(format!("{base}/bridge.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_js.status(), StatusCode::UNAUTHORIZED);

    let unauth_post = client
        .post(format!("{base}/api/bridge/events"))
        .json(&json!({
            "trace_id": "0123456789abcdef0123456789abcdef",
            "page": "/orders",
            "action": "click",
            "element": "button Pay"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);

    // Authenticated GET /bridge.js with ?token= returns JS snippet.
    let js_resp = client
        .get(format!("{base}/bridge.js?token={}", daemon.info.token))
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert!(js_resp.headers().get("set-cookie").is_none());
    let ct = js_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(ct.contains("application/javascript"));
    let js_body = js_resp.text().await.unwrap();
    assert!(js_body.contains("traceparent"));
    assert!(js_body.contains("MutationObserver"));
    assert!(js_body.contains(".closest("));

    // CORS preflight on /api/bridge/events allows loopback origins and rejects external origins.
    let preflight_ok = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/api/bridge/events"),
        )
        .header("Origin", "http://127.0.0.1:18080")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight_ok
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:18080")
    );

    let preflight_bad = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/api/bridge/events"),
        )
        .header("Origin", "https://evil.example")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_bad.status(), StatusCode::FORBIDDEN);
    assert!(
        preflight_bad
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // Start an active capture so capture_id auto-resolves when omitted.
    let cap_resp: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "bridge-test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_id = cap_resp["capture"]["id"].as_str().unwrap().to_owned();

    // POST /api/bridge/events with email, >40 chars, query secret, and omitted id/ts_ms.
    let long_el = format!(
        "button Submit order for alice@example.com {}",
        "x".repeat(30)
    );
    let post_resp = client
        .post(format!(
            "{base}/api/bridge/events?token={}",
            daemon.info.token
        ))
        .header("Origin", "http://localhost:5173")
        .json(&json!({
            "trace_id": "abcdef0123456789abcdef0123456789",
            "page": "https://user:pw@app.local:3000/checkout?token=secret123",
            "action": "click",
            "element": long_el,
            "component": "CheckoutButton",
            "call_site": "src/Checkout.tsx:19",
            "dom_effect": format!("updated {} items", "y".repeat(45))
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::CREATED);
    assert!(post_resp.headers().get("set-cookie").is_none());
    assert_eq!(
        post_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:5173")
    );
    let created: Value = post_resp.json().await.unwrap();
    assert!(!created["id"].as_str().unwrap().is_empty());
    assert_eq!(created["capture_id"], cap_id);
    assert_eq!(
        created["page"],
        "https://user:[REDACTED]@app.local:3000/checkout"
    );
    let el_out = created["element"].as_str().unwrap();
    assert!(!el_out.contains("alice@example.com"));
    assert!(el_out.chars().count() <= 40);
    assert!(created["dom_effect"].as_str().unwrap().chars().count() <= 40);
    assert!(created["ts_ms"].as_i64().unwrap() > 0);

    // GET /api/fe-origins filters by capture_id and trace_id.
    let listed: Value = client
        .get(format!(
            "{base}/api/fe-origins?capture_id={cap_id}&trace_id=abcdef0123456789abcdef0123456789"
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = listed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], created["id"]);

    daemon.shutdown().await;
}

#[tokio::test]
async fn explain_rejects_writes_returns_503_unconfigured_and_parses_mock_pg_plan() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    for bad_sql in [
        "DELETE FROM users WHERE id = 1",
        "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d",
        "SELECT 1; DROP TABLE users",
    ] {
        let resp = client
            .post(format!("{base}/api/explain"))
            .header("Authorization", &auth)
            .json(&json!({ "sql": bad_sql }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "sql: {bad_sql}");
    }

    let unconfigured = client
        .post(format!("{base}/api/explain"))
        .header("Authorization", &auth)
        .json(&json!({ "sql": "SELECT id FROM orders WHERE customer_id = 42" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unconfigured.status(), StatusCode::SERVICE_UNAVAILABLE);
    let uncfg_body: Value = unconfigured.json().await.unwrap();
    assert!(
        uncfg_body["error"]
            .as_str()
            .unwrap()
            .contains("upstream.postgres")
    );

    // Configure a mock plain-TCP Postgres v3 server in vein.yml and verify end-to-end EXPLAIN.
    let pg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_port = pg_listener.local_addr().unwrap().port();
    std::fs::write(
        dir.path().join("vein.yml"),
        format!("upstream:\n  postgres: \"postgres://postgres@127.0.0.1:{pg_port}/app\"\n"),
    )
    .unwrap();

    let mock_pg = tokio::spawn(async move {
        let (mut sock, _) = pg_listener.accept().await.unwrap();
        let mut buf = [0_u8; 4096];
        let _ = sock.read(&mut buf).await.unwrap();
        // AuthenticationOk ('R', len=8, code=0) + ReadyForQuery ('Z', len=5, 'I')
        sock.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
            .await
            .unwrap();

        let n = sock.read(&mut buf).await.unwrap();
        let query_msg = String::from_utf8_lossy(&buf[5..n.saturating_sub(1)]).into_owned();
        assert!(query_msg.starts_with("EXPLAIN (FORMAT JSON) SELECT "));

        let plan_json = r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":250.5,"Plan Rows":4200,"Filter":"(customer_id = 42)"}}]"#;
        let mut resp = Vec::new();
        // DataRow ('D'): len = 4 + 2 + 4 + plan_json.len()
        let row_len = i32::try_from(10 + plan_json.len()).unwrap();
        resp.push(b'D');
        resp.extend_from_slice(&row_len.to_be_bytes());
        resp.extend_from_slice(&1_i16.to_be_bytes());
        resp.extend_from_slice(&i32::try_from(plan_json.len()).unwrap().to_be_bytes());
        resp.extend_from_slice(plan_json.as_bytes());
        // ReadyForQuery ('Z')
        resp.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
        sock.write_all(&resp).await.unwrap();
    });

    let ok_resp = client
        .post(format!("{base}/api/explain"))
        .header("Authorization", &auth)
        .json(&json!({ "sql": "SELECT id FROM orders WHERE customer_id = 42" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body: Value = ok_resp.json().await.unwrap();
    assert_eq!(body["has_seq_scan_warning"], true);
    assert_eq!(body["seq_scans"][0]["relation"], "orders");
    assert!(
        body["recommendation"]
            .as_str()
            .unwrap()
            .contains("missing-index-seq-scan")
    );
    assert!(body["raw_plan"].is_array());
    mock_pg.await.unwrap();

    daemon.shutdown().await;
}

#[tokio::test]
async fn catalog_json_and_openapi_endpoints_return_structured_payloads() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let mut req = mk_http(
        "cat-req-1",
        "POST",
        "/api/users/:id",
        201,
        1_700_000_000_000,
    );
    req.request_body = Some(r#"{"email":"a@b.com","password":"secret"}"#.to_owned());
    req.request_meta.json_key_paths = vec!["email".to_owned(), "password".to_owned()];
    req.response_meta.json_key_paths = vec!["id".to_owned(), "vendor_cost".to_owned()];
    daemon.sink.record_http(req).await.unwrap();

    let catalog: Value = client
        .get(format!("{base}/api/catalog?format=json"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(catalog["total_endpoints"], 1);
    assert_eq!(catalog["endpoints"][0]["method"], "POST");
    assert_eq!(catalog["endpoints"][0]["route"], "/api/users/:id");
    assert_eq!(
        catalog["security_matrix"][0]["endpoint"],
        "POST /api/users/:id"
    );
    let sensitive = catalog["security_matrix"][0]["sensitive_fields"]
        .as_array()
        .unwrap();
    assert!(sensitive.iter().any(|v| v == "email"));
    assert!(sensitive.iter().any(|v| v == "vendor_cost"));

    let openapi: Value = client
        .get(format!("{base}/api/catalog?format=openapi"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(openapi["openapi"], "3.1.0");
    assert!(openapi["paths"]["/api/users/{id}"]["post"].is_object());

    daemon.shutdown().await;
}

#[tokio::test]
async fn otlp_export_and_html_report_endpoints_and_cli_work() {
    let dir = tempdir().unwrap();
    let (daemon, _g) = spin_up_daemon(dir.path()).await;
    let base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);
    let auth = format!("Bearer {}", daemon.info.token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Unauthenticated /api/export/otlp is rejected (401).
    let unauth_otlp = client
        .get(format!("{base}/api/export/otlp?capture_id=cap-missing"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_otlp.status(), StatusCode::UNAUTHORIZED);

    // 2. Start capture with XSS payload in label and ingest HTTP + attributed SQL + background SQL.
    let cap_resp: Value = client
        .post(format!("{base}/api/captures/start"))
        .header("Authorization", &auth)
        .json(&json!({ "label": "audit <script>alert(1)</script>" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cap_id = cap_resp["capture"]["id"].as_str().unwrap().to_owned();

    let t0 = Utc::now().timestamp_millis() - 1_000;
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut req = mk_http(
        "req-otlp-1",
        "DELETE",
        "/api/search/<script>alert(1)</script>",
        200,
        t0,
    );
    req.traceparent = Some(tp.to_owned());
    req.request_headers.push((
        "authorization".to_owned(),
        "Bearer top-secret-token".to_owned(),
    ));
    req.query_string = Some("api_key=raw-secret-key".to_owned());
    daemon.sink.record_http(req).await.unwrap();

    let mut child_qry = mk_query(
        "qry-otlp-child",
        "DELETE FROM draft_orders",
        "fp-otlp",
        t0 + 5,
    );
    child_qry.traceparent = Some(tp.to_owned());
    child_qry.command_tag = Some("DELETE 150".to_owned());
    child_qry.rows_affected = Some(150);
    daemon.sink.record_query(child_qry).await.unwrap();

    let bg_qry = mk_query("qry-otlp-bg", "SELECT 1", "fp-bg-1", t0 + 200);
    daemon.sink.record_query(bg_qry).await.unwrap();

    daemon.settlement.flush().await.unwrap();
    let stop_resp = client
        .post(format!("{base}/api/captures/stop"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(stop_resp.status(), StatusCode::OK);

    // 3. GET /api/report?capture=...&format=html returns escaped self-contained HTML.
    let html_resp = client
        .get(format!("{base}/api/report?capture={cap_id}&format=html"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let ct = html_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(ct.contains("text/html"));
    let html_body = html_resp.text().await.unwrap();
    assert!(html_body.starts_with("<!doctype html>"));
    assert!(!html_body.contains("<script>alert(1)</script>"));
    assert!(html_body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // 4. GET /api/export/otlp?capture_id=... returns valid resourceSpans JSON without secrets.
    let otlp_resp = client
        .get(format!("{base}/api/export/otlp?capture_id={cap_id}"))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(otlp_resp.status(), StatusCode::OK);
    let otlp_text = otlp_resp.text().await.unwrap();
    assert!(!otlp_text.contains("top-secret-token"));
    assert!(!otlp_text.contains("raw-secret-key"));
    let otlp_json: Value = serde_json::from_str(&otlp_text).unwrap();
    let spans = otlp_json["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 3);
    let http_span = spans.iter().find(|s| s["kind"] == 2).unwrap();
    assert_eq!(http_span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(http_span["spanId"], "00f067aa0ba902b7");
    assert!(
        http_span["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["name"] == "finding.mass-write")
    );
    let child_db = spans
        .iter()
        .find(|s| s["kind"] == 3 && s.get("parentSpanId").is_some())
        .unwrap();
    assert_eq!(child_db["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(child_db["parentSpanId"], "00f067aa0ba902b7");

    // 5. CLI `vein report --format html` & `vein export-otlp` work against live daemon.
    let bin = env!("CARGO_BIN_EXE_vein");
    let html_out_path = dir.path().join("out").join("report.html");
    let cli_html = Command::new(bin)
        .args([
            "report",
            &cap_id,
            "--format",
            "html",
            "--output",
            html_out_path.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        cli_html.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_html.stderr)
    );
    let written_html = std::fs::read_to_string(&html_out_path).unwrap();
    assert!(written_html.starts_with("<!doctype html>"));
    assert!(!written_html.contains("<script>alert(1)</script>"));
    assert!(written_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let otlp_out_path = dir.path().join("out").join("traces.otlp.json");
    let cli_otlp = Command::new(bin)
        .args([
            "export-otlp",
            &cap_id,
            "--output",
            otlp_out_path.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(
        cli_otlp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_otlp.stderr)
    );
    let written_otlp: Value =
        serde_json::from_str(&std::fs::read_to_string(&otlp_out_path).unwrap()).unwrap();
    assert!(written_otlp["resourceSpans"].is_array());

    daemon.shutdown().await;
}
