//! Integration & end-to-end tests for TKT-VEIN-06:
//! capture window lifecycle (timeout auto-stop, single active capture, pin/prune),
//! settlement `flush()`, 4 KB cap & redaction, multi-worktree isolation,
//! `vein mcp` daemon-down/version-mismatch handling, CLI subcommands, and
//! full `vein mcp` stdio -> daemon -> Express/Drizzle buggy-vs-fixed `compare_captures`.

use chrono::Utc;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::process::Stdio;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use vein_cli::daemon::{DaemonOptions, StartOutcome, start_daemon};
use vein_core::event::{Attribution, EventSink, HttpEvent, IngestMeta, QueryEvent, TxState};
use vein_store::{PruningPolicy, Store};

const MCP_CAP_BYTES: usize = 4_096;

fn test_options(start_dir: &std::path::Path, global_dir: &std::path::Path) -> DaemonOptions {
    DaemonOptions {
        start_dir: start_dir.to_path_buf(),
        global_vein_dir: Some(global_dir.to_path_buf()),
        home_dir_override: Some(global_dir.to_path_buf()),
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        insecure_upstream: false,
    }
}

struct StdioMcpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioMcpClient {
    fn spawn(cwd: &std::path::Path) -> Self {
        let bin = env!("CARGO_BIN_EXE_vein");
        let mut child = match Command::new(bin)
            .arg("mcp")
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => panic!("spawn vein mcp failed: {err}"),
        };

        let Some(stdin) = child.stdin.take() else {
            panic!("missing child stdin");
        };
        let Some(stdout_pipe) = child.stdout.take() else {
            panic!("missing child stdout");
        };
        Self {
            child,
            stdin,
            stdout: BufReader::new(stdout_pipe),
            next_id: 1,
        }
    }

    async fn request(&mut self, method: &str, params: Option<Value>) -> (usize, Value) {
        let id = self.next_id;
        self.next_id += 1;
        let payload = match params {
            Some(p) => json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": p }),
            None => json!({ "jsonrpc": "2.0", "id": id, "method": method }),
        };
        let mut line = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(err) => panic!("serialize request failed: {err}"),
        };
        line.push('\n');
        if let Err(err) = self.stdin.write_all(line.as_bytes()).await {
            panic!("write request failed: {err}");
        }
        if let Err(err) = self.stdin.flush().await {
            panic!("flush stdin failed: {err}");
        }

        let mut resp_line = String::new();
        let read_res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.stdout.read_line(&mut resp_line),
        )
        .await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => panic!("read stdout failed: {err}"),
            Err(_) => panic!("timed out waiting for vein mcp stdout"),
        };
        assert!(n > 0, "vein mcp closed stdout unexpectedly");
        let trimmed = resp_line.trim_end_matches(['\r', '\n']);
        let byte_len = trimmed.len();
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => panic!("parse stdout json `{trimmed}` failed: {err}"),
        };
        (byte_len, parsed)
    }

    async fn notify(&mut self, method: &str) {
        let payload = json!({ "jsonrpc": "2.0", "method": method });
        let mut line = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(err) => panic!("serialize notification failed: {err}"),
        };
        line.push('\n');
        if let Err(err) = self.stdin.write_all(line.as_bytes()).await {
            panic!("write notification failed: {err}");
        }
        if let Err(err) = self.stdin.flush().await {
            panic!("flush notification failed: {err}");
        }
    }

    async fn call_tool(&mut self, name: &str, args: Value) -> (usize, bool, Value) {
        let (bytes, rpc) = self
            .request(
                "tools/call",
                Some(json!({ "name": name, "arguments": args })),
            )
            .await;
        assert!(
            bytes <= MCP_CAP_BYTES,
            "MCP response for `{name}` exceeded {MCP_CAP_BYTES} bytes: {bytes}"
        );
        let result = &rpc["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let Some(text_ref) = result["content"][0]["text"].as_str() else {
            panic!("missing tool text content in rpc response: {rpc}");
        };
        let text = text_ref.to_owned();
        if is_error {
            (bytes, true, Value::String(text))
        } else {
            let parsed: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(err) => panic!("parse tool JSON `{text}` failed: {err}"),
            };
            (bytes, false, parsed)
        }
    }

    async fn close(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), self.child.wait()).await;
        let _ = self.child.kill().await;
    }
}

fn mk_http(
    id: &str,
    method: &str,
    path: &str,
    route: &str,
    status: u16,
    window_ms: (i64, i64),
) -> HttpEvent {
    let (start_ts_ms, end_ts_ms) = window_ms;
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: method.to_owned(),
        path: path.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        request_headers: vec![(
            "authorization".to_owned(),
            "Bearer PLANTED_SECRET_HDR".to_owned(),
        )],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

fn mk_query(
    id: &str,
    conn_id: &str,
    sql: &str,
    fp: &str,
    tag_and_rows: Option<(&str, u64)>,
    tx_state: TxState,
    window_ms: (i64, i64),
) -> QueryEvent {
    let (start_ts_ms, end_ts_ms) = window_ms;
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: conn_id.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: fp.to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["PLANTED_SQL_SECRET_VAL".to_owned()],
        command_tag: tag_and_rows.map(|(t, _)| t.to_owned()),
        rows_affected: tag_and_rows.map(|(_, r)| r),
        tx_state,
        error_message: None,
        parse_failed: false,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        traceparent: None,
        meta: IngestMeta::default(),
    }
}

#[tokio::test]
async fn capture_replacement_timeout_auto_stop_pin_and_flush_work() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    let StartOutcome::Started { daemon, .. } =
        start_daemon(test_options(ws.path(), global_ca.path()))
            .await
            .unwrap()
    else {
        panic!("expected daemon to start");
    };

    let mut mcp = StdioMcpClient::spawn(ws.path());
    let (_, init) = mcp
        .request("initialize", Some(json!({"protocolVersion": "2025-03-26"})))
        .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "vein");
    mcp.notify("notifications/initialized").await;

    // 1. Start first capture, then start second capture -> first stopped with notice.
    let (_, err1, cap1) = mcp
        .call_tool(
            "start_capture",
            json!({ "label": "first", "timeout_s": 300 }),
        )
        .await;
    assert!(!err1);
    let cap1_id = cap1["capture_id"].as_str().unwrap().to_owned();

    let (_, err2, cap2) = mcp
        .call_tool(
            "start_capture",
            json!({ "label": "second-short", "timeout_s": 1 }),
        )
        .await;
    assert!(!err2);
    let cap2_id = cap2["capture_id"].as_str().unwrap().to_owned();
    assert_eq!(cap2["stopped_previous"]["capture_id"], cap1_id);
    assert_eq!(cap2["stopped_previous"]["label"], "first");

    // 2. Wait for 1s timeout -> auto-stopped in list_captures, and stop_capture reports no active capture.
    tokio::time::sleep(std::time::Duration::from_millis(1_150)).await;
    let (_, list_err, list_val) = mcp.call_tool("list_captures", json!({ "limit": 10 })).await;
    assert!(!list_err);
    let cap2_entry = list_val["captures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cap2_id)
        .expect("cap2 in list");
    assert_eq!(cap2_entry["status"], "auto-stopped");

    let (_, stop_err, stop_msg) = mcp.call_tool("stop_capture", json!({})).await;
    assert!(stop_err);
    assert!(stop_msg.as_str().unwrap().contains("no active capture"));

    // 3. Test flush() inclusion of recent events inside the 500ms grace window + CLI pin + prune survival.
    let (_, err3, cap3) = mcp
        .call_tool(
            "start_capture",
            json!({ "label": "flush-test", "timeout_s": 300 }),
        )
        .await;
    assert!(!err3);
    let cap3_id = cap3["capture_id"].as_str().unwrap().to_owned();

    let now_ms = Utc::now().timestamp_millis();
    let req = mk_http(
        "req-flush",
        "DELETE",
        "/api/orders/all",
        "/api/orders/all",
        200,
        (now_ms - 40, now_ms - 10),
    );
    let qry = mk_query(
        "qry-flush",
        "c1",
        "DELETE FROM orders",
        "fp-del-orders",
        Some(("DELETE 25", 25)),
        TxState::Idle,
        (now_ms - 35, now_ms - 15),
    );
    daemon.sink.record_http(req).await.unwrap();
    daemon.sink.record_query(qry).await.unwrap();

    // Immediately call stop_capture -> flush() waits out remaining grace window and catches the finding!
    let (_, err_stop3, stop3) = mcp.call_tool("stop_capture", json!({})).await;
    assert!(!err_stop3);
    assert_eq!(stop3["request_count"], 1);
    assert_eq!(stop3["query_count"], 1);
    assert_eq!(stop3["findings_by_class"]["critical"], 1);

    // Pin cap3 via CLI `vein capture pin <id>` and prune rolling buffer aggressively.
    let bin = env!("CARGO_BIN_EXE_vein");
    let pin_out = Command::new(bin)
        .args(["capture", "pin", &cap3_id])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(
        pin_out.status.success(),
        "vein capture pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );

    let tiny_policy = PruningPolicy {
        max_age_ms: 1,
        max_events: 0,
        max_live_bytes: 1,
        batch_size: 10,
    };
    let _ = daemon.store.prune(now_ms + 100_000, &tiny_policy).unwrap();
    assert!(
        daemon.store.get_request("req-flush").unwrap().is_some(),
        "pinned capture request must survive prune"
    );

    mcp.close().await;
    daemon.shutdown().await;
}

#[tokio::test]
async fn multi_worktree_isolation_routes_each_bridge_to_its_own_daemon() {
    let wt_a = tempdir().unwrap();
    let wt_b = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    let StartOutcome::Started { daemon: d_a, .. } =
        start_daemon(test_options(wt_a.path(), global_ca.path()))
            .await
            .unwrap()
    else {
        panic!("expected daemon A");
    };
    let StartOutcome::Started { daemon: d_b, .. } =
        start_daemon(test_options(wt_b.path(), global_ca.path()))
            .await
            .unwrap()
    else {
        panic!("expected daemon B");
    };

    let mut mcp_a = StdioMcpClient::spawn(wt_a.path());
    let mut mcp_b = StdioMcpClient::spawn(wt_b.path());

    let (_, _, st_a) = mcp_a.call_tool("get_status", json!({})).await;
    let (_, _, st_b) = mcp_b.call_tool("get_status", json!({})).await;

    assert_eq!(st_a["workspace_id"], d_a.info.workspace_id);
    assert_eq!(st_b["workspace_id"], d_b.info.workspace_id);
    assert_ne!(st_a["workspace_id"], st_b["workspace_id"]);
    assert_eq!(st_a["ports"]["ui"], d_a.info.ports.ui);
    assert_eq!(st_b["ports"]["ui"], d_b.info.ports.ui);

    let (_, _, cap_a) = mcp_a
        .call_tool("start_capture", json!({ "label": "only-in-a" }))
        .await;
    let (_, _, st_b_after) = mcp_b.call_tool("get_status", json!({})).await;
    assert!(
        st_b_after["active_capture"].is_null(),
        "worktree B must not see worktree A's active capture"
    );
    assert_eq!(cap_a["label"], "only-in-a");

    mcp_a.close().await;
    mcp_b.close().await;
    d_a.shutdown().await;
    d_b.shutdown().await;
}

#[tokio::test]
async fn vein_mcp_daemon_down_never_starts_daemon_and_checks_version_mismatch() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();

    // 1. Daemon not running -> clear error "run `vein start` in <path>", and `.vein/` is not created.
    let mut mcp = StdioMcpClient::spawn(dir.path());
    let (_, init) = mcp.request("initialize", None).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "vein");

    let (_, is_err, val) = mcp.call_tool("get_status", json!({})).await;
    assert!(is_err);
    let err_str = val.as_str().unwrap();
    assert!(
        err_str.contains("run `vein start` in")
            && err_str.contains(&dir.path().display().to_string()),
        "expected run `vein start` error, got: {err_str}"
    );
    assert!(
        !dir.path().join(".vein").join("daemon.json").exists(),
        "vein mcp must never silently start a daemon"
    );
    mcp.close().await;

    // 2. Version mismatch against mock HTTP daemon -> clear version mismatch error.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}],"isError":false}}"#;
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-vein-version: 0.99.0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(raw.as_bytes()).await;
        }
    });

    fs::create_dir_all(dir.path().join(".vein")).unwrap();
    fs::write(
        dir.path().join(".vein").join("daemon.json"),
        json!({
            "version": "0.99.0",
            "pid": std::process::id(),
            "token": "tok",
            "workspace_id": "ws-mismatch",
            "ports": { "http": 1, "pg": 2, "ui": port },
            "started_at": "2026-01-01T00:00:00Z"
        })
        .to_string(),
    )
    .unwrap();

    let mut mcp2 = StdioMcpClient::spawn(dir.path());
    let (_, mismatch_err, mismatch_val) = mcp2.call_tool("get_status", json!({})).await;
    assert!(mismatch_err);
    assert!(
        mismatch_val.as_str().unwrap().contains("version mismatch"),
        "expected version mismatch error, got: {mismatch_val}"
    );
    mcp2.close().await;
    mock_task.await.unwrap();

    // 3. `--print-config` prints snippets for Claude Code, Cursor, and Antigravity.
    let bin = env!("CARGO_BIN_EXE_vein");
    let print_out = Command::new(bin)
        .args(["mcp", "--print-config"])
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(print_out.status.success());
    let text = String::from_utf8_lossy(&print_out.stdout);
    assert!(text.contains("Claude Code"));
    assert!(text.contains("Cursor"));
    assert!(text.contains("Antigravity"));
}

#[tokio::test]
async fn e2e_stdio_vein_mcp_express_drizzle_buggy_vs_fixed_compare_captures() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    fs::write(
        ws.path().join("vein.yml"),
        r#"
upstream:
  app: http://127.0.0.1:3000
  postgres: postgres://app:SUPER_SECRET_PG_PASS@localhost:5432/swagsuite
  tls: auto
client_facing:
  routes: ["/api/portal/**"]
  forbidden_fields: [vendorCost, margin]
  match: normalized
allow:
  unauthenticated_mutation: ["POST /api/login"]
"#,
    )
    .unwrap();

    let StartOutcome::Started { daemon, .. } =
        start_daemon(test_options(ws.path(), global_ca.path()))
            .await
            .unwrap()
    else {
        panic!("expected daemon to start");
    };

    let mut mcp = StdioMcpClient::spawn(ws.path());
    let mut logged_sizes: Vec<(&str, usize)> = Vec::new();

    // Handshake + tools/list
    let (_, init) = mcp
        .request("initialize", Some(json!({"protocolVersion": "2025-03-26"})))
        .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "vein");
    mcp.notify("notifications/initialized").await;

    let (_, list_rpc) = mcp.request("tools/list", None).await;
    let tool_names: BTreeSet<&str> = list_rpc["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names.len(), 8);
    assert!(tool_names.contains("verify_fix"));

    // 1. get_status (must redact PG password)
    let (b_status, err, status) = mcp.call_tool("get_status", json!({})).await;
    assert!(!err);
    logged_sizes.push(("get_status", b_status));
    assert!(!status.to_string().contains("SUPER_SECRET_PG_PASS"));

    // 2. start_capture("buggy-express-drizzle")
    let (b_start1, err, cap1) = mcp
        .call_tool("start_capture", json!({ "label": "buggy-express-drizzle" }))
        .await;
    assert!(!err);
    logged_sizes.push(("start_capture(buggy)", b_start1));
    let buggy_id = cap1["capture_id"].as_str().unwrap().to_owned();

    // Record Express/Drizzle buggy traffic (5 anti-patterns including N+1 on /api/feed)
    let t0 = Utc::now().timestamp_millis() - 2_000;
    let r_del = mk_http(
        "r-del",
        "DELETE",
        "/api/orders/cleanup",
        "/api/orders/cleanup",
        200,
        (t0, t0 + 40),
    );
    let q_del = mk_query(
        "q-del",
        "c1",
        "DELETE FROM draft_orders",
        "fp-del-all",
        Some(("DELETE 12", 12)),
        TxState::Idle,
        (t0 + 10, t0 + 25),
    );

    let r_swal = mk_http(
        "r-swal",
        "POST",
        "/api/invoices",
        "/api/invoices",
        200,
        (t0 + 100, t0 + 140),
    );
    let mut q_swal = mk_query(
        "q-swal",
        "c1",
        "INSERT INTO invoices (id) VALUES ($1)",
        "fp-ins-inv",
        None,
        TxState::Failed,
        (t0 + 110, t0 + 125),
    );
    q_swal.error_message = Some("null value in column total violates not-null".to_owned());

    let r_notx = mk_http(
        "r-notx",
        "POST",
        "/api/orders",
        "/api/orders",
        201,
        (t0 + 200, t0 + 260),
    );
    let q_notx_1 = mk_query(
        "q-notx-1",
        "c1",
        "INSERT INTO orders (id) VALUES ($1)",
        "fp-ins-ord",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (t0 + 210, t0 + 225),
    );
    let q_notx_2 = mk_query(
        "q-notx-2",
        "c1",
        "INSERT INTO order_items (order_id) VALUES ($1)",
        "fp-ins-item",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (t0 + 230, t0 + 245),
    );

    let mut r_leak = mk_http(
        "r-leak",
        "GET",
        "/api/portal/orders/42",
        "/api/portal/orders/:id",
        200,
        (t0 + 300, t0 + 340),
    );
    r_leak.request_body = Some(r#"{"password":"PLANTED_REQ_PASSWORD"}"#.to_owned());
    r_leak.response_body = Some(r#"{"id":42,"items":[{"vendorCost":50}]}"#.to_owned());
    r_leak.response_meta.json_key_paths = vec!["id".to_owned(), "items[].vendorCost".to_owned()];

    let r_n1 = mk_http(
        "r-n1",
        "GET",
        "/api/feed",
        "/api/feed",
        200,
        (t0 + 400, t0 + 600),
    );
    for req in [r_del, r_swal, r_notx, r_leak, r_n1] {
        daemon.sink.record_http(req).await.unwrap();
    }
    for qry in [q_del, q_swal, q_notx_1, q_notx_2] {
        daemon.sink.record_query(qry).await.unwrap();
    }
    for i in 0..10 {
        let q = mk_query(
            &format!("q-n1-{i}"),
            if i % 2 == 0 { "c1" } else { "c2" },
            "SELECT * FROM customers WHERE id = $1",
            "fp-sel-cust",
            Some(("SELECT 1", 1)),
            TxState::Idle,
            (t0 + 410 + i * 15, t0 + 420 + i * 15),
        );
        daemon.sink.record_query(q).await.unwrap();
    }

    // 3. stop_capture() for buggy run
    let (b_stop1, err, stop1) = mcp.call_tool("stop_capture", json!({})).await;
    assert!(!err);
    logged_sizes.push(("stop_capture(buggy)", b_stop1));
    assert_eq!(stop1["request_count"], 5);
    assert_eq!(stop1["query_count"], 14);
    assert_eq!(stop1["findings_by_class"]["critical"], 3);
    assert_eq!(stop1["findings_by_class"]["high"], 1);
    assert_eq!(stop1["findings_by_class"]["performance"], 1);

    // 4. get_findings(buggy)
    let (b_findings, err, findings_val) = mcp
        .call_tool("get_findings", json!({ "capture_id": buggy_id }))
        .await;
    assert!(!err);
    logged_sizes.push(("get_findings(buggy)", b_findings));
    assert_eq!(findings_val["total_count"], 5);
    let classes: Vec<&str> = findings_val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["class"].as_str().unwrap())
        .collect();
    assert_eq!(
        classes,
        vec!["critical", "critical", "critical", "high", "performance"]
    );

    // 5. get_request("r-leak") (verifies redaction & SQL patterns)
    let (b_req, err, req_val) = mcp
        .call_tool("get_request", json!({ "request_id": "r-leak" }))
        .await;
    assert!(!err);
    logged_sizes.push(("get_request(r-leak)", b_req));
    let req_text = req_val.to_string();
    assert!(!req_text.contains("PLANTED_SECRET_HDR"));
    assert!(!req_text.contains("PLANTED_REQ_PASSWORD"));

    // 6. start_capture("fixed-express-drizzle")
    let (b_start2, err, cap2) = mcp
        .call_tool("start_capture", json!({ "label": "fixed-express-drizzle" }))
        .await;
    assert!(!err);
    logged_sizes.push(("start_capture(fixed)", b_start2));
    let fixed_id = cap2["capture_id"].as_str().unwrap().to_owned();

    // Record Express/Drizzle fixed traffic (0 findings, /api/feed batched to 1 query)
    let t1 = Utc::now().timestamp_millis() - 900;
    let f_del = mk_http(
        "f-del",
        "DELETE",
        "/api/orders/cleanup",
        "/api/orders/cleanup",
        200,
        (t1, t1 + 30),
    );
    let fq_del = mk_query(
        "fq-del",
        "c1",
        "DELETE FROM draft_orders WHERE expires_at < $1",
        "fp-del-where",
        Some(("DELETE 12", 12)),
        TxState::Idle,
        (t1 + 5, t1 + 20),
    );

    let f_swal = mk_http(
        "f-swal",
        "POST",
        "/api/invoices",
        "/api/invoices",
        422,
        (t1 + 50, t1 + 80),
    );
    let mut fq_swal = mk_query(
        "fq-swal",
        "c1",
        "INSERT INTO invoices (id) VALUES ($1)",
        "fp-ins-inv",
        None,
        TxState::Failed,
        (t1 + 55, t1 + 70),
    );
    fq_swal.error_message = Some("null value in column total violates not-null".to_owned());

    let f_tx = mk_http(
        "f-tx",
        "POST",
        "/api/orders",
        "/api/orders",
        201,
        (t1 + 100, t1 + 170),
    );
    let fq_b = mk_query(
        "fq-b",
        "c1",
        "BEGIN",
        "fp-b",
        Some(("BEGIN", 0)),
        TxState::InTransaction,
        (t1 + 105, t1 + 108),
    );
    let fq_1 = mk_query(
        "fq-1",
        "c1",
        "INSERT INTO orders (id) VALUES ($1)",
        "fp-ins-ord",
        Some(("INSERT 0 1", 1)),
        TxState::InTransaction,
        (t1 + 110, t1 + 125),
    );
    let fq_2 = mk_query(
        "fq-2",
        "c1",
        "INSERT INTO order_items (order_id) VALUES ($1)",
        "fp-ins-item",
        Some(("INSERT 0 1", 1)),
        TxState::InTransaction,
        (t1 + 130, t1 + 145),
    );
    let fq_c = mk_query(
        "fq-c",
        "c1",
        "COMMIT",
        "fp-c",
        Some(("COMMIT", 0)),
        TxState::Idle,
        (t1 + 150, t1 + 155),
    );

    let mut f_leak = mk_http(
        "f-leak",
        "GET",
        "/api/portal/orders/42",
        "/api/portal/orders/:id",
        200,
        (t1 + 200, t1 + 230),
    );
    f_leak.response_meta.json_key_paths = vec!["id".to_owned(), "items[].publicPrice".to_owned()];

    let f_n1 = mk_http(
        "f-n1",
        "GET",
        "/api/feed",
        "/api/feed",
        200,
        (t1 + 250, t1 + 280),
    );
    let fq_batch = mk_query(
        "fq-batch",
        "c1",
        "SELECT * FROM customers WHERE id = ANY($1)",
        "fp-sel-cust-batch",
        Some(("SELECT 10", 10)),
        TxState::Idle,
        (t1 + 255, t1 + 270),
    );

    for req in [f_del, f_swal, f_tx, f_leak, f_n1] {
        daemon.sink.record_http(req).await.unwrap();
    }
    for qry in [fq_del, fq_swal, fq_b, fq_1, fq_2, fq_c, fq_batch] {
        daemon.sink.record_query(qry).await.unwrap();
    }

    // 7. stop_capture() for fixed run
    let (b_stop2, err, stop2) = mcp.call_tool("stop_capture", json!({})).await;
    assert!(!err);
    logged_sizes.push(("stop_capture(fixed)", b_stop2));
    assert_eq!(stop2["findings_by_class"]["critical"], 0);
    assert_eq!(stop2["findings_by_class"]["high"], 0);
    assert_eq!(stop2["findings_by_class"]["performance"], 0);

    // 8. compare_captures(buggy, fixed) -> proves N+1 drop and all 5 findings resolved!
    let (b_cmp, err, cmp) = mcp
        .call_tool(
            "compare_captures",
            json!({ "before": buggy_id, "after": fixed_id }),
        )
        .await;
    assert!(!err);
    logged_sizes.push(("compare_captures", b_cmp));
    assert_eq!(cmp["status"], "ok");
    assert_eq!(cmp["totals"]["findings_resolved_count"], 5);
    assert_eq!(cmp["totals"]["findings_new_count"], 0);

    let feed = cmp["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["route"] == "/api/feed")
        .expect("expected /api/feed in compare_captures");
    assert_eq!(feed["before_avg_queries_per_req"], 10.0);
    assert_eq!(feed["after_avg_queries_per_req"], 1.0);
    assert_eq!(feed["delta_avg_queries_per_req"], -9.0);

    // 8b. verify_fix(buggy, fixed) and route-scoped verify_fix(/api/feed)
    let (b_vf, err, vf) = mcp
        .call_tool(
            "verify_fix",
            json!({ "before_capture_id": buggy_id, "after_capture_id": fixed_id }),
        )
        .await;
    assert!(!err);
    logged_sizes.push(("verify_fix", b_vf));
    assert_eq!(vf["verdict"], "fixed");
    assert_eq!(vf["resolved_count"], 5);
    assert_eq!(vf["open_count"], 0);
    assert_eq!(vf["new_count"], 0);

    let (b_vf_route, err, vf_route) = mcp
        .call_tool(
            "verify_fix",
            json!({
                "before_capture_id": buggy_id,
                "after_capture_id": fixed_id,
                "route": "GET /api/feed"
            }),
        )
        .await;
    assert!(!err);
    logged_sizes.push(("verify_fix(route)", b_vf_route));
    assert_eq!(vf_route["verdict"], "fixed");
    assert_eq!(vf_route["before_avg_sql"], 10.0);
    assert_eq!(vf_route["after_avg_sql"], 1.0);

    // 9. list_captures
    let (b_list, err, caps) = mcp.call_tool("list_captures", json!({ "limit": 10 })).await;
    assert!(!err);
    logged_sizes.push(("list_captures", b_list));
    assert_eq!(caps["captures"].as_array().unwrap().len(), 2);

    // Log every MCP response byte size and verify <= 4096 B.
    for (tool, size) in &logged_sizes {
        eprintln!("[MCP RESPONSE SIZE] {tool}: {size} bytes (cap={MCP_CAP_BYTES})");
        assert!(*size <= MCP_CAP_BYTES);
    }

    // Also verify CLI equivalents (`vein capture list`, `vein findings`, `vein compare --json`)
    let bin = env!("CARGO_BIN_EXE_vein");
    let cli_cmp = Command::new(bin)
        .args(["compare", &buggy_id, &fixed_id, "--json"])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(cli_cmp.status.success());
    let cli_cmp_json: Value = serde_json::from_slice(&cli_cmp.stdout).unwrap();
    assert_eq!(cli_cmp_json["totals"]["findings_resolved_count"], 5);

    let cli_findings = Command::new(bin)
        .args([
            "findings",
            "--capture",
            &buggy_id,
            "--min-severity",
            "high",
            "--json",
        ])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(cli_findings.status.success());
    let cli_findings_json: Value = serde_json::from_slice(&cli_findings.stdout).unwrap();
    assert_eq!(cli_findings_json.as_array().unwrap().len(), 4); // 3 Critical + 1 High

    let cli_cap_start = Command::new(bin)
        .args(["capture", "start", "cli-smoke", "--timeout", "30"])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(cli_cap_start.status.success());
    assert!(String::from_utf8_lossy(&cli_cap_start.stdout).contains("cli-smoke"));

    let cli_cap_list = Command::new(bin)
        .args(["capture", "list", "--json"])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(cli_cap_list.status.success());
    let cli_caps: Value = serde_json::from_slice(&cli_cap_list.stdout).unwrap();
    assert_eq!(cli_caps.as_array().unwrap().len(), 3);

    let cli_cap_stop = Command::new(bin)
        .args(["capture", "stop"])
        .current_dir(ws.path())
        .output()
        .await
        .unwrap();
    assert!(cli_cap_stop.status.success());
    assert!(String::from_utf8_lossy(&cli_cap_stop.stdout).contains("stopped capture"));

    mcp.close().await;
    daemon.shutdown().await;
}
