use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vein_core::budget::{VerifyFixOutput, verify_fix};
use vein_core::compare::{CaptureSnapshot, CompareOutput, CompareRequestSample, compare_captures};
use vein_core::config::TlsMode;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, Finding, HttpEvent, IngestMeta, QueryEvent, RuleClass,
    TxState,
};
use vein_core::redact::redact_url_credentials;
use vein_core::view::RequestAggregates;
use vein_mcp::bridge::{McpBridge, discover_workspace_root, format_print_config};
use vein_mcp::protocol::{CallToolResult, JsonRpcRequest, McpServer};
use vein_mcp::{
    CaptureSummary, MCP_RESPONSE_CAP_BYTES, McpBackend, McpBackendError, McpStatusData,
    StartCaptureOutcome, StoredRequestDetail,
};
use vein_store::FindingsByClass;

struct MockBackend {
    captures: Vec<Capture>,
    findings: Vec<Finding>,
    request_detail: Option<StoredRequestDetail>,
    compare: CompareOutput,
    before_snapshot: CaptureSnapshot,
    after_snapshot: CaptureSnapshot,
}

#[async_trait]
impl McpBackend for MockBackend {
    async fn status(&self) -> Result<McpStatusData, McpBackendError> {
        Ok(McpStatusData {
            daemon_alive: true,
            version: vein_mcp::crate_version().to_owned(),
            pid: 42,
            workspace_id: "ws-test".to_owned(),
            http_port: 14710,
            pg_port: 15433,
            ui_port: 14711,
            upstream_app: Some("http://127.0.0.1:3000".to_owned()),
            upstream_postgres: Some(
                "postgres://app:super_secret_pw@db.example.com:5432/prod?sslmode=require&token=PLANTED_QS_TOK"
                    .to_owned(),
            ),
            upstream_tls: TlsMode::Auto,
            active_capture: self.captures.first().cloned(),
            rolling_buffer_events: 10,
            rolling_buffer_live_bytes: 4096,
            sql_parse_failure_count: 1,
        })
    }

    async fn start_capture(
        &self,
        label: &str,
        timeout_s: u64,
    ) -> Result<StartCaptureOutcome, McpBackendError> {
        Ok(StartCaptureOutcome {
            capture: Capture {
                id: "cap-new".to_owned(),
                label: label.to_owned(),
                started_ts_ms: 1_000,
                stopped_ts_ms: None,
                status: CaptureStatus::Active,
                timeout_s,
                pinned: false,
            },
            stopped_previous: None,
        })
    }

    async fn stop_capture(&self) -> Result<CaptureSummary, McpBackendError> {
        Ok(CaptureSummary {
            capture: self.captures[0].clone(),
            request_count: 5,
            query_count: 12,
            findings_by_class: FindingsByClass {
                critical: 1,
                high: 1,
                performance: 1,
            },
            top_routes: Vec::new(),
        })
    }

    async fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, McpBackendError> {
        Ok(self.captures.iter().take(limit).cloned().collect())
    }

    async fn get_findings(
        &self,
        _capture_id: Option<&str>,
        _min_severity: Option<RuleClass>,
    ) -> Result<Vec<Finding>, McpBackendError> {
        Ok(self.findings.clone())
    }

    async fn get_request(
        &self,
        _request_id: &str,
    ) -> Result<Option<StoredRequestDetail>, McpBackendError> {
        Ok(self.request_detail.clone())
    }

    async fn compare_captures(
        &self,
        _before: &str,
        _after: &str,
    ) -> Result<CompareOutput, McpBackendError> {
        Ok(self.compare.clone())
    }

    async fn verify_fix(
        &self,
        _before: &str,
        _after: &str,
        route: Option<&str>,
    ) -> Result<VerifyFixOutput, McpBackendError> {
        Ok(verify_fix(
            &self.before_snapshot,
            &self.after_snapshot,
            route,
        ))
    }
}

fn make_sample_backend(num_findings: usize, num_captures: usize, num_routes: usize) -> MockBackend {
    let mut captures = Vec::new();
    for i in 0..num_captures {
        captures.push(Capture {
            id: format!("cap-{i:03}"),
            label: format!("capture-label-{i:03}"),
            started_ts_ms: 1_000 + i64::try_from(i).unwrap_or(0) * 100,
            stopped_ts_ms: Some(1_050 + i64::try_from(i).unwrap_or(0) * 100),
            status: if i % 2 == 0 {
                CaptureStatus::AutoStopped
            } else {
                CaptureStatus::Stopped
            },
            timeout_s: 300,
            pinned: i == 0,
        });
    }

    let mut findings = Vec::new();
    for i in 0..num_findings {
        findings.push(Finding {
            id: format!("f-{i:03}"),
            capture_id: Some("cap-000".to_owned()),
            rule_id: "n-plus-one".to_owned(),
            class: RuleClass::Performance,
            method: "GET".to_owned(),
            route: format!("/api/resource/{i}/items"),
            sql_fingerprint: format!("fp-{i:03}"),
            attribution: Some(Attribution::Likely),
            summary: format!("Repeated query {i} executed 12 times in burst"),
            why: "Executes one round-trip query per item inside a loop.".to_owned(),
            fix_direction: "Batch the lookup with WHERE id = ANY($1).".to_owned(),
            evidence: json!({
                "sql_normalized": format!("SELECT * FROM items_{i} WHERE parent_id = $1"),
                "rows": 1,
                "tx_state": "idle",
            }),
            occurrences: 2,
            first_seen_ts_ms: 1_000,
            last_seen_ts_ms: 2_000,
        });
    }

    let before_reqs: Vec<CompareRequestSample> = (0..num_routes)
        .map(|i| CompareRequestSample {
            method: "GET".to_owned(),
            normalized_route: format!("/api/v1/route-{i:03}/details"),
            duration_ms: 120,
            db_total_ms: 80,
            query_count: 15,
            rows_written: 1,
        })
        .collect();
    let after_reqs: Vec<CompareRequestSample> = (0..num_routes)
        .map(|i| CompareRequestSample {
            method: "GET".to_owned(),
            normalized_route: format!("/api/v1/route-{i:03}/details"),
            duration_ms: 25,
            db_total_ms: 12,
            query_count: 2,
            rows_written: 1,
        })
        .collect();

    let before_snapshot = CaptureSnapshot {
        capture_id: "cap-before".to_owned(),
        label: "before".to_owned(),
        requests: before_reqs,
        findings: findings.iter().take(3).cloned().collect(),
    };
    let after_snapshot = CaptureSnapshot {
        capture_id: "cap-after".to_owned(),
        label: "after".to_owned(),
        requests: after_reqs,
        findings: Vec::new(),
    };
    let compare = compare_captures(&before_snapshot, &after_snapshot);

    let big_body = json!({
        "password": "PLANTED_BODY_PASSWORD_999",
        "jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature12345",
        "items": vec!["x"; 200],
    })
    .to_string();

    let req = HttpEvent {
        id: "req-1".to_owned(),
        capture_id: Some("cap-000".to_owned()),
        method: "POST".to_owned(),
        path: "/api/orders?token=PLANTED_PATH_TOKEN".to_owned(),
        normalized_route: "/api/orders".to_owned(),
        query_string: Some("token=PLANTED_QS_TOKEN&ok=1".to_owned()),
        status: 200,
        start_ts_ms: 1_000,
        end_ts_ms: 1_100,
        duration_ms: 100,
        request_headers: vec![
            (
                "authorization".to_owned(),
                "Bearer PLANTED_HDR_SECRET".to_owned(),
            ),
            ("x-custom-id".to_owned(), "req-abc".to_owned()),
        ],
        response_headers: vec![
            (
                "set-cookie".to_owned(),
                "sid=PLANTED_COOKIE_SECRET".to_owned(),
            ),
            ("content-type".to_owned(), "application/json".to_owned()),
        ],
        request_body: Some(big_body.clone()),
        response_body: Some(big_body),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };

    let mut queries = Vec::new();
    for i in 0..5 {
        queries.push(QueryEvent {
            id: format!("q-{i}"),
            capture_id: Some("cap-000".to_owned()),
            connection_id: "c1".to_owned(),
            request_id: Some("req-1".to_owned()),
            attribution: Attribution::Likely,
            sql_normalized: "SELECT * FROM items WHERE order_id = $1".to_owned(),
            sql_fingerprint: "fp-items".to_owned(),
            param_count: 1,
            param_types: Some(vec![23]),
            params_redacted: vec!["[REDACTED]".to_owned()],
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 1_010 + i * 5,
            end_ts_ms: 1_014 + i * 5,
            duration_ms: 4,
            traceparent: None,
            meta: IngestMeta::default(),
        });
    }

    MockBackend {
        captures,
        findings,
        request_detail: Some(StoredRequestDetail {
            request: req,
            aggregates: RequestAggregates {
                http_total_ms: 100,
                db_total_ms: 20,
                query_count: 5,
                rows_read: 5,
                rows_written: 0,
                final_tx_state: TxState::Idle,
            },
            twin: None,
            queries,
        }),
        compare,
        before_snapshot,
        after_snapshot,
    }
}

async fn call_mcp_tool(server: &McpServer, id: u64, name: &str, args: Value) -> (usize, Value) {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".to_owned(),
        id: Some(json!(id)),
        method: "tools/call".to_owned(),
        params: Some(json!({ "name": name, "arguments": args })),
    };
    let Some(resp) = server.handle(req).await else {
        panic!("expected RPC response");
    };
    let raw_bytes = match serde_json::to_vec(&resp) {
        Ok(bytes) => bytes.len(),
        Err(err) => panic!("serialize rpc response: {err}"),
    };
    assert!(
        raw_bytes <= MCP_RESPONSE_CAP_BYTES,
        "tool `{name}` response exceeded 4 KB cap: {raw_bytes} bytes"
    );
    let Some(res_val) = resp.result else {
        panic!("missing RPC result: {:?}", resp.error);
    };
    let result: CallToolResult = match serde_json::from_value(res_val) {
        Ok(r) => r,
        Err(err) => panic!("decode CallToolResult: {err}"),
    };
    assert!(
        !result.is_error,
        "unexpected tool error: {}",
        result.content[0].text
    );
    let parsed: Value = match serde_json::from_str(&result.content[0].text) {
        Ok(v) => v,
        Err(err) => panic!("parse tool JSON: {err}"),
    };
    (raw_bytes, parsed)
}

#[tokio::test]
async fn tools_list_exposes_exact_eight_tools() {
    let backend = Arc::new(make_sample_backend(1, 1, 1));
    let server = McpServer::new(backend);

    let resp = server
        .handle(JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(json!(1)),
            method: "tools/list".to_owned(),
            params: None,
        })
        .await
        .unwrap();

    let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
    assert_eq!(tools.len(), 8);
    let names: BTreeSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected: BTreeSet<&str> = [
        "get_status",
        "start_capture",
        "stop_capture",
        "get_findings",
        "get_request",
        "compare_captures",
        "list_captures",
        "verify_fix",
    ]
    .into_iter()
    .collect();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn verify_fix_tool_returns_verdict_and_stays_under_4kb() {
    let backend = Arc::new(make_sample_backend(20, 2, 20));
    let server = McpServer::new(backend);

    let (bytes, val) = call_mcp_tool(
        &server,
        77,
        "verify_fix",
        json!({
            "before_capture_id": "cap-before",
            "after_capture_id": "cap-after",
            "route": "GET /api/v1/route-000/details"
        }),
    )
    .await;
    assert!(bytes <= MCP_RESPONSE_CAP_BYTES);
    assert_eq!(val["verdict"], "fixed");
    assert_eq!(val["route"], "GET /api/v1/route-000/details");
    assert_eq!(val["before_avg_sql"], 15.0);
    assert_eq!(val["after_avg_sql"], 2.0);
}

#[tokio::test]
async fn paginated_tools_stay_under_4kb_and_traverse_all_items_via_cursor() {
    let backend = Arc::new(make_sample_backend(18, 45, 22));
    let server = McpServer::new(backend);

    // 1. Paginate all 18 findings
    let mut collected_findings = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let args = match cursor.as_deref() {
            Some(c) => json!({ "capture_id": "cap-000", "cursor": c }),
            None => json!({ "capture_id": "cap-000" }),
        };
        let (bytes, page) = call_mcp_tool(&server, 10 + pages, "get_findings", args).await;
        assert!(bytes <= MCP_RESPONSE_CAP_BYTES);
        for item in page["findings"].as_array().unwrap() {
            collected_findings.push(item["id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(pages > 1, "expected multiple pages for 18 findings");
    assert_eq!(collected_findings.len(), 18);

    // 2. Paginate all 45 captures
    let mut collected_captures = Vec::new();
    let mut cap_cursor: Option<String> = None;
    let mut cap_pages = 0;
    loop {
        let args = match cap_cursor.as_deref() {
            Some(c) => json!({ "limit": 50, "cursor": c }),
            None => json!({ "limit": 50 }),
        };
        let (bytes, page) = call_mcp_tool(&server, 50 + cap_pages, "list_captures", args).await;
        assert!(bytes <= MCP_RESPONSE_CAP_BYTES);
        for item in page["captures"].as_array().unwrap() {
            collected_captures.push(item["id"].as_str().unwrap().to_owned());
        }
        cap_pages += 1;
        cap_cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cap_cursor.is_none() {
            break;
        }
    }
    assert!(cap_pages > 1, "expected multiple pages for 45 captures");
    assert_eq!(collected_captures.len(), 45);

    // 3. Paginate all 22 compare_captures routes
    let mut collected_routes = Vec::new();
    let mut cmp_cursor: Option<String> = None;
    let mut cmp_pages = 0;
    loop {
        let args = match cmp_cursor.as_deref() {
            Some(c) => json!({ "before": "cap-before", "after": "cap-after", "cursor": c }),
            None => json!({ "before": "cap-before", "after": "cap-after" }),
        };
        let (bytes, page) = call_mcp_tool(&server, 90 + cmp_pages, "compare_captures", args).await;
        assert!(bytes <= MCP_RESPONSE_CAP_BYTES);
        for item in page["routes"].as_array().unwrap() {
            collected_routes.push(item["route"].as_str().unwrap().to_owned());
        }
        cmp_pages += 1;
        cmp_cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cmp_cursor.is_none() {
            break;
        }
    }
    assert!(cmp_pages > 1, "expected multiple pages for 22 routes");
    assert_eq!(collected_routes.len(), 22);
}

#[tokio::test]
async fn get_status_and_get_request_redact_all_secrets_and_cap_size() {
    let backend = Arc::new(make_sample_backend(1, 1, 1));
    let server = McpServer::new(backend);

    let (status_bytes, status_val) = call_mcp_tool(&server, 1, "get_status", json!({})).await;
    assert!(status_bytes <= MCP_RESPONSE_CAP_BYTES);
    let status_str = status_val.to_string();
    assert!(!status_str.contains("super_secret_pw"));
    assert!(!status_str.contains("PLANTED_QS_TOK"));
    assert!(status_str.contains("[REDACTED]"));

    let (req_bytes, req_val) =
        call_mcp_tool(&server, 2, "get_request", json!({ "request_id": "req-1" })).await;
    assert!(req_bytes <= MCP_RESPONSE_CAP_BYTES);
    let req_str = req_val.to_string();
    for secret in [
        "PLANTED_BODY_PASSWORD_999",
        "signature12345",
        "PLANTED_PATH_TOKEN",
        "PLANTED_QS_TOKEN",
        "PLANTED_HDR_SECRET",
        "PLANTED_COOKIE_SECRET",
    ] {
        assert!(
            !req_str.contains(secret),
            "secret `{secret}` leaked in get_request response: {req_str}"
        );
    }
    assert_eq!(req_val["sql_patterns"][0]["count"], 5);
    assert_eq!(
        redact_url_credentials("postgres://user:pass@localhost:5432/db?token=xyz"),
        "postgres://user:[REDACTED]@localhost:5432/db?token=[REDACTED]"
    );
}

#[tokio::test]
async fn bridge_returns_run_vein_start_error_when_down_and_catches_version_mismatch() {
    let dir = tempdir().unwrap();
    let nested = dir.path().join("apps").join("api");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(dir.path().join(".git")).unwrap();

    let discovered = discover_workspace_root(&nested);
    assert_eq!(discovered.workspace_root, dir.path());

    // 1. No daemon running -> clear MCP tool error "run `vein start` in <path>"
    let bridge = McpBridge::new(nested.clone()).unwrap();
    let resp = bridge
        .dispatch_request(JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(json!(1)),
            method: "tools/call".to_owned(),
            params: Some(json!({ "name": "get_status", "arguments": {} })),
        })
        .await
        .unwrap();
    let tool_res: CallToolResult = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert!(tool_res.is_error);
    let err_text = &tool_res.content[0].text;
    assert!(
        err_text.contains("run `vein start` in")
            && err_text.contains(&dir.path().display().to_string()),
        "unexpected daemon-down message: {err_text}"
    );

    // 2. Mock HTTP listener returning mismatched version
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{}"}],"isError":false}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-vein-version: 9.9.9\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    std::fs::create_dir_all(dir.path().join(".vein")).unwrap();
    std::fs::write(
        dir.path().join(".vein").join("daemon.json"),
        json!({
            "version": "9.9.9",
            "token": "tok",
            "ports": { "ui": port }
        })
        .to_string(),
    )
    .unwrap();

    let mismatch_resp = bridge
        .dispatch_request(JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(json!(2)),
            method: "tools/call".to_owned(),
            params: Some(json!({ "name": "get_status", "arguments": {} })),
        })
        .await
        .unwrap();
    let mismatch_res: CallToolResult =
        serde_json::from_value(mismatch_resp.result.unwrap()).unwrap();
    assert!(mismatch_res.is_error);
    assert!(
        mismatch_res.content[0].text.contains("version mismatch"),
        "expected version mismatch error, got: {}",
        mismatch_res.content[0].text
    );
    server_task.await.unwrap();

    // 3. --print-config includes Claude Code, Cursor, and Antigravity
    let cfg_text = format_print_config();
    assert!(cfg_text.contains("Claude Code"));
    assert!(cfg_text.contains("Cursor"));
    assert!(cfg_text.contains("Antigravity"));
}
