//! Daemon Streamable HTTP `/mcp` + query endpoints, [`DaemonMcpBackend`],
//! and `vein mcp` CLI stdio bridge runner.

use crate::capture::CaptureError;
use crate::daemon::ApiState;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use vein_core::compare::{CompareOutput, compare_captures};
use vein_core::event::{Capture, Finding, RuleClass};
use vein_mcp::bridge::{McpBridge, VEIN_VERSION_HEADER, format_print_config};
use vein_mcp::protocol::{JsonRpcRequest, JsonRpcResponse, McpServer};
use vein_mcp::{
    CaptureSummary, DEFAULT_CAPTURE_TIMEOUT_SECS, McpBackend, McpBackendError, McpStatusData,
    StartCaptureOutcome, StoredRequestDetail,
};

/// Axum sub-router mounted inside the daemon's token-authenticated API server.
pub(crate) fn mcp_and_query_routes() -> Router<ApiState> {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .route("/api/captures", get(handle_list_captures))
        .route("/api/captures/start", post(handle_start_capture))
        .route("/api/captures/stop", post(handle_stop_capture))
        .route("/api/captures/{id}/pin", post(handle_pin_capture))
        .route("/api/findings", get(handle_list_findings))
        .route("/api/requests/{id}", get(handle_get_request))
        .route("/api/compare", get(handle_compare))
}

/// Runs `vein mcp` (either printing setup snippets or starting the stdio bridge).
pub async fn run_mcp_command(start_dir: &Path, print_config: bool) -> Result<(), String> {
    if print_config {
        println!("{}", format_print_config());
        return Ok(());
    }
    let bridge = McpBridge::new(start_dir.to_path_buf()).map_err(|e| e.to_string())?;
    bridge.run_stdio().await.map_err(|e| e.to_string())
}

/// [`McpBackend`] implementation wired directly to the live Vein daemon state.
#[derive(Clone)]
pub(crate) struct DaemonMcpBackend {
    state: ApiState,
}

impl DaemonMcpBackend {
    pub(crate) fn new(state: ApiState) -> Self {
        Self { state }
    }
}

#[async_trait]
impl McpBackend for DaemonMcpBackend {
    async fn status(&self) -> Result<McpStatusData, McpBackendError> {
        let active_capture = self
            .state
            .captures
            .active_capture()
            .await
            .map_err(map_capture_err)?;
        let store = Arc::clone(&self.state.store);
        let stats = tokio::task::spawn_blocking(move || store.stats())
            .await
            .map_err(|e| McpBackendError::Internal(e.to_string()))?
            .map_err(|e| McpBackendError::Internal(e.to_string()))?;

        Ok(McpStatusData {
            daemon_alive: true,
            version: self.state.info.version.clone(),
            pid: self.state.info.pid,
            workspace_id: self.state.info.workspace_id.clone(),
            http_port: self.state.info.ports.http,
            pg_port: self.state.info.ports.pg,
            ui_port: self.state.info.ports.ui,
            upstream_app: self
                .state
                .workspace
                .config
                .upstream
                .app
                .as_deref()
                .map(vein_core::redact::redact_url_credentials),
            upstream_postgres: self
                .state
                .workspace
                .config
                .upstream
                .postgres
                .as_deref()
                .map(vein_core::redact::redact_url_credentials),
            upstream_tls: self.state.workspace.config.upstream.tls,
            active_capture,
            rolling_buffer_events: stats.rolling_event_count,
            rolling_buffer_live_bytes: stats.live_bytes,
            sql_parse_failure_count: stats
                .sql_parse_failure_count
                .max(self.state.pg_analyzer.parse_failure_count()),
        })
    }

    async fn start_capture(
        &self,
        label: &str,
        timeout_s: u64,
    ) -> Result<StartCaptureOutcome, McpBackendError> {
        self.state
            .captures
            .start_capture(label, timeout_s, &self.state.settlement)
            .await
            .map_err(map_capture_err)
    }

    async fn stop_capture(&self) -> Result<CaptureSummary, McpBackendError> {
        self.state
            .captures
            .stop_capture(&self.state.settlement)
            .await
            .map_err(map_capture_err)
    }

    async fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, McpBackendError> {
        self.state
            .captures
            .expire_if_due(Utc::now().timestamp_millis())
            .await
            .map_err(map_capture_err)?;
        let store = Arc::clone(&self.state.store);
        tokio::task::spawn_blocking(move || store.list_captures(limit))
            .await
            .map_err(|e| McpBackendError::Internal(e.to_string()))?
            .map_err(|e| McpBackendError::Internal(e.to_string()))
    }

    async fn get_findings(
        &self,
        capture_id: Option<&str>,
        min_severity: Option<RuleClass>,
    ) -> Result<Vec<Finding>, McpBackendError> {
        self.state
            .settlement
            .flush()
            .await
            .map_err(|e| McpBackendError::Unavailable(e.to_string()))?;

        let store = Arc::clone(&self.state.store);
        let cap_owned = capture_id.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            if let Some(cid) = cap_owned.as_deref()
                && store
                    .get_capture(cid)
                    .map_err(|e| McpBackendError::Internal(e.to_string()))?
                    .is_none()
            {
                return Err(McpBackendError::NotFound(format!(
                    "capture `{cid}` not found"
                )));
            }
            store
                .list_findings_filtered(cap_owned.as_deref(), min_severity)
                .map_err(|e| McpBackendError::Internal(e.to_string()))
        })
        .await
        .map_err(|e| McpBackendError::Internal(e.to_string()))?
    }

    async fn get_request(
        &self,
        request_id: &str,
    ) -> Result<Option<StoredRequestDetail>, McpBackendError> {
        let store = Arc::clone(&self.state.store);
        let req_id = request_id.to_owned();
        tokio::task::spawn_blocking(move || store.get_request_detail(&req_id))
            .await
            .map_err(|e| McpBackendError::Internal(e.to_string()))?
            .map_err(|e| McpBackendError::Internal(e.to_string()))
    }

    async fn compare_captures(
        &self,
        before: &str,
        after: &str,
    ) -> Result<CompareOutput, McpBackendError> {
        self.state
            .settlement
            .flush()
            .await
            .map_err(|e| McpBackendError::Unavailable(e.to_string()))?;

        let store = Arc::clone(&self.state.store);
        let before_id = before.to_owned();
        let after_id = after.to_owned();
        tokio::task::spawn_blocking(move || {
            let before_snap = store
                .load_capture_snapshot(&before_id)
                .map_err(|e| McpBackendError::Internal(e.to_string()))?
                .ok_or_else(|| {
                    McpBackendError::NotFound(format!("capture `{before_id}` not found"))
                })?;
            let after_snap = store
                .load_capture_snapshot(&after_id)
                .map_err(|e| McpBackendError::Internal(e.to_string()))?
                .ok_or_else(|| {
                    McpBackendError::NotFound(format!("capture `{after_id}` not found"))
                })?;
            Ok(compare_captures(&before_snap, &after_snap))
        })
        .await
        .map_err(|e| McpBackendError::Internal(e.to_string()))?
    }
}

fn map_capture_err(err: CaptureError) -> McpBackendError {
    match err {
        CaptureError::InvalidInput(m) => McpBackendError::InvalidInput(m),
        CaptureError::NoActiveCapture(detail) => {
            McpBackendError::NoActiveCapture(format!("no active capture{detail}"))
        }
        CaptureError::NotFound(id) => {
            McpBackendError::NotFound(format!("capture `{id}` not found"))
        }
        CaptureError::Settlement(e) => McpBackendError::Unavailable(e.to_string()),
        CaptureError::Store(e) => McpBackendError::Internal(e.to_string()),
        CaptureError::Join(e) => McpBackendError::Internal(e),
    }
}

async fn handle_mcp(State(state): State<ApiState>, body: Bytes) -> Response {
    let version = state.info.version.clone();
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
            return with_version_header(Json(resp).into_response(), &version);
        }
    };

    let server = McpServer::new(Arc::new(DaemonMcpBackend::new(state)));
    match server.handle(req).await {
        Some(resp) => with_version_header(
            (
                StatusCode::OK,
                [(CONTENT_TYPE, "application/json")],
                Json(resp),
            )
                .into_response(),
            &version,
        ),
        None => with_version_header(StatusCode::ACCEPTED.into_response(), &version),
    }
}

fn with_version_header(mut resp: Response, version: &str) -> Response {
    if let Ok(val) = HeaderValue::from_str(version) {
        resp.headers_mut().insert(VEIN_VERSION_HEADER, val);
    }
    resp
}

#[derive(Deserialize)]
struct ListCapturesQuery {
    limit: Option<usize>,
}

async fn handle_list_captures(
    State(state): State<ApiState>,
    Query(q): Query<ListCapturesQuery>,
) -> Response {
    let backend = DaemonMcpBackend::new(state.clone());
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let captures = match backend.list_captures(limit).await {
        Ok(captures) => captures,
        Err(err) => return backend_error_response(err),
    };
    let store = Arc::clone(&state.store);
    let ids: Vec<String> = captures.iter().map(|c| c.id.clone()).collect();
    let counts = match tokio::task::spawn_blocking(move || store.capture_counts(&ids)).await {
        Ok(Ok(counts)) => counts,
        Ok(Err(e)) => return backend_error_response(McpBackendError::Internal(e.to_string())),
        Err(e) => return backend_error_response(McpBackendError::Internal(e.to_string())),
    };
    let body: Vec<serde_json::Value> = captures
        .into_iter()
        .map(|cap| {
            let c = counts.get(&cap.id).copied().unwrap_or_default();
            let mut value = serde_json::to_value(&cap).unwrap_or(serde_json::Value::Null);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("request_count".to_owned(), c.request_count.into());
                obj.insert("findings_count".to_owned(), c.findings_count.into());
            }
            value
        })
        .collect();
    Json(body).into_response()
}

#[derive(Deserialize)]
struct StartCaptureBody {
    label: String,
    timeout_s: Option<u64>,
}

async fn handle_start_capture(
    State(state): State<ApiState>,
    Json(body): Json<StartCaptureBody>,
) -> Response {
    let backend = DaemonMcpBackend::new(state.clone());
    let timeout_s = body.timeout_s.unwrap_or(DEFAULT_CAPTURE_TIMEOUT_SECS);
    match backend.start_capture(&body.label, timeout_s).await {
        Ok(outcome) => {
            if let Some(prev) = &outcome.stopped_previous {
                crate::ui_server::routes::emit_capture_stopped(
                    &state,
                    &prev.capture_id,
                    &prev.label,
                    None,
                );
            }
            crate::ui_server::routes::emit_capture_started(
                &state,
                &outcome.capture.id,
                &outcome.capture.label,
            );
            Json(outcome).into_response()
        }
        Err(err) => backend_error_response(err),
    }
}

#[derive(Default, Deserialize)]
struct StopCaptureBody {
    #[serde(default)]
    create_flow: bool,
}

async fn handle_stop_capture(State(state): State<ApiState>, body: Bytes) -> Response {
    let opts: StopCaptureBody = if body.is_empty() {
        StopCaptureBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return backend_error_response(McpBackendError::InvalidInput(format!(
                    "invalid stop capture body: {err}"
                )));
            }
        }
    };

    let backend = DaemonMcpBackend::new(state.clone());
    let summary = match backend.stop_capture().await {
        Ok(s) => s,
        Err(err) => return backend_error_response(err),
    };

    let flow_id = if opts.create_flow {
        let store = Arc::clone(&state.store);
        let cap_id = summary.capture.id.clone();
        let label = summary.capture.label.clone();
        match tokio::task::spawn_blocking(move || {
            crate::ui_server::routes::create_flow_from_capture_sync(&*store, &cap_id, &label)
        })
        .await
        {
            Ok(Ok(id)) => id,
            Ok(Err(err)) => {
                return backend_error_response(McpBackendError::Internal(err.to_string()));
            }
            Err(err) => {
                return backend_error_response(McpBackendError::Internal(err.to_string()));
            }
        }
    } else {
        None
    };

    crate::ui_server::routes::emit_capture_stopped(
        &state,
        &summary.capture.id,
        &summary.capture.label,
        flow_id.clone(),
    );

    let mut payload = serde_json::to_value(&summary).unwrap_or_else(|_| json!({}));
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("flow_id".to_owned(), json!(flow_id));
    }
    Json(payload).into_response()
}

#[derive(Deserialize)]
struct PinCaptureBody {
    pinned: bool,
}

async fn handle_pin_capture(
    State(state): State<ApiState>,
    AxumPath(capture_id): AxumPath<String>,
    Json(body): Json<PinCaptureBody>,
) -> Response {
    let store = Arc::clone(&state.store);
    let id_clone = capture_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        let found = store.set_capture_pinned(&id_clone, body.pinned)?;
        if !found {
            return Ok(None);
        }
        store.get_capture(&id_clone)
    })
    .await;

    match res {
        Ok(Ok(Some(cap))) => Json(cap).into_response(),
        Ok(Ok(None)) => backend_error_response(McpBackendError::NotFound(format!(
            "capture `{capture_id}` not found"
        ))),
        Ok(Err(e)) => backend_error_response(McpBackendError::Internal(e.to_string())),
        Err(e) => backend_error_response(McpBackendError::Internal(e.to_string())),
    }
}

#[derive(Deserialize)]
struct FindingsQuery {
    capture_id: Option<String>,
    min_severity: Option<String>,
}

async fn handle_list_findings(
    State(state): State<ApiState>,
    Query(q): Query<FindingsQuery>,
) -> Response {
    let min_sev = match q.min_severity.as_deref() {
        None => None,
        Some(raw) => match parse_severity_param(raw) {
            Ok(c) => Some(c),
            Err(err) => return backend_error_response(err),
        },
    };
    let backend = DaemonMcpBackend::new(state);
    match backend.get_findings(q.capture_id.as_deref(), min_sev).await {
        Ok(findings) => Json(findings).into_response(),
        Err(err) => backend_error_response(err),
    }
}

async fn handle_get_request(
    State(state): State<ApiState>,
    AxumPath(request_id): AxumPath<String>,
) -> Response {
    crate::ui_server::routes::handle_get_ui_request_detail(&state, &request_id).await
}

#[derive(Deserialize)]
struct CompareQuery {
    before: String,
    after: String,
}

async fn handle_compare(State(state): State<ApiState>, Query(q): Query<CompareQuery>) -> Response {
    let backend = DaemonMcpBackend::new(state);
    match backend.compare_captures(&q.before, &q.after).await {
        Ok(diff) => Json(diff).into_response(),
        Err(err) => backend_error_response(err),
    }
}

fn parse_severity_param(raw: &str) -> Result<RuleClass, McpBackendError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(RuleClass::Critical),
        "high" => Ok(RuleClass::High),
        "performance" | "perf" => Ok(RuleClass::Performance),
        other => Err(McpBackendError::InvalidInput(format!(
            "invalid min_severity `{other}`"
        ))),
    }
}

fn backend_error_response(err: McpBackendError) -> Response {
    let status = match &err {
        McpBackendError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        McpBackendError::NotFound(_) => StatusCode::NOT_FOUND,
        McpBackendError::NoActiveCapture(_) => StatusCode::CONFLICT,
        McpBackendError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        McpBackendError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let msg = match &err {
        McpBackendError::Internal(_) => "internal server error".to_owned(),
        _ => err.to_string(),
    };
    (status, Json(json!({ "error": msg }))).into_response()
}
