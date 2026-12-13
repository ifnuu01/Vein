//! Daemon Streamable HTTP `/mcp` + query endpoints, [`DaemonMcpBackend`],
//! and `vein mcp` CLI stdio bridge runner.

mod http;

pub(crate) use http::mcp_and_query_routes;

use crate::capture::CaptureError;
use crate::daemon::ApiState;
use async_trait::async_trait;
use chrono::Utc;
use std::path::Path;
use std::sync::Arc;
use vein_core::budget::{VerifyFixOutput, verify_fix};
use vein_core::compare::{CaptureSnapshot, CompareOutput, compare_captures};
use vein_core::event::{Capture, Finding, RuleClass};
use vein_mcp::bridge::{McpBridge, format_print_config};
use vein_mcp::{
    CaptureSummary, McpBackend, McpBackendError, McpStatusData, StartCaptureOutcome,
    StoredRequestDetail,
};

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

    async fn load_before_after_snapshots(
        &self,
        before: &str,
        after: &str,
    ) -> Result<(CaptureSnapshot, CaptureSnapshot), McpBackendError> {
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
            Ok((before_snap, after_snap))
        })
        .await
        .map_err(|e| McpBackendError::Internal(e.to_string()))?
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
        let (before_snap, after_snap) = self.load_before_after_snapshots(before, after).await?;
        Ok(compare_captures(&before_snap, &after_snap))
    }

    async fn verify_fix(
        &self,
        before: &str,
        after: &str,
        route: Option<&str>,
    ) -> Result<VerifyFixOutput, McpBackendError> {
        let (before_snap, after_snap) = self.load_before_after_snapshots(before, after).await?;
        Ok(verify_fix(&before_snap, &after_snap, route))
    }
}

pub(super) fn map_capture_err(err: CaptureError) -> McpBackendError {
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
