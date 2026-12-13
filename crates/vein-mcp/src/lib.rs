//! MCP Streamable HTTP server, 8 token-bounded tools, and thin stdio bridge for Vein.

pub mod bridge;
pub mod protocol;
pub mod tools;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vein_core::budget::VerifyFixOutput;
use vein_core::compare::CompareOutput;
use vein_core::config::TlsMode;
pub use vein_core::event::{Capture, CaptureStatus, Finding, RuleClass};
pub use vein_store::{CaptureSummary, Store, StoredRequestDetail};

/// Hard maximum serialized byte size for MCP tool responses (~4 KB).
pub const MCP_RESPONSE_CAP_BYTES: usize = 4_096;

/// Default capture window timeout in seconds (5 minutes).
pub const DEFAULT_CAPTURE_TIMEOUT_SECS: u64 = 300;

/// Maximum allowed capture window timeout in seconds (24 hours).
pub const MAX_CAPTURE_TIMEOUT_SECS: u64 = 86_400;

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Notice returned when `start_capture` stops a previously active capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppedCaptureNotice {
    pub capture_id: String,
    pub label: String,
}

/// Result of starting a new capture window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartCaptureOutcome {
    pub capture: Capture,
    pub stopped_previous: Option<StoppedCaptureNotice>,
}

/// Daemon status snapshot consumed by the `get_status` MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpStatusData {
    pub daemon_alive: bool,
    pub version: String,
    pub pid: u32,
    pub workspace_id: String,
    pub http_port: u16,
    pub pg_port: u16,
    pub ui_port: u16,
    pub upstream_app: Option<String>,
    pub upstream_postgres: Option<String>,
    pub upstream_tls: TlsMode,
    pub active_capture: Option<Capture>,
    pub rolling_buffer_events: u64,
    pub rolling_buffer_live_bytes: u64,
    pub sql_parse_failure_count: u64,
}

/// Errors returned by [`McpBackend`] implementations.
#[derive(Debug, Error)]
pub enum McpBackendError {
    #[error("invalid argument: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    NoActiveCapture(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("internal backend error: {0}")]
    Internal(String),
}

/// Asynchronous boundary used by [`protocol::McpServer`] to query or control the Vein daemon.
#[async_trait]
pub trait McpBackend: Send + Sync {
    async fn status(&self) -> Result<McpStatusData, McpBackendError>;
    async fn start_capture(
        &self,
        label: &str,
        timeout_s: u64,
    ) -> Result<StartCaptureOutcome, McpBackendError>;
    async fn stop_capture(&self) -> Result<CaptureSummary, McpBackendError>;
    async fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, McpBackendError>;
    async fn get_findings(
        &self,
        capture_id: Option<&str>,
        min_severity: Option<RuleClass>,
    ) -> Result<Vec<Finding>, McpBackendError>;
    async fn get_request(
        &self,
        request_id: &str,
    ) -> Result<Option<StoredRequestDetail>, McpBackendError>;
    async fn compare_captures(
        &self,
        before: &str,
        after: &str,
    ) -> Result<CompareOutput, McpBackendError>;
    async fn verify_fix(
        &self,
        before: &str,
        after: &str,
        route: Option<&str>,
    ) -> Result<VerifyFixOutput, McpBackendError>;
}
