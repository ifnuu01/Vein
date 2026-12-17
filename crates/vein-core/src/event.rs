//! Core event model, findings, captures, and `EventSink` trait.

use crate::sql::{SqlCommenter, SqlFacts};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Severity class of a runtime finding, ordered from most severe to least severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleClass {
    Critical,
    High,
    Performance,
}

impl RuleClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Performance => "performance",
        }
    }
}

impl fmt::Display for RuleClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Confidence level when attributing a SQL query to an HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Attribution {
    Exact,
    Likely,
    Ambiguous,
    Background,
}

impl Attribution {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Likely => "likely",
            Self::Ambiguous => "ambiguous",
            Self::Background => "background",
        }
    }
}

/// PostgreSQL transaction status reported in `ReadyForQuery` (`I` / `T` / `E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxState {
    Idle,
    InTransaction,
    Failed,
}

impl TxState {
    #[must_use]
    pub const fn as_pg_byte(self) -> u8 {
        match self {
            Self::Idle => b'I',
            Self::InTransaction => b'T',
            Self::Failed => b'E',
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::InTransaction => "in_transaction",
            Self::Failed => "failed",
        }
    }
}

/// Classification of the rule/pattern that triggered a redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPattern {
    SensitiveHeader,
    SensitiveFieldName,
    QueryParamToken,
    Jwt,
    StripeKey,
    AwsAccessKey,
    SlackToken,
    GithubToken,
    SqlBindParam,
}

/// Where within an event a redaction hit occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionTarget {
    RequestHeader,
    ResponseHeader,
    QueryString,
    RequestBody,
    ResponseBody,
    SqlParams,
    SqlError,
}

/// Single redaction hit containing only location and pattern metadata (never raw values).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RedactionHit {
    pub target: RedactionTarget,
    pub location: String,
    pub pattern: RedactionPattern,
}

/// Summary of redactions applied to an event. Never stores raw secret values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub hits: Vec<RedactionHit>,
}

impl RedactionReport {
    #[must_use]
    pub const fn new() -> Self {
        Self { hits: Vec::new() }
    }

    pub fn push(
        &mut self,
        target: RedactionTarget,
        location: impl Into<String>,
        pattern: RedactionPattern,
    ) {
        self.hits.push(RedactionHit {
            target,
            location: location.into(),
            pattern,
        });
    }

    pub fn merge(&mut self, other: Self) {
        self.hits.extend(other.hits);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.hits.len()
    }
}

/// Byte size recorded for a top-level or nested JSON field path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSize {
    pub path: String,
    pub bytes: usize,
}

/// Metadata captured during ingest before bodies are truncated or redacted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestMeta {
    /// Unique JSON key paths across all depths (arrays collapsed to `[]`, capped at 1,000).
    pub json_key_paths: Vec<String>,
    /// Top 20 largest JSON field sizes in bytes.
    pub field_sizes: Vec<FieldSize>,
    /// Total raw body size in bytes prior to truncation.
    pub body_bytes: u64,
    /// True when the streaming JSON scanner hit its 20 MB cap.
    pub scan_truncated: bool,
    /// Structured redaction hits (locations and pattern kinds only, never values).
    pub redaction_report: RedactionReport,
    /// Optional HMAC-SHA256 of SQL bind parameters using an ephemeral per-daemon key.
    pub params_hmac: Option<String>,
    /// Cached structural SQL AST facts extracted prior to normalization (metadata only, never values).
    #[serde(default)]
    pub sql_facts: Option<SqlFacts>,
    /// Trailing `sqlcommenter` attributes (`route`, `controller`, `traceparent`, etc.) extracted prior to normalization.
    #[serde(default)]
    pub sqlcommenter: Option<SqlCommenter>,
    /// Optional database engine dialect tag (e.g. `"mysql"`; omitted/`None` for PostgreSQL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_dialect: Option<String>,
}

/// Recorded HTTP request/response event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpEvent {
    pub id: String,
    pub capture_id: Option<String>,
    pub method: String,
    pub path: String,
    pub normalized_route: String,
    pub query_string: Option<String>,
    pub status: u16,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub duration_ms: u64,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    pub request_meta: IngestMeta,
    pub response_meta: IngestMeta,
    pub traceparent: Option<String>,
}

/// Recorded PostgreSQL query event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryEvent {
    pub id: String,
    pub capture_id: Option<String>,
    pub connection_id: String,
    pub request_id: Option<String>,
    pub attribution: Attribution,
    pub sql_normalized: String,
    pub sql_fingerprint: String,
    pub param_count: usize,
    pub param_types: Option<Vec<u32>>,
    pub params_redacted: Vec<String>,
    pub command_tag: Option<String>,
    pub rows_affected: Option<u64>,
    pub tx_state: TxState,
    pub error_message: Option<String>,
    pub parse_failed: bool,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub duration_ms: u64,
    pub traceparent: Option<String>,
    pub meta: IngestMeta,
}

/// Recorded Redis command telemetry (never stores raw command/response values or credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisEvent {
    pub id: String,
    pub capture_id: Option<String>,
    pub connection_id: String,
    pub request_id: Option<String>,
    pub attribution: Attribution,
    pub command: String,
    pub key_redacted: Option<String>,
    pub key_pattern: Option<String>,
    pub payload_bytes: u64,
    pub has_ttl: bool,
    pub has_count: bool,
    pub is_hit: Option<bool>,
    pub error_message: Option<String>,
    pub start_ts_ms: i64,
    pub end_ts_ms: i64,
    pub duration_ms: u64,
}

/// Recorded database connection transaction-state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionStateEvent {
    pub id: String,
    pub capture_id: Option<String>,
    pub connection_id: String,
    pub tx_state: TxState,
    pub ts_ms: i64,
}

/// Recorded frontend UI origin event captured by the Vein Browser Bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeOrigin {
    pub id: String,
    pub trace_id: String,
    pub capture_id: Option<String>,
    pub page: String,
    pub action: String,
    pub element: String,
    pub component: Option<String>,
    pub call_site: Option<String>,
    pub dom_effect: Option<String>,
    pub ts_ms: i64,
}

/// Runtime audit finding persisted and surfaced via CLI, UI, and MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    /// `None` denotes a rolling-buffer finding (stored with a non-null sentinel in SQLite).
    pub capture_id: Option<String>,
    pub rule_id: String,
    pub class: RuleClass,
    #[serde(default)]
    pub method: String,
    pub route: String,
    pub sql_fingerprint: String,
    pub attribution: Option<Attribution>,
    pub summary: String,
    pub why: String,
    pub fix_direction: String,
    pub evidence: serde_json::Value,
    pub occurrences: u64,
    pub first_seen_ts_ms: i64,
    pub last_seen_ts_ms: i64,
}

impl Finding {
    /// Canonical endpoint label (`"METHOD /route"` or `route` for background findings).
    #[must_use]
    pub fn endpoint(&self) -> String {
        format_endpoint(&self.method, &self.route)
    }
}

/// Formats an HTTP method and normalized route into a canonical endpoint key (`"METHOD /route"`).
/// When `method` is empty (e.g. background queries or legacy rows), returns `route`.
#[must_use]
pub fn format_endpoint(method: &str, route: &str) -> String {
    let trimmed = method.trim();
    if trimmed.is_empty() {
        route.to_owned()
    } else {
        let upper = trimmed.to_ascii_uppercase();
        if route.starts_with(&upper) && route.as_bytes().get(upper.len()) == Some(&b' ') {
            route.to_owned()
        } else {
            format!("{upper} {route}")
        }
    }
}

/// Lifecycle status of a capture window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureStatus {
    Active,
    Stopped,
    AutoStopped,
}

impl CaptureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stopped => "stopped",
            Self::AutoStopped => "auto-stopped",
        }
    }
}

impl fmt::Display for CaptureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Named capture window that can optionally be pinned to prevent pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub id: String,
    pub label: String,
    pub started_ts_ms: i64,
    pub stopped_ts_ms: Option<i64>,
    pub status: CaptureStatus,
    pub timeout_s: u64,
    pub pinned: bool,
}

/// Errors emitted by an [`EventSink`].
#[derive(Debug, Error)]
pub enum SinkError {
    #[error("event sink is closed")]
    Closed,
    #[error("failed to persist event: {0}")]
    Storage(String),
}

/// Asynchronous boundary used by protocol proxies to emit captured events.
#[async_trait]
pub trait EventSink: Send + Sync {
    async fn record_http(&self, event: HttpEvent) -> Result<(), SinkError>;
    async fn record_query(&self, event: QueryEvent) -> Result<(), SinkError>;
    async fn record_connection_state(&self, event: ConnectionStateEvent) -> Result<(), SinkError>;

    /// Records a redacted Redis command event. Default implementation is a no-op so
    /// existing non-Redis sinks remain source-compatible.
    async fn record_redis(&self, _event: RedisEvent) -> Result<(), SinkError> {
        Ok(())
    }
}
