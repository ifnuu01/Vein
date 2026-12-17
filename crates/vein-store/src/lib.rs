//! SQLite persistence layer, schema migrations, rolling-buffer pruning, and
//! [`Store`] trait for Vein.
//!
//! Every write method accepts only redacted event wrappers from
//! [`vein_core::redact`], making unredacted disk writes impossible by
//! construction.

mod captures;
mod migrations;
mod settlement;
mod sqlite;

pub use sqlite::SqliteStore;
pub use sqlite::flows::{FeatureFlowRecord, FlowCaptureStatus, UpsertFeatureFlow};
pub use sqlite::ui_queries::{
    AttributionMix, RequestListItem, RequestListQuery, RequestsPage, StatusClass, UiRequestDetail,
};
pub use sqlite::workspace_map::{
    BackgroundMapNode, EdgeAttributionMix, EndpointMapNode, MapEdge, MapEdgeKind, MapFindingNode,
    TableMapNode, WorkspaceMap,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vein_core::compare::CaptureSnapshot;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, ConnectionStateEvent, FeOrigin, Finding, HttpEvent,
    QueryEvent, RedisEvent, RuleClass,
};
use vein_core::redact::{RedactedHttpEvent, RedactedQueryEvent};
use vein_core::view::{CandidateScore, RequestAggregates, TwinMetadata};

/// Non-null sentinel stored in `findings.capture_id` for rolling-buffer findings.
///
/// SQLite treats `NULL != NULL` inside `UNIQUE` constraints, which would break
/// `ON CONFLICT(capture_id, rule_id, method, route, sql_fingerprint) DO UPDATE`
/// idempotency if rolling-buffer findings used `NULL`.
pub const ROLLING_CAPTURE_SENTINEL: &str = "";

/// Default retention window for non-pinned rolling-buffer events (24 hours).
pub const DEFAULT_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1_000;

/// Default maximum non-pinned event count in the rolling buffer.
pub const DEFAULT_MAX_EVENTS: u64 = 50_000;

/// Default maximum live SQLite byte size before size-based pruning (200 MB).
pub const DEFAULT_MAX_LIVE_BYTES: u64 = 200 * 1024 * 1024;

/// Default batch size deleted per iteration during live-size pruning.
pub const DEFAULT_PRUNE_BATCH_SIZE: usize = 500;

/// Typed errors returned by [`Store`] operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("store lock poisoned")]
    LockPoisoned,
    #[error("integer conversion error: {0}")]
    IntConversion(#[from] std::num::TryFromIntError),
    #[error("corrupt enum value `{value}` in column `{column}`")]
    InvalidEnum { column: &'static str, value: String },
    #[error("capture `{id}` is pinned; unpin first")]
    CapturePinned { id: String },
    #[error("invalid pagination cursor")]
    InvalidCursor,
}

/// Retention policy enforced by [`Store::prune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruningPolicy {
    pub max_age_ms: i64,
    pub max_events: u64,
    pub max_live_bytes: u64,
    pub batch_size: usize,
}

impl Default for PruningPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: DEFAULT_MAX_AGE_MS,
            max_events: DEFAULT_MAX_EVENTS,
            max_live_bytes: DEFAULT_MAX_LIVE_BYTES,
            batch_size: DEFAULT_PRUNE_BATCH_SIZE,
        }
    }
}

/// Summary metrics reported by [`Store::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    pub request_count: u64,
    pub query_count: u64,
    pub connection_state_count: u64,
    pub finding_count: u64,
    pub rolling_event_count: u64,
    pub sql_parse_failure_count: u64,
    pub live_bytes: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub page_size: u64,
}

/// Report returned by [`Store::prune`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub deleted_by_age: u64,
    pub deleted_by_count: u64,
    pub deleted_by_size: u64,
    pub live_bytes_before: u64,
    pub live_bytes_after: u64,
    pub vacuumed: bool,
}

/// HTTP request loaded from storage together with its persisted settlement metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRequest {
    pub event: HttpEvent,
    pub settled: bool,
    pub aggregates: RequestAggregates,
    pub twin: Option<TwinMetadata>,
}

/// SQL query loaded from storage together with its settlement state and candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredQuery {
    pub event: QueryEvent,
    pub settled: bool,
    pub candidates: Vec<CandidateScore>,
}

/// Bounded slice of requests, queries, and connection states loaded for settlement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettlementWindowData {
    pub requests: Vec<StoredRequest>,
    pub queries: Vec<StoredQuery>,
    pub connection_states: Vec<ConnectionStateEvent>,
}

/// Persisted correlation update for a single HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledRequestUpdate {
    pub request_id: String,
    pub aggregates: RequestAggregates,
    pub twin: Option<TwinMetadata>,
}

/// Persisted correlation update for a single SQL query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledQueryUpdate {
    pub query_id: String,
    pub request_id: Option<String>,
    pub attribution: Attribution,
    pub candidates: Vec<CandidateScore>,
}

/// Summary counts of findings broken down by severity class.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsByClass {
    pub critical: u64,
    pub high: u64,
    pub performance: u64,
}

/// Top route load summary returned by `stop_capture`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteLoadSummary {
    pub route: String,
    pub request_count: u64,
    pub query_count: u64,
    pub avg_queries_per_req: f64,
    pub total_duration_ms: u64,
    pub max_duration_ms: u64,
}

/// Request and finding totals of one capture, for the capture list (`GET /api/captures`).
/// `request_count` counts every request recorded in the capture, the same set compare and
/// `capture_summary` count; `findings_count` counts finding rows of that capture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCounts {
    pub request_count: u64,
    pub findings_count: u64,
}

/// Concise capture summary returned by `stop_capture`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub capture: Capture,
    pub request_count: u64,
    pub query_count: u64,
    pub findings_by_class: FindingsByClass,
    pub top_routes: Vec<RouteLoadSummary>,
}

/// Complete redacted request detail loaded for `get_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRequestDetail {
    pub request: HttpEvent,
    pub aggregates: RequestAggregates,
    pub twin: Option<TwinMetadata>,
    pub queries: Vec<QueryEvent>,
}

/// Complete redacted capture bundle loaded for OTLP trace export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureTraceData {
    pub capture: Capture,
    pub requests: Vec<HttpEvent>,
    pub queries: Vec<QueryEvent>,
    pub findings: Vec<Finding>,
}

/// Storage abstraction implemented by [`SqliteStore`] (disk or in-memory).
pub trait Store: Send + Sync {
    fn insert_request(&self, event: &RedactedHttpEvent) -> Result<(), StoreError>;
    fn insert_query(&self, event: &RedactedQueryEvent) -> Result<(), StoreError>;
    fn insert_connection_state(&self, event: &ConnectionStateEvent) -> Result<(), StoreError>;
    fn insert_fe_origin(&self, origin: &FeOrigin) -> Result<(), StoreError>;
    fn list_fe_origins(
        &self,
        capture_id: Option<&str>,
        trace_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<FeOrigin>, StoreError>;
    fn upsert_finding(&self, finding: &Finding) -> Result<(), StoreError>;
    fn upsert_findings(&self, findings: &[Finding]) -> Result<(), StoreError>;
    fn create_capture(&self, capture: &Capture) -> Result<(), StoreError>;
    fn stop_capture(
        &self,
        capture_id: &str,
        stopped_ts_ms: i64,
        status: CaptureStatus,
    ) -> Result<bool, StoreError>;
    fn mark_stale_active_captures_stopped(&self, stopped_ts_ms: i64) -> Result<u64, StoreError>;
    fn get_capture(&self, capture_id: &str) -> Result<Option<Capture>, StoreError>;
    fn get_active_capture(&self) -> Result<Option<Capture>, StoreError>;
    fn set_capture_pinned(&self, capture_id: &str, pinned: bool) -> Result<bool, StoreError>;
    fn rename_capture(&self, capture_id: &str, label: &str) -> Result<Option<Capture>, StoreError>;
    fn delete_capture(&self, capture_id: &str) -> Result<bool, StoreError>;
    fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, StoreError>;
    fn list_findings(&self, capture_id: Option<&str>) -> Result<Vec<Finding>, StoreError>;
    fn list_findings_filtered(
        &self,
        capture_id: Option<&str>,
        min_severity: Option<RuleClass>,
    ) -> Result<Vec<Finding>, StoreError>;
    fn get_request(&self, id: &str) -> Result<Option<HttpEvent>, StoreError>;
    fn get_request_detail(&self, id: &str) -> Result<Option<StoredRequestDetail>, StoreError>;
    fn get_ui_request_detail(&self, id: &str) -> Result<Option<UiRequestDetail>, StoreError>;
    fn list_requests_page(&self, query: &RequestListQuery) -> Result<RequestsPage, StoreError>;
    fn build_workspace_map(&self, capture_id: Option<&str>) -> Result<WorkspaceMap, StoreError>;
    fn list_flows(&self, limit: usize) -> Result<Vec<FeatureFlowRecord>, StoreError>;
    fn get_flow(&self, id: &str) -> Result<Option<FeatureFlowRecord>, StoreError>;
    fn upsert_flow(&self, flow: &UpsertFeatureFlow) -> Result<FeatureFlowRecord, StoreError>;
    fn delete_flow(&self, id: &str) -> Result<bool, StoreError>;
    fn capture_summary(&self, capture_id: &str) -> Result<Option<CaptureSummary>, StoreError>;
    /// Totals for many captures in two grouped queries; captures without rows are absent.
    fn capture_counts(
        &self,
        capture_ids: &[String],
    ) -> Result<std::collections::HashMap<String, CaptureCounts>, StoreError>;
    fn load_capture_snapshot(
        &self,
        capture_id: &str,
    ) -> Result<Option<CaptureSnapshot>, StoreError>;
    fn load_capture_trace_data(
        &self,
        capture_id: &str,
    ) -> Result<Option<CaptureTraceData>, StoreError>;
    fn latest_unsettled_end_ts(&self) -> Result<Option<i64>, StoreError>;
    fn unsettled_window_bounds(
        &self,
        cutoff_ms: i64,
        limit: usize,
    ) -> Result<Option<(i64, i64)>, StoreError>;
    fn load_settlement_window(
        &self,
        start_ts_ms: i64,
        end_ts_ms: i64,
        limit: usize,
    ) -> Result<SettlementWindowData, StoreError>;
    fn apply_settlement_updates(
        &self,
        request_updates: &[SettledRequestUpdate],
        query_updates: &[SettledQueryUpdate],
        settled_at_ms: i64,
    ) -> Result<(), StoreError>;
    fn get_request_settlement(
        &self,
        id: &str,
    ) -> Result<Option<(RequestAggregates, Option<TwinMetadata>, bool)>, StoreError>;
    fn stats(&self) -> Result<StoreStats, StoreError>;
    fn prune(&self, now_ms: i64, policy: &PruningPolicy) -> Result<PruneReport, StoreError>;

    fn insert_redis_event(&self, _event: &RedisEvent) -> Result<(), StoreError> {
        Ok(())
    }
    fn unsettled_redis_bounds(
        &self,
        _cutoff_ms: i64,
        _limit: usize,
    ) -> Result<Option<(i64, i64)>, StoreError> {
        Ok(None)
    }
    fn list_redis_events_in_window(
        &self,
        _start_ts_ms: i64,
        _end_ts_ms: i64,
        _limit: usize,
    ) -> Result<Vec<RedisEvent>, StoreError> {
        Ok(Vec::new())
    }
    fn apply_redis_settlement(
        &self,
        _updates: &[(String, Option<String>, Attribution)],
    ) -> Result<(), StoreError> {
        Ok(())
    }
}
