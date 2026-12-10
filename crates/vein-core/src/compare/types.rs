//! Public DTO types for baseline-vs-after capture comparisons.

use crate::event::RuleClass;
use serde::{Deserialize, Serialize};

/// Minimal settled per-request sample required for baseline comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareRequestSample {
    #[serde(default)]
    pub method: String,
    pub normalized_route: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub db_total_ms: u64,
    pub query_count: u64,
    pub rows_written: u64,
}

/// Snapshot of a single capture used as input to [`super::compare_captures`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSnapshot {
    pub capture_id: String,
    pub label: String,
    pub requests: Vec<CompareRequestSample>,
    pub findings: Vec<crate::event::Finding>,
}

/// Summary metadata for one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCompareSide {
    pub capture_id: String,
    pub label: String,
    pub request_count: u64,
    pub query_count: u64,
    pub finding_count: usize,
}

/// High-level status of a capture comparison (handles empty captures explicitly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareStatus {
    Ok,
    BeforeEmpty,
    AfterEmpty,
    BothEmpty,
}

impl CompareStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BeforeEmpty => "before_empty",
            Self::AfterEmpty => "after_empty",
            Self::BothEmpty => "both_empty",
        }
    }
}

/// Indicates whether a normalized endpoint appeared in both captures or only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePresence {
    Both,
    BeforeOnly,
    AfterOnly,
}

impl RoutePresence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::BeforeOnly => "before_only",
            Self::AfterOnly => "after_only",
        }
    }
}

/// Compact reference to a finding classified as resolved, open, untested, or newly introduced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDiffItem {
    pub rule_id: String,
    pub class: RuleClass,
    #[serde(default)]
    pub endpoint: String,
    pub route: String,
    pub sql_fingerprint: String,
    pub summary: String,
    pub occurrences: u64,
}

/// Per-endpoint comparison metrics between `before` and `after`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteComparison {
    pub endpoint: String,
    pub method: String,
    pub route: String,
    pub presence: RoutePresence,
    pub before_requests: u64,
    pub after_requests: u64,
    pub before_queries: u64,
    pub after_queries: u64,
    pub before_avg_queries_per_req: f64,
    pub after_avg_queries_per_req: f64,
    pub delta_avg_queries_per_req: f64,
    pub before_p50_ms: u64,
    pub after_p50_ms: u64,
    pub delta_p50_ms: i64,
    pub before_max_ms: u64,
    pub after_max_ms: u64,
    pub delta_max_ms: i64,
    pub before_p95_db_ms: u64,
    pub after_p95_db_ms: u64,
    pub delta_p95_db_ms: i64,
    pub before_rows_written: u64,
    pub after_rows_written: u64,
    pub delta_rows_written: i64,
    pub findings_resolved: Vec<FindingDiffItem>,
    pub findings_open: Vec<FindingDiffItem>,
    pub findings_untested: Vec<FindingDiffItem>,
    pub findings_new: Vec<FindingDiffItem>,
}

/// Workspace-wide totals across all requests and findings in both captures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareTotals {
    pub before_requests: u64,
    pub after_requests: u64,
    pub before_queries: u64,
    pub after_queries: u64,
    pub before_avg_queries_per_req: f64,
    pub after_avg_queries_per_req: f64,
    pub delta_avg_queries_per_req: f64,
    pub before_p50_ms: u64,
    pub after_p50_ms: u64,
    pub delta_p50_ms: i64,
    pub before_max_ms: u64,
    pub after_max_ms: u64,
    pub delta_max_ms: i64,
    pub before_p95_db_ms: u64,
    pub after_p95_db_ms: u64,
    pub delta_p95_db_ms: i64,
    pub before_rows_written: u64,
    pub after_rows_written: u64,
    pub delta_rows_written: i64,
    pub findings_resolved_count: usize,
    pub findings_open_count: usize,
    pub findings_untested_count: usize,
    pub findings_new_count: usize,
}

/// Full deterministic result returned by [`super::compare_captures`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareOutput {
    pub status: CompareStatus,
    pub message: Option<String>,
    pub before: CaptureCompareSide,
    pub after: CaptureCompareSide,
    pub endpoint_overlap_ratio: f64,
    pub totals: CompareTotals,
    pub only_in_before: Vec<String>,
    pub only_in_after: Vec<String>,
    pub routes: Vec<RouteComparison>,
    pub findings_resolved: Vec<FindingDiffItem>,
    pub findings_open: Vec<FindingDiffItem>,
    pub findings_untested: Vec<FindingDiffItem>,
    pub findings_new: Vec<FindingDiffItem>,
}
