//! SQLite persistence layer, schema migrations, rolling-buffer pruning, and
//! [`Store`] trait for Vein.
//!
//! Every write method accepts only redacted event wrappers from
//! [`vein_core::redact`], making unredacted disk writes impossible by
//! construction.

mod migrations;
mod sqlite;

pub use sqlite::SqliteStore;

use thiserror::Error;
use vein_core::event::{Capture, ConnectionStateEvent, Finding, HttpEvent};
use vein_core::redact::{RedactedHttpEvent, RedactedQueryEvent};

/// Non-null sentinel stored in `findings.capture_id` for rolling-buffer findings.
///
/// SQLite treats `NULL != NULL` inside `UNIQUE` constraints, which would break
/// `ON CONFLICT(capture_id, rule_id, route, sql_fingerprint) DO UPDATE`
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

/// Storage abstraction implemented by [`SqliteStore`] (disk or in-memory).
pub trait Store: Send + Sync {
    fn insert_request(&self, event: &RedactedHttpEvent) -> Result<(), StoreError>;
    fn insert_query(&self, event: &RedactedQueryEvent) -> Result<(), StoreError>;
    fn insert_connection_state(&self, event: &ConnectionStateEvent) -> Result<(), StoreError>;
    fn upsert_finding(&self, finding: &Finding) -> Result<(), StoreError>;
    fn create_capture(&self, capture: &Capture) -> Result<(), StoreError>;
    fn stop_capture(&self, capture_id: &str, stopped_ts_ms: i64) -> Result<(), StoreError>;
    fn set_capture_pinned(&self, capture_id: &str, pinned: bool) -> Result<(), StoreError>;
    fn list_captures(&self, limit: usize) -> Result<Vec<Capture>, StoreError>;
    fn list_findings(&self, capture_id: Option<&str>) -> Result<Vec<Finding>, StoreError>;
    fn get_request(&self, id: &str) -> Result<Option<HttpEvent>, StoreError>;
    fn stats(&self) -> Result<StoreStats, StoreError>;
    fn prune(&self, now_ms: i64, policy: &PruningPolicy) -> Result<PruneReport, StoreError>;
}
