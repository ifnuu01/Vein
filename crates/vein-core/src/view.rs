//! Request and time-window projections produced by the correlator for rule evaluation.
//!
//! All types in this module are pure and OS-independent.

use crate::event::{Attribution, HttpEvent, QueryEvent, TxState};
use crate::sql::{StatementKind, extract_sql_facts};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Role of a request inside a React StrictMode duplicate-request pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwinRole {
    /// Kept request whose queries remain active for downstream rule counting.
    Primary,
    /// Duplicate twin within 200 ms whose overlapping queries are deduplicated.
    Secondary,
}

impl TwinRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
        }
    }
}

/// StrictMode twin link metadata attached to a [`RequestView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinMetadata {
    pub group_id: String,
    pub role: TwinRole,
    pub peer_request_id: String,
    pub delta_ms: u64,
}

/// Pair of identical HTTP requests linked as React StrictMode twins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinPair {
    pub group_id: String,
    pub primary_request_id: String,
    pub secondary_request_id: String,
    pub delta_ms: u64,
}

/// Per-request HTTP and database execution aggregates computed during settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAggregates {
    pub http_total_ms: u64,
    pub db_total_ms: u64,
    pub query_count: u64,
    pub rows_read: u64,
    pub rows_written: u64,
    pub final_tx_state: TxState,
}

impl Default for RequestAggregates {
    fn default() -> Self {
        Self {
            http_total_ms: 0,
            db_total_ms: 0,
            query_count: 0,
            rows_read: 0,
            rows_written: 0,
            final_tx_state: TxState::Idle,
        }
    }
}

/// Candidate HTTP request scored for an `Ambiguous` query attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateScore {
    pub request_id: String,
    pub normalized_route: String,
    pub overlap_ms: u64,
    /// Share of the query or burst covered by this request (`0..=10_000` basis points).
    pub share_bps: u32,
    /// Tightness of fit (`overlap / request_duration`, `0..=10_000` basis points).
    pub tightness_bps: u32,
}

/// Correlation decision and optional ranked candidate list for a single query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryAttributionDetail {
    pub query_id: String,
    pub request_id: Option<String>,
    pub attribution: Attribution,
    /// Estimated attribution confidence in basis points (`0..=10_000`).
    #[serde(default)]
    pub confidence_bps: u32,
    /// Short machine-readable classification of the winning attribution signal.
    #[serde(default)]
    pub reason: String,
    pub candidates: Vec<CandidateScore>,
}

/// Latest observed transaction state for a PostgreSQL connection in a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLatestState {
    pub connection_id: String,
    pub tx_state: TxState,
    pub ts_ms: i64,
}

/// Single HTTP request joined with its attributed queries, StrictMode twin metadata,
/// and computed execution aggregates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestView {
    pub request: HttpEvent,
    pub queries: Vec<QueryEvent>,
    pub twin: Option<TwinMetadata>,
    pub deduplicated_query_ids: BTreeSet<String>,
    pub aggregates: RequestAggregates,
}

impl RequestView {
    /// Returns attributed queries excluding those deduplicated due to StrictMode twin linking.
    #[must_use]
    pub fn effective_queries(&self) -> Vec<&QueryEvent> {
        if self.deduplicated_query_ids.is_empty() {
            return self.queries.iter().collect();
        }
        self.queries
            .iter()
            .filter(|q| !self.deduplicated_query_ids.contains(&q.id))
            .collect()
    }
}

/// Settled time-window snapshot passed to `WindowRule` evaluators in `TKT-VEIN-05`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowView {
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub requests: Vec<RequestView>,
    pub queries: Vec<QueryEvent>,
    pub connection_states: Vec<ConnectionLatestState>,
    pub twin_links: Vec<TwinPair>,
    pub deduplicated_query_ids: BTreeSet<String>,
    pub attribution_details: BTreeMap<String, QueryAttributionDetail>,
}

impl WindowView {
    /// Returns all queries in the window that have `Attribution::Background`.
    #[must_use]
    pub fn background_queries(&self) -> Vec<&QueryEvent> {
        self.queries
            .iter()
            .filter(|q| q.attribution == Attribution::Background)
            .collect()
    }

    /// Returns all queries in the window excluding StrictMode twin duplicates
    /// (retaining `Primary`, non-twin, and `Background` queries).
    #[must_use]
    pub fn effective_queries(&self) -> Vec<&QueryEvent> {
        if self.deduplicated_query_ids.is_empty() {
            return self.queries.iter().collect();
        }
        self.queries
            .iter()
            .filter(|q| !self.deduplicated_query_ids.contains(&q.id))
            .collect()
    }
}

/// Computes per-request HTTP/DB aggregates from a request and its attributed queries.
///
/// Expects `queries` to be the queries attributed to `request`.
#[must_use]
pub fn compute_request_aggregates(
    request: &HttpEvent,
    queries: &[QueryEvent],
) -> RequestAggregates {
    let mut db_total_ms = 0_u64;
    let mut rows_read = 0_u64;
    let mut rows_written = 0_u64;

    let mut last_query: Option<&QueryEvent> = None;
    for q in queries {
        db_total_ms = db_total_ms.saturating_add(q.duration_ms);
        let (read, written) = classify_query_rows(q);
        rows_read = rows_read.saturating_add(read);
        rows_written = rows_written.saturating_add(written);

        let is_later = match last_query {
            None => true,
            Some(prev) => {
                (q.end_ts_ms, q.start_ts_ms, q.id.as_str())
                    > (prev.end_ts_ms, prev.start_ts_ms, prev.id.as_str())
            }
        };
        if is_later {
            last_query = Some(q);
        }
    }

    RequestAggregates {
        http_total_ms: request.duration_ms,
        db_total_ms,
        query_count: u64::try_from(queries.len()).unwrap_or(u64::MAX),
        rows_read,
        rows_written,
        final_tx_state: last_query.map_or(TxState::Idle, |q| q.tx_state),
    }
}

/// Splits a query's affected/returned row count into `(rows_read, rows_written)`.
#[must_use]
pub fn classify_query_rows(query: &QueryEvent) -> (u64, u64) {
    if let Some(tag) = query.command_tag.as_deref() {
        let mut read = 0_u64;
        let mut written = 0_u64;
        let mut saw_known_tag = false;

        for part in tag.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((r, w)) = classify_single_command_tag(trimmed, &query.sql_normalized) {
                saw_known_tag = true;
                read = read.saturating_add(r);
                written = written.saturating_add(w);
            }
        }

        if saw_known_tag {
            return (read, written);
        }
    }

    let Some(rows) = query.rows_affected else {
        return (0, 0);
    };
    classify_by_ast_fallback(query, rows)
}

fn classify_single_command_tag(tag: &str, sql_normalized: &str) -> Option<(u64, u64)> {
    let mut parts = tag.split_whitespace();
    let cmd = parts.next()?;
    match cmd {
        "SELECT" | "FETCH" => {
            let rows = parts.next()?.parse::<u64>().ok()?;
            Some((rows, 0))
        }
        "INSERT" => {
            let _oid = parts.next()?;
            let rows = parts.next()?.parse::<u64>().ok()?;
            Some((0, rows))
        }
        "UPDATE" | "DELETE" | "MERGE" => {
            let rows = parts.next()?.parse::<u64>().ok()?;
            Some((0, rows))
        }
        "COPY" => {
            let rows = parts.next()?.parse::<u64>().ok()?;
            let lower = sql_normalized.trim_start().to_ascii_lowercase();
            if lower.contains(" to ") && !lower.contains(" from ") {
                Some((rows, 0))
            } else {
                Some((0, rows))
            }
        }
        _ => None,
    }
}

fn classify_by_ast_fallback(query: &QueryEvent, rows: u64) -> (u64, u64) {
    if query.parse_failed {
        return (0, 0);
    }
    let cached = query.meta.sql_facts.as_ref();
    let owned;
    let facts = match cached {
        Some(f) => f,
        None => {
            let Some(parsed) = extract_sql_facts(&query.sql_normalized) else {
                return (0, 0);
            };
            owned = parsed;
            &owned
        }
    };
    match facts.kind {
        StatementKind::Select => (rows, 0),
        StatementKind::Insert | StatementKind::Update | StatementKind::Delete => (0, rows),
        StatementKind::Ddl | StatementKind::Other => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::IngestMeta;

    fn mk_query(id: &str, tag: Option<&str>, rows: Option<u64>, tx: TxState) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Likely,
            sql_normalized: "select * from orders".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: tag.map(ToOwned::to_owned),
            rows_affected: rows,
            tx_state: tx,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 10,
            end_ts_ms: 20,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn classifies_read_and_write_rows_across_simple_and_extended_tags() {
        assert_eq!(
            classify_query_rows(&mk_query("q1", Some("SELECT 42"), Some(42), TxState::Idle)),
            (42, 0)
        );
        assert_eq!(
            classify_query_rows(&mk_query("q2", Some("INSERT 0 3"), Some(3), TxState::Idle)),
            (0, 3)
        );
        assert_eq!(
            classify_query_rows(&mk_query(
                "q3",
                Some("SELECT 5; UPDATE 2; DELETE 1"),
                Some(8),
                TxState::Idle
            )),
            (5, 3)
        );
        assert_eq!(
            classify_query_rows(&mk_query(
                "q4",
                Some("PORTAL SUSPENDED"),
                Some(10),
                TxState::InTransaction
            )),
            (10, 0)
        );
    }
}
