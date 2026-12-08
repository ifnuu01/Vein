//! `slow-db` (Performance): individual SQL query duration > 200 ms.

use super::common::{
    FindingInput, TrackedFinding, build_finding, query_evidence_object, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "slow-db";

/// Threshold (ms) above which an individual SQL query triggers `slow-db`.
pub const SLOW_DB_THRESHOLD_MS: u64 = 200;

/// Detects slow SQL queries (`duration_ms > 200`) across requests and background queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct SlowDbRule;

impl SlowDbRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if query.duration_ms <= SLOW_DB_THRESHOLD_MS {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("duration_ms".to_owned(), json!(query.duration_ms));
        evidence.insert("threshold_ms".to_owned(), json!(SLOW_DB_THRESHOLD_MS));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Slow SQL query ({} ms > {SLOW_DB_THRESHOLD_MS} ms) on `{route}`",
                query.duration_ms
            ),
            why: "A single database query exceeded 200 ms, directly inflating request latency and holding pool connections.".to_owned(),
            fix_direction: "Inspect EXPLAIN ANALYZE for sequential scans, missing indexes, or lock contention.".to_owned(),
            evidence: serde_json::Value::Object(evidence),
            first_seen_ts_ms: query.start_ts_ms,
            last_seen_ts_ms: query.end_ts_ms,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:q:{}", query.id),
            finding,
        })
    }
}

impl RequestRule for SlowDbRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        sorted_effective_queries(request)
            .into_iter()
            .filter_map(|q| {
                self.evaluate_query(q, &request.request.normalized_route, config)
                    .map(|t| t.finding)
            })
            .collect()
    }
}

impl WindowRule for SlowDbRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        window
            .background_queries()
            .into_iter()
            .filter_map(|q| {
                self.evaluate_query(q, Attribution::Background.as_str(), config)
                    .map(|t| t.finding)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::{BTreeMap, BTreeSet};

    fn mk_q(id: &str, duration_ms: u64, attr: Attribution) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: (attr != Attribution::Background).then(|| "r1".to_owned()),
            attribution: attr,
            sql_normalized: "SELECT * FROM orders WHERE customer_id = $1".to_owned(),
            sql_fingerprint: "fp-orders".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: vec!["[REDACTED]".to_owned()],
            command_tag: Some("SELECT 10".to_owned()),
            rows_affected: Some(10),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 100,
            end_ts_ms: 100 + i64::try_from(duration_ms).unwrap_or(0),
            duration_ms,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_queries_over_200ms_and_skips_fast_queries() {
        let cfg = VeinConfig::default();
        let req = RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 400,
                duration_ms: 300,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![
                mk_q("q_slow", 250, Attribution::Exact),
                mk_q("q_fast", 200, Attribution::Exact),
            ],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        };

        let findings = RequestRule::check(&SlowDbRule, &req, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "slow-db");

        let bg_win = WindowView {
            window_start_ms: 100,
            window_end_ms: 400,
            requests: Vec::new(),
            queries: vec![mk_q("q_bg", 350, Attribution::Background)],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert_eq!(WindowRule::check(&SlowDbRule, &bg_win, &cfg).len(), 1);
    }
}
