//! `large-in-clause-params` (Performance): a single `QueryEvent` has `param_count >= 100`.

use super::common::{
    FindingInput, TrackedFinding, TxControlKind, build_finding, is_tx_control_sql,
    query_evidence_object, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "large-in-clause-params";
pub const LARGE_IN_PARAMS_MIN: usize = 100;

/// Detects SQL queries binding >= 100 parameters (typically oversized `IN ($1, ..., $N)` lists).
#[derive(Debug, Clone, Copy, Default)]
pub struct LargeInClauseParamsRule;

impl LargeInClauseParamsRule {
    fn evaluate_query(&self, query: &QueryEvent, route: &str) -> Option<TrackedFinding> {
        if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
            return None;
        }
        if query.param_count < LARGE_IN_PARAMS_MIN {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("param_count".to_owned(), json!(query.param_count));
        evidence.insert("threshold".to_owned(), json!(LARGE_IN_PARAMS_MIN));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Large parameter list on `{route}`: {} bind parameters in one query",
                query.param_count
            ),
            why: "Queries with 100+ bind parameters (especially variable-length IN lists) bloat SQL parsing, query plan caches, and PG wire protocol overhead.".to_owned(),
            fix_direction: "Replace `IN ($1, ..., $N)` with `= ANY($1::uuid[] / $1::bigint[])` passing a single array parameter, or use a temporary/JOIN table.".to_owned(),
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

impl RequestRule for LargeInClauseParamsRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        sorted_effective_queries(request)
            .into_iter()
            .filter_map(|q| {
                self.evaluate_query(q, &request.request.normalized_route)
                    .map(|t| t.finding)
            })
            .collect()
    }

    fn check_tracked(&self, request: &RequestView, _config: &VeinConfig) -> Vec<TrackedFinding> {
        sorted_effective_queries(request)
            .into_iter()
            .filter_map(|q| self.evaluate_query(q, &request.request.normalized_route))
            .collect()
    }
}

impl WindowRule for LargeInClauseParamsRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        window
            .background_queries()
            .into_iter()
            .filter_map(|q| {
                self.evaluate_query(q, Attribution::Background.as_str())
                    .map(|t| t.finding)
            })
            .collect()
    }

    fn check_tracked(&self, window: &WindowView, _config: &VeinConfig) -> Vec<TrackedFinding> {
        window
            .background_queries()
            .into_iter()
            .filter_map(|q| self.evaluate_query(q, Attribution::Background.as_str()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(param_count: usize) -> RequestView {
        let q = QueryEvent {
            id: "q1".to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "SELECT * FROM orders WHERE id IN (?+)".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 10".to_owned()),
            rows_affected: Some(10),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 105,
            end_ts_ms: 115,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        };
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![q],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_hundred_or_more_params() {
        let cfg = VeinConfig::default();
        assert_eq!(
            RequestRule::check(&LargeInClauseParamsRule, &mk_req(100), &cfg).len(),
            1
        );
    }

    #[test]
    fn ignores_ninety_nine_params() {
        let cfg = VeinConfig::default();
        assert!(RequestRule::check(&LargeInClauseParamsRule, &mk_req(99), &cfg).is_empty());
    }
}
