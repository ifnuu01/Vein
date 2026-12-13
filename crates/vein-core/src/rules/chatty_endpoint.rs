//! `chatty-endpoint` (Performance): >= 15 effective non-tx-control queries in a single request.

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, build_finding, is_tx_control_sql, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "chatty-endpoint";
pub const MIN_CHATTY_QUERIES: usize = 15;

/// Detects single HTTP requests executing >= 15 effective non-tx-control SQL queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChattyEndpointRule;

impl RequestRule for ChattyEndpointRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let non_tx: Vec<_> = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| is_tx_control_sql(&q.sql_normalized) == TxControlKind::None)
            .collect();

        if non_tx.len() < MIN_CHATTY_QUERIES {
            return Vec::new();
        }

        let first_attr = non_tx.first().map(|q| q.attribution);
        let evidence = json!({
            "query_count": non_tx.len(),
            "threshold": MIN_CHATTY_QUERIES,
            "db_total_ms": request.aggregates.db_total_ms,
            "http_total_ms": request.aggregates.http_total_ms,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Chatty endpoint `{}` executed {} SQL queries in one request",
                request.request.normalized_route,
                non_tx.len()
            ),
            why: "Issuing 15+ distinct queries per HTTP request compounds network round-trip latency and holds pool connections longer.".to_owned(),
            fix_direction: "Consolidate round-trips using JOINs, CTEs, batched IN/ANY queries, or request-scoped caching.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_q(id: &str, sql: &str) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 105,
            end_ts_ms: 110,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_req(queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/summary".to_owned(),
                normalized_route: "/api/summary".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 250,
                duration_ms: 150,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_fifteen_effective_queries() {
        let cfg = VeinConfig::default();
        let tp = mk_req(
            (0..15)
                .map(|i| mk_q(&format!("q{i}"), "SELECT 1"))
                .collect(),
        );
        assert_eq!(ChattyEndpointRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn excludes_tx_control_from_fourteen_queries() {
        let cfg = VeinConfig::default();
        let mut fourteen_plus_tx: Vec<QueryEvent> = (0..14)
            .map(|i| mk_q(&format!("q{i}"), "SELECT 1"))
            .collect();
        fourteen_plus_tx.push(mk_q("qb", "BEGIN"));
        fourteen_plus_tx.push(mk_q("qc", "COMMIT"));
        let neg = mk_req(fourteen_plus_tx);
        assert!(ChattyEndpointRule.check(&neg, &cfg).is_empty());
    }
}
