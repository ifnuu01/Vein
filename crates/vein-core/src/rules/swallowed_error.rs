//! `swallowed-error` (Critical): Postgres `ErrorResponse` or `TxState::Failed` (`E`) followed by HTTP 2xx.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, build_finding, is_2xx, query_evidence_object,
    sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, RuleClass, TxState};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "swallowed-error";

/// Detects PostgreSQL errors (`ErrorResponse` or `TxState::Failed`) masked by an HTTP 2xx response.
#[derive(Debug, Clone, Copy, Default)]
pub struct SwallowedErrorRule;

impl SwallowedErrorRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if !is_2xx(request.request.status) {
            return None;
        }

        let failing_query = sorted_effective_queries(request)
            .into_iter()
            .find(|q| q.error_message.is_some() || q.tx_state == TxState::Failed);

        let tx_failed =
            failing_query.is_some() || request.aggregates.final_tx_state == TxState::Failed;
        if !tx_failed {
            return None;
        }

        let (sql_fingerprint, attribution, mut evidence, first_ts, last_ts) =
            if let Some(q) = failing_query {
                let mut map =
                    query_evidence_object(q, &request.request.normalized_route, q.rows_affected);
                map.insert("error_message".to_owned(), json!(q.error_message));
                map.insert("http_status".to_owned(), json!(request.request.status));
                (
                    q.sql_fingerprint.clone(),
                    Some(q.attribution),
                    map,
                    q.start_ts_ms,
                    q.end_ts_ms,
                )
            } else {
                let mut map = serde_json::Map::new();
                map.insert(
                    "tx_state".to_owned(),
                    json!(request.aggregates.final_tx_state.as_str()),
                );
                map.insert("http_status".to_owned(), json!(request.request.status));
                (
                    String::new(),
                    None,
                    map,
                    request.request.start_ts_ms,
                    request.request.end_ts_ms,
                )
            };

        let err_snippet = failing_query
            .and_then(|q| q.error_message.as_deref())
            .unwrap_or("transaction state E");
        evidence.insert("swallowed_detail".to_owned(), json!(err_snippet));

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint,
            attribution,
            summary: format!(
                "Swallowed DB error on `{}`: HTTP {} returned after `{err_snippet}`",
                request.request.normalized_route, request.request.status
            ),
            why: "Catching a database failure and returning 2xx silently hides data loss or broken mutations from callers.".to_owned(),
            fix_direction: "Propagate database errors to an explicit 4xx/5xx error response or handle retries explicitly.".to_owned(),
            evidence: serde_json::Value::Object(evidence),
            first_seen_ts_ms: first_ts,
            last_seen_ts_ms: last_ts,
        });

        Some(TrackedFinding {
            source_key: format!(
                "{RULE_ID}:{}",
                failing_query.map_or_else(
                    || format!("r:{}", request.request.id),
                    |q| format!("q:{}", q.id)
                )
            ),
            finding,
        })
    }
}

impl RequestRule for SwallowedErrorRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_request(request, config)
            .map(|t| t.finding)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, QueryEvent};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, queries: Vec<QueryEvent>, final_tx: TxState) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 200,
                duration_ms: 100,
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
            aggregates: RequestAggregates {
                final_tx_state: final_tx,
                ..RequestAggregates::default()
            },
        }
    }

    fn mk_q(id: &str, sql: &str, tx: TxState, err: Option<&str>) -> QueryEvent {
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
            command_tag: None,
            rows_affected: None,
            tx_state: tx,
            error_message: err.map(ToOwned::to_owned),
            parse_failed: false,
            start_ts_ms: 110,
            end_ts_ms: 120,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_2xx_after_pg_error_or_failed_tx() {
        let cfg = VeinConfig::default();
        let req = mk_req(
            200,
            vec![mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::Failed,
                Some("duplicate key value violates unique constraint"),
            )],
            TxState::Failed,
        );
        let findings = SwallowedErrorRule.check(&req, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "swallowed-error");
    }

    #[test]
    fn allows_intentional_rollback_without_error_and_allows_500_on_error() {
        let cfg = VeinConfig::default();

        // Intentional rollback returning 200 with no ErrorResponse and no TxState::Failed
        let rollback_ok = mk_req(
            200,
            vec![
                mk_q("q1", "BEGIN", TxState::InTransaction, None),
                mk_q("q2", "ROLLBACK", TxState::Idle, None),
            ],
            TxState::Idle,
        );
        assert!(SwallowedErrorRule.check(&rollback_ok, &cfg).is_empty());

        // Error properly surfaced as HTTP 500
        let surfaced = mk_req(
            500,
            vec![mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::Failed,
                Some("constraint failed"),
            )],
            TxState::Failed,
        );
        assert!(SwallowedErrorRule.check(&surfaced, &cfg).is_empty());
    }
}
