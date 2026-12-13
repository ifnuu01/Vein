//! `connection-fanout-per-request` (High): one request acquires >= 3 distinct DB connections.

use super::RequestRule;
use super::common::{FindingInput, build_finding, sorted_effective_queries};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;
use std::collections::BTreeSet;

pub const RULE_ID: &str = "connection-fanout-per-request";
pub const MIN_FANOUT_CONNECTIONS: usize = 3;

/// Detects single HTTP requests that check out >= 3 distinct PostgreSQL connections.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnFanoutRule;

impl RequestRule for ConnFanoutRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let queries = sorted_effective_queries(request);
        let mut connections: BTreeSet<&str> = BTreeSet::new();
        let mut first_attr: Option<Attribution> = None;

        for q in &queries {
            if !q.connection_id.is_empty() {
                connections.insert(q.connection_id.as_str());
                if first_attr.is_none() {
                    first_attr = Some(q.attribution);
                }
            }
        }

        if connections.len() < MIN_FANOUT_CONNECTIONS {
            return Vec::new();
        }

        let conn_list: Vec<&str> = connections.into_iter().collect();
        let evidence = json!({
            "connection_count": conn_list.len(),
            "threshold": MIN_FANOUT_CONNECTIONS,
            "connections": conn_list,
            "query_count": queries.len(),
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Connection fanout on `{}`: {} distinct DB connections used by a single request",
                request.request.normalized_route,
                conn_list.len()
            ),
            why: "Checking out 3 or more pool connections for a single HTTP request amplifies pool contention and risks pool starvation under concurrent traffic.".to_owned(),
            fix_direction: "Reuse one connection/transaction per request instead of fanning out parallel or unpooled DB queries.".to_owned(),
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

    fn mk_q(id: &str, conn: &str) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: conn.to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "SELECT 1".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 110,
            end_ts_ms: 120,
            duration_ms: 10,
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
                path: "/api/dashboard".to_owned(),
                normalized_route: "/api/dashboard".to_owned(),
                query_string: None,
                status: 200,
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
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_three_or_more_connections() {
        let cfg = VeinConfig::default();
        let tp = mk_req(vec![mk_q("q1", "c1"), mk_q("q2", "c2"), mk_q("q3", "c3")]);
        assert_eq!(ConnFanoutRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn ignores_two_connections_or_empty_queries() {
        let cfg = VeinConfig::default();
        let two = mk_req(vec![mk_q("q1", "c1"), mk_q("q2", "c2"), mk_q("q3", "c1")]);
        assert!(ConnFanoutRule.check(&two, &cfg).is_empty());

        let empty = mk_req(Vec::new());
        assert!(ConnFanoutRule.check(&empty, &cfg).is_empty());
    }
}
