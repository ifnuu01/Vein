//! `mutation-on-get` (High): `GET`/`HEAD` requests executing non-ignored write queries.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_non_ignored_write_query, resolve_query_facts,
    sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "mutation-on-get";

/// Detects `GET` or `HEAD` requests that execute non-ignored DB write statements.
#[derive(Debug, Clone, Copy, Default)]
pub struct MutationOnGetRule;

impl RequestRule for MutationOnGetRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let method = request.request.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD") {
            return Vec::new();
        }

        let mut write_queries = Vec::new();
        let mut first_attr: Option<Attribution> = None;
        for q in sorted_effective_queries(request) {
            let facts = resolve_query_facts(q);
            if is_non_ignored_write_query(q, facts.as_deref(), config) {
                if first_attr.is_none() {
                    first_attr = Some(q.attribution);
                }
                write_queries.push(json!({
                    "query_id": q.id,
                    "sql_normalized": q.sql_normalized,
                }));
            }
        }

        if write_queries.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "method": method,
            "http_status": request.request.status,
            "write_queries": write_queries,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Database write executed during safe HTTP {} `{}` ({} write query(s))",
                method,
                request.request.normalized_route,
                write_queries.len()
            ),
            why: "GET and HEAD requests must be safe and idempotent; mutating DB state on GET enables CSRF, link-prefetch corruption, and cache poisoning.".to_owned(),
            fix_direction: "Move state-changing database writes to POST/PUT/PATCH/DELETE handlers protected by auth and CSRF controls.".to_owned(),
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

    fn mk_req(method: &str, queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: method.to_owned(),
                path: "/api/items".to_owned(),
                normalized_route: "/api/items".to_owned(),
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
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    fn mk_q(id: &str, sql: &str, tag: &str, rows: u64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some(tag.to_owned()),
            rows_affected: Some(rows),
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

    #[test]
    fn flags_writes_on_get_and_head() {
        let cfg = VeinConfig::default();
        let tp = mk_req(
            "GET",
            vec![mk_q(
                "q1",
                "UPDATE items SET views = views + 1 WHERE id = $1",
                "UPDATE 1",
                1,
            )],
        );
        assert_eq!(MutationOnGetRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn respects_ignore_tables_reads_and_post() {
        let cfg = VeinConfig::default();

        let ignored = mk_req(
            "GET",
            vec![mk_q(
                "q2",
                "UPDATE sessions SET seen_at = $1 WHERE id = $2",
                "UPDATE 1",
                1,
            )],
        );
        assert!(MutationOnGetRule.check(&ignored, &cfg).is_empty());

        let select_only = mk_req(
            "HEAD",
            vec![mk_q(
                "q3",
                "SELECT id FROM items WHERE id = $1",
                "SELECT 1",
                1,
            )],
        );
        assert!(MutationOnGetRule.check(&select_only, &cfg).is_empty());

        let post = mk_req(
            "POST",
            vec![mk_q(
                "q4",
                "UPDATE items SET views = 1 WHERE id = $1",
                "UPDATE 1",
                1,
            )],
        );
        assert!(MutationOnGetRule.check(&post, &cfg).is_empty());
    }
}
