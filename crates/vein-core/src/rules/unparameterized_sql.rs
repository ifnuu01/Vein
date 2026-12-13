//! `unparameterized-sql` (High, CWE-89): zero bind parameters with literal predicates on a dynamic request.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, QueryEvent, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "unparameterized-sql";

/// Detects `param_count == 0` queries containing literal predicates inside `WHERE` / `SET` / `VALUES`
/// when the originating HTTP request carries dynamic user input.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnparameterizedSqlRule;

impl UnparameterizedSqlRule {
    pub(super) fn evaluate_request_query(
        &self,
        request: &RequestView,
        query: &QueryEvent,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if !has_dynamic_request_input(request) || query.param_count > 0 {
            return None;
        }
        let facts = resolve_query_facts(query)?;
        if facts.dynamic_literal_predicates == 0 || all_tables_ignored(&facts.tables, config) {
            return None;
        }

        let route = request.request.normalized_route.as_str();
        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("param_count".to_owned(), json!(query.param_count));
        evidence.insert(
            "dynamic_literal_predicates".to_owned(),
            json!(facts.dynamic_literal_predicates),
        );
        evidence.insert(
            "has_query_string".to_owned(),
            json!(
                request
                    .request
                    .query_string
                    .as_deref()
                    .is_some_and(|s| !s.is_empty())
            ),
        );
        evidence.insert("has_route_param".to_owned(), json!(route_has_param(route)));
        evidence.insert(
            "request_body_bytes".to_owned(),
            json!(request.request.request_meta.body_bytes),
        );

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Unparameterized SQL on `{route}`: {} literal predicate(s) with 0 bind parameters",
                facts.dynamic_literal_predicates
            ),
            why: "Inlining literal values into SQL predicates on a request with dynamic input suggests string interpolation and SQL injection risk (CWE-89), and defeats plan caching.".to_owned(),
            fix_direction: "Use parameterized bind placeholders (`$1`, `$2`, ...) or ORM query builder bindings instead of string interpolation.".to_owned(),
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

fn has_dynamic_request_input(request: &RequestView) -> bool {
    request
        .request
        .query_string
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || route_has_param(&request.request.normalized_route)
        || request.request.request_meta.body_bytes > 0
}

fn route_has_param(route: &str) -> bool {
    route
        .split('/')
        .any(|seg| seg.starts_with(':') && seg.len() > 1)
}

impl RequestRule for UnparameterizedSqlRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        if !has_dynamic_request_input(request) {
            return Vec::new();
        }
        sorted_effective_queries(request)
            .into_iter()
            .filter_map(|q| {
                self.evaluate_request_query(request, q, config)
                    .map(|t| t.finding)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, TxState};
    use crate::sql::SqlAnalyzer;
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(
        route: &str,
        qs: Option<&str>,
        body_bytes: u64,
        raw_sql: &str,
        param_count: usize,
    ) -> RequestView {
        let analysis = SqlAnalyzer::new().analyze(raw_sql);
        let q = QueryEvent {
            id: "q1".to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: analysis.sql_normalized,
            sql_fingerprint: analysis.sql_fingerprint,
            param_count,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: analysis.parse_failed,
            start_ts_ms: 105,
            end_ts_ms: 115,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta {
                sql_facts: analysis.facts,
                ..IngestMeta::default()
            },
        };
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: route.to_owned(),
                normalized_route: route.to_owned(),
                query_string: qs.map(ToOwned::to_owned),
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta {
                    body_bytes,
                    ..IngestMeta::default()
                },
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
    fn flags_literal_predicates_on_dynamic_inputs_without_leaking_literal() {
        let cfg = VeinConfig::default();
        let rv_qs = mk_req(
            "/api/users",
            Some("email=alice@example.com"),
            0,
            "SELECT id FROM users WHERE email = 'alice@example.com'",
            0,
        );
        let findings = UnparameterizedSqlRule.check(&rv_qs, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["dynamic_literal_predicates"], json!(1));
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("alice@example.com")
        );

        let rv_route = mk_req(
            "/api/users/:id",
            None,
            0,
            "UPDATE users SET role = 'admin' WHERE id = 42",
            0,
        );
        let f_route = UnparameterizedSqlRule.check(&rv_route, &cfg);
        assert_eq!(f_route.len(), 1);
        assert_eq!(f_route[0].evidence["dynamic_literal_predicates"], json!(2));
    }

    #[test]
    fn zero_false_positives_on_boolean_limit_select1_parameterized_or_static_routes() {
        let cfg = VeinConfig::default();

        let bool_limit = mk_req(
            "/api/users",
            Some("active=true"),
            0,
            "SELECT id FROM users WHERE is_active = true LIMIT 20",
            0,
        );
        assert!(UnparameterizedSqlRule.check(&bool_limit, &cfg).is_empty());

        let parameterized = mk_req(
            "/api/users/:id",
            None,
            0,
            "SELECT id FROM users WHERE id = $1 AND status = 'active'",
            1,
        );
        assert!(
            UnparameterizedSqlRule
                .check(&parameterized, &cfg)
                .is_empty()
        );

        let static_route = mk_req(
            "/api/config",
            None,
            0,
            "SELECT id FROM feature_flags WHERE env = 'prod'",
            0,
        );
        assert!(UnparameterizedSqlRule.check(&static_route, &cfg).is_empty());
    }
}
