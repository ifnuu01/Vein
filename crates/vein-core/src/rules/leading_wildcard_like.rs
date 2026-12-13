//! `leading-wildcard-like` (Performance): `LIKE` / `ILIKE` pattern starting with `%`.

use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "leading-wildcard-like";

/// Detects `LIKE '%...'` / `ILIKE '%...'` queries that cannot use standard B-tree indexes.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeadingWildcardLikeRule;

impl LeadingWildcardLikeRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let facts = resolve_query_facts(query)?;
        if !facts.has_leading_wildcard_like {
            return None;
        }
        if all_tables_ignored(&facts.tables, config) {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("has_leading_wildcard_like".to_owned(), json!(true));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!("Leading-wildcard LIKE/ILIKE filter on `{route}`"),
            why: "A leading `%` wildcard disables standard B-tree index prefix lookups, forcing sequential or full-index scans.".to_owned(),
            fix_direction: "Use a prefix pattern (`'term%'`), PostgreSQL trigram (`pg_trgm` GIN/GiST) index, or `tsvector` full-text search.".to_owned(),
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

impl RequestRule for LeadingWildcardLikeRule {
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

impl WindowRule for LeadingWildcardLikeRule {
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
    use crate::sql::SqlAnalyzer;
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_analyzed_query(id: &str, raw_sql: &str, analyzer: &SqlAnalyzer) -> QueryEvent {
        let analysis = analyzer.analyze(raw_sql);
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: analysis.sql_normalized,
            sql_fingerprint: analysis.sql_fingerprint,
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: analysis.parse_failed,
            start_ts_ms: 100,
            end_ts_ms: 120,
            duration_ms: 20,
            traceparent: None,
            meta: IngestMeta {
                sql_facts: analysis.facts,
                ..IngestMeta::default()
            },
        }
    }

    fn mk_req(queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/users".to_owned(),
                normalized_route: "/api/users".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 90,
                end_ts_ms: 150,
                duration_ms: 60,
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
    fn flags_leading_wildcard_like_and_ilike_without_leaking_literal() {
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let prefix = mk_analyzed_query(
            "q1",
            "SELECT id FROM users WHERE name LIKE 'secret_prefix%'",
            &analyzer,
        );
        let leading_like = mk_analyzed_query(
            "q2",
            "SELECT id FROM users WHERE name LIKE '%secret_needle'",
            &analyzer,
        );
        let leading_ilike = mk_analyzed_query(
            "q3",
            "SELECT id FROM users WHERE email ILIKE '%@example.com'",
            &analyzer,
        );

        let req = mk_req(vec![prefix, leading_like, leading_ilike]);
        let findings = RequestRule::check(&LeadingWildcardLikeRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("secret_needle"));
        assert!(!serialized.contains("@example.com"));
    }

    #[test]
    fn skips_trailing_wildcard_and_parameterized_patterns() {
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let req = mk_req(vec![
            mk_analyzed_query(
                "q1",
                "SELECT id FROM users WHERE name LIKE 'alice%'",
                &analyzer,
            ),
            mk_analyzed_query("q2", "SELECT id FROM users WHERE name ILIKE $1", &analyzer),
        ]);
        assert!(RequestRule::check(&LeadingWildcardLikeRule, &req, &cfg).is_empty());
    }

    #[test]
    fn window_rule_flags_background_leading_wildcard() {
        use std::collections::BTreeMap;
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let mut bg = mk_analyzed_query(
            "q-bg",
            "SELECT id FROM contacts WHERE email ILIKE '%@gmail.com'",
            &analyzer,
        );
        bg.attribution = Attribution::Background;
        bg.request_id = None;
        let win = WindowView {
            window_start_ms: 90,
            window_end_ms: 150,
            requests: Vec::new(),
            queries: vec![bg],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert_eq!(
            WindowRule::check(&LeadingWildcardLikeRule, &win, &cfg).len(),
            1
        );
    }
}
