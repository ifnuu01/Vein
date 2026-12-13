//! `deep-offset-pagination` (Performance): top-level `OFFSET N` where `N >= 1,000`.

use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "deep-offset-pagination";

/// Minimum `OFFSET` value before `deep-offset-pagination` triggers.
pub const DEEP_OFFSET_THRESHOLD: u64 = 1_000;

/// Detects deep `OFFSET >= 1,000` pagination queries that scan and discard leading rows.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeepOffsetRule;

impl DeepOffsetRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let facts = resolve_query_facts(query)?;
        let offset = facts.offset_value.filter(|&n| n >= DEEP_OFFSET_THRESHOLD)?;
        if all_tables_ignored(&facts.tables, config) {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("offset_value".to_owned(), json!(offset));
        evidence.insert("threshold".to_owned(), json!(DEEP_OFFSET_THRESHOLD));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!("Deep OFFSET {offset} pagination on `{route}`"),
            why: "Large OFFSET values force PostgreSQL to scan and discard thousands of rows before returning a page, degrading latency linearly with page depth.".to_owned(),
            fix_direction: "Replace OFFSET pagination with keyset/cursor pagination (`WHERE id > $cursor ORDER BY id LIMIT $limit`).".to_owned(),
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

impl RequestRule for DeepOffsetRule {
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

impl WindowRule for DeepOffsetRule {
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
            command_tag: Some("SELECT 20".to_owned()),
            rows_affected: Some(20),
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
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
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
    fn flags_offset_at_or_above_1000_even_after_shallow_offset_cache_hit() {
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let shallow = mk_analyzed_query(
            "q1",
            "SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 10",
            &analyzer,
        );
        let boundary = mk_analyzed_query(
            "q2",
            "SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 1000",
            &analyzer,
        );
        let deep = mk_analyzed_query(
            "q3",
            "SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 5000",
            &analyzer,
        );

        let req = mk_req(vec![shallow, boundary, deep]);
        let findings = RequestRule::check(&DeepOffsetRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].evidence["offset_value"], json!(1000));
        assert_eq!(findings[1].evidence["offset_value"], json!(5000));
    }

    #[test]
    fn skips_below_threshold_and_parameterized_offset() {
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let req = mk_req(vec![
            mk_analyzed_query(
                "q1",
                "SELECT id FROM orders ORDER BY id LIMIT 20 OFFSET 999",
                &analyzer,
            ),
            mk_analyzed_query(
                "q2",
                "SELECT id FROM orders ORDER BY id LIMIT $1 OFFSET $2",
                &analyzer,
            ),
        ]);
        assert!(RequestRule::check(&DeepOffsetRule, &req, &cfg).is_empty());
    }

    #[test]
    fn window_rule_flags_background_deep_offset() {
        use std::collections::BTreeMap;
        let cfg = VeinConfig::default();
        let analyzer = SqlAnalyzer::new();
        let mut bg = mk_analyzed_query(
            "q-bg",
            "SELECT id FROM invoices ORDER BY id LIMIT 50 OFFSET 1500",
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
        let findings = WindowRule::check(&DeepOffsetRule, &win, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["offset_value"], json!(1500));
    }
}
