//! `select-star` (Performance, strict posture): `SELECT *` or `SELECT t.*` on a non-ignored table.

use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "select-star";

/// Detects `SELECT *` / `SELECT t.*` wildcard projections (excluding `SELECT COUNT(*)`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SelectStarRule;

impl SelectStarRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let facts = resolve_query_facts(query)?;
        if !facts.has_wildcard_projection || facts.tables.is_empty() {
            return None;
        }
        if all_tables_ignored(&facts.tables, config) {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("has_wildcard_projection".to_owned(), json!(true));
        evidence.insert("tables".to_owned(), json!(facts.tables));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "SELECT * wildcard projection on `{route}` ({})",
                facts.tables.join(", ")
            ),
            why: "Selecting all columns prevents index-only scans, wastes network/memory bandwidth, and risks leaking newly added columns.".to_owned(),
            fix_direction: "Project only the explicit columns needed by the endpoint.".to_owned(),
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

impl RequestRule for SelectStarRule {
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

impl WindowRule for SelectStarRule {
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
    use crate::sql::extract_sql_facts;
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
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 100,
            end_ts_ms: 110,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta {
                sql_facts: extract_sql_facts(sql),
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
    fn flags_select_star_and_qualified_star_but_ignores_count_star() {
        let cfg = VeinConfig::default();
        let req = mk_req(vec![
            mk_q("q1", "SELECT * FROM orders WHERE id = $1"),
            mk_q(
                "q2",
                "SELECT o.*, c.name FROM orders o JOIN customers c ON o.customer_id = c.id",
            ),
            mk_q("q3", "SELECT COUNT(*) FROM orders WHERE company_id = $1"),
            mk_q("q4", "SELECT id, total FROM orders WHERE id = $1"),
        ]);

        let findings = RequestRule::check(&SelectStarRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.rule_id == RULE_ID));
    }

    #[test]
    fn skips_ignored_tables_and_parse_failures() {
        let cfg = VeinConfig::default();
        let mut failed = mk_q("q-fail", "SELECT * FROM orders");
        failed.parse_failed = true;
        failed.meta.sql_facts = None;

        let req = mk_req(vec![
            mk_q("q-sess", "SELECT * FROM sessions WHERE sid = $1"),
            failed,
        ]);
        assert!(RequestRule::check(&SelectStarRule, &req, &cfg).is_empty());
    }

    #[test]
    fn window_rule_flags_background_select_star() {
        use std::collections::BTreeMap;
        let cfg = VeinConfig::default();
        let mut bg = mk_q("q-bg", "SELECT * FROM invoices WHERE status = $1");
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
        assert_eq!(WindowRule::check(&SelectStarRule, &win, &cfg).len(), 1);
    }
}
