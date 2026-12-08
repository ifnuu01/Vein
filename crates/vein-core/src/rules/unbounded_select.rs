//! `unbounded-select` (Performance): `SELECT` returning > 5,000 rows without `LIMIT`.

use super::common::{
    FindingInput, TrackedFinding, build_finding, query_evidence_object, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::{RequestView, WindowView, classify_query_rows};
use serde_json::json;

pub const RULE_ID: &str = "unbounded-select";

/// Maximum rows returned by a `SELECT` without `LIMIT` before `unbounded-select` fires.
pub const UNBOUNDED_SELECT_MAX_ROWS: u64 = 5_000;

/// Detects `SELECT` queries returning > 5,000 rows without a `LIMIT` / `FETCH` clause.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnboundedSelectRule;

impl UnboundedSelectRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if query.parse_failed {
            return None;
        }
        let facts = extract_sql_facts(&query.sql_normalized)?;
        if facts.kind != StatementKind::Select || facts.has_limit {
            return None;
        }

        let (rows_read, _) = classify_query_rows(query);
        if rows_read <= UNBOUNDED_SELECT_MAX_ROWS {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, Some(rows_read));
        evidence.insert("has_limit".to_owned(), json!(false));
        evidence.insert("max_rows".to_owned(), json!(UNBOUNDED_SELECT_MAX_ROWS));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Unbounded SELECT on `{route}` returned {rows_read} rows without LIMIT"
            ),
            why: "Fetching thousands of rows without a LIMIT causes excessive memory use, serialization overhead, and network transfer.".to_owned(),
            fix_direction: "Add pagination (`LIMIT`/`OFFSET` or keyset cursor) to bound result sets.".to_owned(),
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

impl RequestRule for UnboundedSelectRule {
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

impl WindowRule for UnboundedSelectRule {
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

    fn mk_q(id: &str, sql: &str, rows: u64, attr: Attribution) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: (attr != Attribution::Background).then(|| "r1".to_owned()),
            attribution: attr,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some(format!("SELECT {rows}")),
            rows_affected: Some(rows),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 100,
            end_ts_ms: 140,
            duration_ms: 40,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_select_over_5000_without_limit_and_skips_with_limit() {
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
                start_ts_ms: 90,
                end_ts_ms: 200,
                duration_ms: 110,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![
                mk_q("q1", "SELECT * FROM orders", 5_001, Attribution::Exact),
                mk_q(
                    "q2",
                    "SELECT * FROM orders LIMIT 6000",
                    6_000,
                    Attribution::Exact,
                ),
                mk_q("q3", "SELECT * FROM orders", 5_000, Attribution::Exact),
            ],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        };

        let findings = RequestRule::check(&UnboundedSelectRule, &req, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["rows"], json!(5_001));

        let bg_win = WindowView {
            window_start_ms: 90,
            window_end_ms: 200,
            requests: Vec::new(),
            queries: vec![mk_q(
                "qbg",
                "SELECT * FROM audit_logs",
                8_000,
                Attribution::Background,
            )],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert_eq!(
            WindowRule::check(&UnboundedSelectRule, &bg_win, &cfg).len(),
            1
        );
    }
}
