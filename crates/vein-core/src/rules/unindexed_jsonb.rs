//! `unindexed-jsonb-filter` (Performance): JSONB operator query taking >= 50 ms.

use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "unindexed-jsonb-filter";

/// Minimum query duration (ms) before a JSONB operator query is flagged as likely unindexed.
pub const UNINDEXED_JSONB_MIN_DURATION_MS: u64 = 50;

/// Detects slow (>= 50 ms) queries using PostgreSQL JSONB operators (`->`, `->>`, `@>`, `?`, etc.).
#[derive(Debug, Clone, Copy, Default)]
pub struct UnindexedJsonbRule;

impl UnindexedJsonbRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let facts = resolve_query_facts(query)?;
        if !facts.has_jsonb_operator || query.duration_ms < UNINDEXED_JSONB_MIN_DURATION_MS {
            return None;
        }
        if all_tables_ignored(&facts.tables, config) {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("has_jsonb_operator".to_owned(), json!(true));
        evidence.insert("duration_ms".to_owned(), json!(query.duration_ms));
        evidence.insert(
            "threshold_ms".to_owned(),
            json!(UNINDEXED_JSONB_MIN_DURATION_MS),
        );

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Slow JSONB query on `{route}` took {} ms (likely missing GIN/expression index)",
                query.duration_ms
            ),
            why: "Filtering or extracting from JSONB columns without a matching GIN (`jsonb_path_ops`) or expression B-tree index forces sequential scans and repeated JSONB parsing.".to_owned(),
            fix_direction: "Add a GIN index (`CREATE INDEX ... USING GIN (col jsonb_path_ops)`) for `@>`/`?` filters or an expression index for `->>` keys.".to_owned(),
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

impl RequestRule for UnindexedJsonbRule {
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

impl WindowRule for UnindexedJsonbRule {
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

    fn mk_q(id: &str, sql: &str, duration_ms: u64) -> QueryEvent {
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
            end_ts_ms: 100 + i64::try_from(duration_ms).unwrap_or(0),
            duration_ms,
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
                path: "/api/contacts".to_owned(),
                normalized_route: "/api/contacts".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 90,
                end_ts_ms: 300,
                duration_ms: 210,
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
    fn flags_jsonb_operator_at_or_above_50ms() {
        let cfg = VeinConfig::default();
        let req = mk_req(vec![
            mk_q("q1", "SELECT id FROM contacts WHERE tags @> $1::jsonb", 50),
            mk_q(
                "q2",
                "SELECT id FROM contacts WHERE meta->>'tier' = $1",
                120,
            ),
            mk_q("q3", "SELECT id FROM contacts WHERE tags @> $1::jsonb", 49),
            mk_q("q4", "SELECT id FROM contacts WHERE id = $1", 120),
        ]);

        let findings = RequestRule::check(&UnindexedJsonbRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].evidence["duration_ms"], json!(50));
        assert_eq!(findings[1].evidence["duration_ms"], json!(120));
    }

    #[test]
    fn window_rule_flags_background_jsonb_and_skips_ignored_tables() {
        use std::collections::BTreeMap;

        let cfg = VeinConfig::default();
        let mut bg = mk_q("q-bg", "SELECT id FROM events WHERE data ? 'kind'", 75);
        bg.attribution = Attribution::Background;
        bg.request_id = None;

        let mut ignored = mk_q(
            "q-ign",
            "SELECT id FROM sessions WHERE sess->>'user' = $1",
            90,
        );
        ignored.attribution = Attribution::Background;
        ignored.request_id = None;

        let win = WindowView {
            window_start_ms: 90,
            window_end_ms: 300,
            requests: Vec::new(),
            queries: vec![bg, ignored],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = WindowRule::check(&UnindexedJsonbRule, &win, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].route, Attribution::Background.as_str());
    }
}
