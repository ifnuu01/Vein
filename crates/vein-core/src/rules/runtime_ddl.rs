//! `runtime-ddl` (High): `CREATE`/`ALTER`/`DROP`/`TRUNCATE` executed by the application at runtime.

use super::common::{
    FindingInput, TrackedFinding, all_tables_ignored, build_finding, query_evidence_object,
    sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{DdlKind, StatementKind, extract_sql_facts};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "runtime-ddl";

/// Detects runtime `ALTER`/`DROP`/`TRUNCATE`/`CREATE` DDL statements from app traffic or background queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuntimeDdlRule;

impl RuntimeDdlRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if query.parse_failed {
            return None;
        }
        let facts = extract_sql_facts(&query.sql_normalized)?;
        if facts.kind != StatementKind::Ddl {
            return None;
        }
        let ddl_kind = facts.ddl_kind?;
        if !matches!(
            ddl_kind,
            DdlKind::Create | DdlKind::Alter | DdlKind::Drop | DdlKind::Truncate
        ) {
            return None;
        }
        if all_tables_ignored(&facts.write_tables, config)
            || (facts.write_tables.is_empty() && all_tables_ignored(&facts.tables, config))
        {
            return None;
        }

        let ddl_label = match ddl_kind {
            DdlKind::Create => "CREATE",
            DdlKind::Alter => "ALTER",
            DdlKind::Drop => "DROP",
            DdlKind::Truncate => "TRUNCATE",
            DdlKind::Other => "DDL",
        };

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("ddl_kind".to_owned(), json!(ddl_label));
        evidence.insert("tables".to_owned(), json!(facts.tables));

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!("Runtime DDL (`{ddl_label}`) executed on `{route}`"),
            why: "Running schema-changing DDL or TRUNCATE from application traffic risks table locks or destructive data loss.".to_owned(),
            fix_direction: "Move schema changes to versioned offline migrations and use a least-privilege app DB role.".to_owned(),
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

impl RequestRule for RuntimeDdlRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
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

impl WindowRule for RuntimeDdlRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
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

    fn mk_q(id: &str, sql: &str, attr: Attribution) -> QueryEvent {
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
            command_tag: Some("ALTER TABLE".to_owned()),
            rows_affected: Some(0),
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
    fn flags_alter_drop_truncate_create_and_skips_dml_or_ignored_tables() {
        let cfg = VeinConfig::default();
        let req = RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/admin".to_owned(),
                normalized_route: "/api/admin".to_owned(),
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
            queries: vec![
                mk_q(
                    "q1",
                    "ALTER TABLE orders ADD COLUMN note text",
                    Attribution::Exact,
                ),
                mk_q("q2", "TRUNCATE TABLE orders", Attribution::Exact),
                mk_q(
                    "q3",
                    "SELECT * FROM orders WHERE id = $1",
                    Attribution::Exact,
                ),
                mk_q(
                    "q4",
                    "CREATE TABLE _prisma_migrations (id text)",
                    Attribution::Exact,
                ),
            ],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        };

        let findings = RequestRule::check(&RuntimeDdlRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "runtime-ddl");

        let bg_win = WindowView {
            window_start_ms: 100,
            window_end_ms: 200,
            requests: Vec::new(),
            queries: vec![mk_q(
                "q5",
                "DROP TABLE temp_orders",
                Attribution::Background,
            )],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert_eq!(WindowRule::check(&RuntimeDdlRule, &bg_win, &cfg).len(), 1);
    }
}
