//! `soft-delete-filter-missing` (Critical): self-learned soft-delete table queried without soft-delete filter.

use super::WindowRule;
use super::common::{
    FindingInput, build_finding, has_any_route_segment, is_table_ignored, normalize_table_name,
    query_evidence_object, resolve_query_facts,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{SqlFacts, StatementKind};
use crate::view::{RequestView, WindowView};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};

pub const RULE_ID: &str = "soft-delete-filter-missing";

const SOFT_DELETE_COLUMNS: [&str; 4] = ["deleted_at", "is_deleted", "deleted", "archived_at"];
const ADMIN_TRASH_SEGMENTS: [&str; 5] = ["admin", "trash", "deleted", "archive", "audit"];

/// Infers soft-deleted tables from window traffic and flags `SELECT`s missing the soft-delete predicate.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftDeleteFilterMissingRule;

impl WindowRule for SoftDeleteFilterMissingRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        let effective = window.effective_queries();
        let mut soft_delete_tables: BTreeSet<String> = BTreeSet::new();

        // Pass 1: self-learn tables using soft-delete predicates without external config.
        for q in &effective {
            let Some(facts) = resolve_query_facts(q) else {
                continue;
            };
            if !has_soft_delete_where_column(&facts) {
                continue;
            }
            for tbl in learn_soft_delete_tables(q, &facts, config) {
                soft_delete_tables.insert(tbl);
            }
        }

        if soft_delete_tables.is_empty() {
            return Vec::new();
        }

        let req_by_id: HashMap<&str, &RequestView> = window
            .requests
            .iter()
            .map(|rv| (rv.request.id.as_str(), rv))
            .collect();

        let mut findings = Vec::new();
        for q in &effective {
            let Some(facts) = resolve_query_facts(q) else {
                continue;
            };
            if facts.kind != StatementKind::Select || has_soft_delete_where_column(&facts) {
                continue;
            }

            let matched_tables: Vec<String> = facts
                .tables
                .iter()
                .filter(|t| !is_table_ignored(t, config))
                .map(|t| normalize_table_name(t))
                .filter(|t| soft_delete_tables.contains(t))
                .collect();
            if matched_tables.is_empty() {
                continue;
            }

            let req_view = q
                .request_id
                .as_deref()
                .and_then(|rid| req_by_id.get(rid).copied());
            let route = req_view.map_or_else(
                || Attribution::Background.as_str(),
                |rv| rv.request.normalized_route.as_str(),
            );
            if let Some(rv) = req_view
                && has_any_route_segment(
                    &rv.request.normalized_route,
                    &rv.request.path,
                    &ADMIN_TRASH_SEGMENTS,
                )
            {
                continue;
            }

            let mut evidence = query_evidence_object(q, route, q.rows_affected);
            if let Some(rid) = q.request_id.as_deref() {
                evidence.insert("request_id".to_owned(), json!(rid));
            }
            evidence.insert("soft_delete_tables".to_owned(), json!(matched_tables));

            findings.push(build_finding(FindingInput {
                capture_id: q.capture_id.clone(),
                rule_id: RULE_ID,
                class: RuleClass::Critical,
                route: route.to_owned(),
                sql_fingerprint: q.sql_fingerprint.clone(),
                attribution: Some(q.attribution),
                summary: format!(
                    "Soft-delete filter missing on `{}` (`{route}`)",
                    matched_tables.join(", ")
                ),
                why: "Other queries filter this table with a soft-delete column (`deleted_at` / `is_deleted`), so omitting that predicate exposes deleted records.".to_owned(),
                fix_direction: "Add `WHERE deleted_at IS NULL` (or default ORM soft-delete scope / Postgres view) on non-admin queries.".to_owned(),
                evidence: serde_json::Value::Object(evidence),
                first_seen_ts_ms: q.start_ts_ms,
                last_seen_ts_ms: q.end_ts_ms,
            }));
        }

        findings
    }
}

fn has_soft_delete_where_column(facts: &SqlFacts) -> bool {
    facts.where_columns.iter().any(|col| {
        SOFT_DELETE_COLUMNS
            .iter()
            .any(|sd| col.eq_ignore_ascii_case(sd))
    })
}

fn learn_soft_delete_tables(
    query: &QueryEvent,
    facts: &SqlFacts,
    config: &VeinConfig,
) -> Vec<String> {
    let non_ignored: Vec<String> = facts
        .tables
        .iter()
        .filter(|t| !is_table_ignored(t, config))
        .map(|t| normalize_table_name(t))
        .collect();

    // Single-table predicates cleanly identify the owning table; for JOINs check explicit qualification.
    if non_ignored.len() <= 1 {
        return non_ignored;
    }

    let sql_lower = query.sql_normalized.to_ascii_lowercase();
    non_ignored
        .into_iter()
        .filter(|tbl| {
            SOFT_DELETE_COLUMNS
                .iter()
                .any(|sd| sql_lower.contains(&format!("{tbl}.{sd}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeMap;

    fn mk_q(id: &str, req_id: &str, sql: &str, ts: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: Some("cap-1".to_owned()),
            connection_id: "c1".to_owned(),
            request_id: Some(req_id.to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 5".to_owned()),
            rows_affected: None,
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: ts,
            end_ts_ms: ts + 5,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_req(id: &str, route: &str, queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: route.to_owned(),
                normalized_route: route.to_owned(),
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
    fn flags_missing_soft_delete_filter_after_learning_from_window() {
        let q1 = mk_q(
            "q1",
            "r1",
            "SELECT id, email FROM users WHERE deleted_at IS NULL",
            110,
        );
        let q2 = mk_q(
            "q2",
            "r2",
            "SELECT id, email FROM users WHERE org_id = $1",
            150,
        );
        let window = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![
                mk_req("r1", "/api/users", vec![q1.clone()]),
                mk_req("r2", "/api/export/users", vec![q2.clone()]),
            ],
            queries: vec![q1, q2],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = SoftDeleteFilterMissingRule.check(&window, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::Critical);
        assert_eq!(findings[0].route, "/api/export/users");
    }

    #[test]
    fn skips_admin_trash_routes_and_filtered_queries_and_unlearned_tables() {
        let q1 = mk_q(
            "q1",
            "r1",
            "SELECT id FROM users WHERE deleted_at IS NULL",
            110,
        );
        let q2 = mk_q("q2", "r2", "SELECT id FROM users", 150);
        let q3 = mk_q(
            "q3",
            "r3",
            "SELECT id FROM users WHERE deleted_at IS NULL",
            180,
        );
        let window = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![
                mk_req("r1", "/api/users", vec![q1.clone()]),
                mk_req("r2", "/api/admin/users", vec![q2.clone()]),
                mk_req("r3", "/api/users/active", vec![q3.clone()]),
            ],
            queries: vec![q1, q2, q3],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        assert!(
            SoftDeleteFilterMissingRule
                .check(&window, &VeinConfig::default())
                .is_empty()
        );
    }
}
