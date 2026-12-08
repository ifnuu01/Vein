//! `tenant-filter-missing` (High, heuristic): `tenancy.tables` accessed without `tenancy.column` predicate.

use super::common::{
    FindingInput, TrackedFinding, build_finding, is_table_ignored, normalize_table_name,
    query_evidence_object, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "tenant-filter-missing";

/// Heuristic rule checking whether `tenancy.tables` queries scope by `tenancy.column`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TenantFilterMissingRule;

impl TenantFilterMissingRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let tenant_col = config
            .tenancy
            .column
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())?;
        if config.tenancy.tables.is_empty() || query.parse_failed {
            return None;
        }

        // Never guess when AST facts are unavailable.
        let facts = extract_sql_facts(&query.sql_normalized)?;
        let target_tables = match facts.kind {
            StatementKind::Insert => {
                if facts.write_tables.is_empty() {
                    &facts.tables
                } else {
                    &facts.write_tables
                }
            }
            StatementKind::Select | StatementKind::Update | StatementKind::Delete => &facts.tables,
            StatementKind::Ddl | StatementKind::Other => return None,
        };

        let matched_tables: Vec<String> = target_tables
            .iter()
            .filter(|tbl| !is_table_ignored(tbl, config) && is_tenant_table(tbl, config))
            .cloned()
            .collect();
        if matched_tables.is_empty() {
            return None;
        }

        let has_tenant_filter = match facts.kind {
            StatementKind::Insert => facts
                .insert_columns
                .iter()
                .any(|col| col.eq_ignore_ascii_case(tenant_col)),
            StatementKind::Select | StatementKind::Update | StatementKind::Delete => {
                facts.has_where
                    && facts
                        .where_columns
                        .iter()
                        .any(|col| col.eq_ignore_ascii_case(tenant_col))
            }
            StatementKind::Ddl | StatementKind::Other => return None,
        };

        if has_tenant_filter {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("heuristic".to_owned(), json!(true));
        evidence.insert("tenant_column".to_owned(), json!(tenant_col));
        evidence.insert("tables".to_owned(), json!(matched_tables));
        evidence.insert("has_where".to_owned(), json!(facts.has_where));
        evidence.insert("where_columns".to_owned(), json!(facts.where_columns));
        evidence.insert("insert_columns".to_owned(), json!(facts.insert_columns));

        let missing_location = match facts.kind {
            StatementKind::Insert => "INSERT column list",
            StatementKind::Select | StatementKind::Update | StatementKind::Delete => "WHERE clause",
            StatementKind::Ddl | StatementKind::Other => "query",
        };

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!(
                "Tenant filter missing (heuristic) on `{route}`: `{}` lacks `{tenant_col}` in {missing_location}",
                matched_tables.join(", ")
            ),
            why: "Heuristic check: querying or writing a multi-tenant table without the tenant column risks cross-tenant data access.".to_owned(),
            fix_direction: format!(
                "Include `{tenant_col}` in the {missing_location} (or rely on verified Postgres RLS policies)."
            ),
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

fn is_tenant_table(table: &str, config: &VeinConfig) -> bool {
    let norm = normalize_table_name(table);
    config
        .tenancy
        .tables
        .iter()
        .any(|t| normalize_table_name(t) == norm)
}

impl RequestRule for TenantFilterMissingRule {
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

impl WindowRule for TenantFilterMissingRule {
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
    use crate::config::TenancyConfig;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_cfg() -> VeinConfig {
        VeinConfig {
            tenancy: TenancyConfig {
                column: Some("company_id".to_owned()),
                tables: vec!["orders".to_owned(), "invoices".to_owned()],
            },
            ..VeinConfig::default()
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

    fn mk_q(id: &str, sql: &str, parse_failed: bool) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed,
            start_ts_ms: 110,
            end_ts_ms: 120,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_missing_tenant_in_where_or_insert_and_labels_heuristic() {
        let cfg = mk_cfg();
        let req = mk_req(vec![
            mk_q("q1", "SELECT * FROM orders WHERE id = $1", false),
            mk_q(
                "q2",
                "INSERT INTO invoices (id, total) VALUES ($1, $2)",
                false,
            ),
        ]);
        let findings = RequestRule::check(&TenantFilterMissingRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].summary.contains("heuristic"));
        assert!(findings[1].summary.contains("heuristic"));
    }

    #[test]
    fn allows_scoped_queries_and_skips_parse_failures() {
        let cfg = mk_cfg();
        let req = mk_req(vec![
            mk_q(
                "q1",
                "SELECT * FROM orders WHERE id = $1 AND company_id = $2",
                false,
            ),
            mk_q(
                "q2",
                "INSERT INTO invoices (id, company_id, total) VALUES ($1, $2, $3)",
                false,
            ),
            mk_q("q3", "SELECT * FROM orders WHERE ???", true),
        ]);
        assert!(RequestRule::check(&TenantFilterMissingRule, &req, &cfg).is_empty());
    }
}
