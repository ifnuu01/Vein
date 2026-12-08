//! `mass-write` (Critical): unguarded UPDATE/DELETE without WHERE, or write rows > `mass_write.max_rows`.

use super::common::{
    FindingInput, TrackedFinding, TxControlKind, all_tables_ignored, build_finding,
    is_tx_control_sql, query_evidence_object, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::{RequestView, WindowView, classify_query_rows};
use serde_json::json;

pub const RULE_ID: &str = "mass-write";

/// Detects `UPDATE`/`DELETE` without `WHERE`, or any write exceeding `mass_write.max_rows`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MassWriteRule;

impl MassWriteRule {
    pub(super) fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
            return None;
        }

        let facts = (!query.parse_failed)
            .then(|| extract_sql_facts(&query.sql_normalized))
            .flatten();

        if let Some(f) = facts.as_ref()
            && (all_tables_ignored(&f.write_tables, config)
                || (f.write_tables.is_empty() && all_tables_ignored(&f.tables, config)))
        {
            return None;
        }

        let (_, rows_written) = classify_query_rows(query);
        let missing_where = facts.as_ref().is_some_and(|f| {
            matches!(f.kind, StatementKind::Update | StatementKind::Delete) && !f.has_where
        });
        let exceeds_max_rows = rows_written > config.mass_write.max_rows;

        if !missing_where && !exceeds_max_rows {
            return None;
        }

        let mut evidence = query_evidence_object(query, route, Some(rows_written));
        evidence.insert("missing_where".to_owned(), json!(missing_where));
        evidence.insert("max_rows".to_owned(), json!(config.mass_write.max_rows));
        if let Some(f) = facts.as_ref() {
            evidence.insert("tables".to_owned(), json!(f.write_tables));
        }

        let summary = if missing_where {
            format!(
                "Mass write on `{route}`: {} without WHERE clause ({rows_written} rows affected)",
                facts.as_ref().map_or("write", |f| match f.kind {
                    StatementKind::Delete => "DELETE",
                    StatementKind::Update => "UPDATE",
                    StatementKind::Select
                    | StatementKind::Insert
                    | StatementKind::Ddl
                    | StatementKind::Other => "write",
                })
            )
        } else {
            format!(
                "Mass write on `{route}`: {rows_written} rows affected (limit {})",
                config.mass_write.max_rows
            )
        };

        let finding = build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary,
            why: "An unguarded or high-volume write can corrupt or wipe production data in a single statement.".to_owned(),
            fix_direction: "Add a selective WHERE predicate and cap batch sizes below mass_write.max_rows.".to_owned(),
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

impl RequestRule for MassWriteRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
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

impl WindowRule for MassWriteRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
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

    fn mk_req() -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "DELETE".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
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
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    fn mk_query(id: &str, sql: &str, tag: &str, rows: u64, attr: Attribution) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: attr,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some(tag.to_owned()),
            rows_affected: Some(rows),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 110,
            end_ts_ms: 150,
            duration_ms: 40,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_delete_without_where_and_update_over_max_rows() {
        let cfg = VeinConfig::default();
        let mut req = mk_req();
        req.queries.push(mk_query(
            "q1",
            "DELETE FROM orders",
            "DELETE 1",
            1,
            Attribution::Exact,
        ));
        req.queries.push(mk_query(
            "q2",
            "UPDATE orders SET status = $1 WHERE id = ANY($2)",
            "UPDATE 500",
            500,
            Attribution::Likely,
        ));

        let findings = RequestRule::check(&MassWriteRule, &req, &cfg);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "mass-write");
        assert_eq!(findings[0].class, RuleClass::Critical);
        assert_eq!(findings[1].evidence["rows"], json!(500));
    }

    #[test]
    fn skips_guarded_small_writes_and_ignored_tables() {
        let cfg = VeinConfig::default();
        let mut req = mk_req();
        req.queries.push(mk_query(
            "q1",
            "UPDATE orders SET status = $1 WHERE id = ANY($2)",
            "UPDATE 50",
            50,
            Attribution::Exact,
        ));
        req.queries.push(mk_query(
            "q2",
            "DELETE FROM session",
            "DELETE 200",
            200,
            Attribution::Exact,
        ));

        let findings = RequestRule::check(&MassWriteRule, &req, &cfg);
        assert!(findings.is_empty());
    }

    #[test]
    fn checks_background_queries_via_window_rule() {
        let cfg = VeinConfig::default();
        let mut bg = mk_query(
            "qbg",
            "DELETE FROM invoices",
            "DELETE 3",
            3,
            Attribution::Background,
        );
        bg.request_id = None;
        let window = WindowView {
            window_start_ms: 100,
            window_end_ms: 200,
            requests: Vec::new(),
            queries: vec![bg],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = WindowRule::check(&MassWriteRule, &window, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].route, "background");
    }
}
