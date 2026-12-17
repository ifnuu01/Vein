//! `pooler-incompatible-session-state` (High): session-level SQL constructs incompatible with Transaction Pooling (PgBouncer / Supabase / Neon).

use super::common::{
    FindingInput, TxControlKind, all_tables_ignored, build_finding, is_tx_control_sql,
    query_evidence_object, resolve_query_facts, sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "pooler-incompatible-session-state";

/// Detects session-scoped SQL (`SET` without `LOCAL`, `LISTEN`, `CREATE TEMP TABLE`, session advisory locks)
/// that corrupts state or breaks when deployed behind transaction poolers.
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolerIncompatibleSessionStateRule;

impl PoolerIncompatibleSessionStateRule {
    fn evaluate_query(
        &self,
        query: &QueryEvent,
        route: &str,
        config: &VeinConfig,
    ) -> Option<Finding> {
        if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
            return None;
        }
        if let Some(facts) = resolve_query_facts(query)
            && all_tables_ignored(&facts.tables, config)
        {
            return None;
        }

        let construct = detect_session_construct(&query.sql_normalized)?;
        let mut evidence = query_evidence_object(query, route, query.rows_affected);
        evidence.insert("session_construct".to_owned(), json!(construct));

        Some(build_finding(FindingInput {
            capture_id: query.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: route.to_owned(),
            sql_fingerprint: query.sql_fingerprint.clone(),
            attribution: Some(query.attribution),
            summary: format!("Transaction-pooler unsafe SQL (`{construct}`) on `{route}`"),
            why: "Session-scoped Postgres state (`SET` without `LOCAL`, `CREATE TEMP TABLE`, `LISTEN`, session advisory locks) leaks across requests or fails under PgBouncer/Supabase/Neon transaction pooling.".to_owned(),
            fix_direction: "Use `SET LOCAL` inside a transaction, `pg_advisory_xact_lock`, CTEs instead of temp tables, or a dedicated session-mode connection.".to_owned(),
            evidence: serde_json::Value::Object(evidence),
            first_seen_ts_ms: query.start_ts_ms,
            last_seen_ts_ms: query.end_ts_ms,
        }))
    }
}

impl RequestRule for PoolerIncompatibleSessionStateRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        sorted_effective_queries(request)
            .into_iter()
            .filter_map(|q| self.evaluate_query(q, &request.request.normalized_route, config))
            .collect()
    }
}

impl WindowRule for PoolerIncompatibleSessionStateRule {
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
            .filter_map(|q| self.evaluate_query(q, Attribution::Background.as_str(), config))
            .collect()
    }
}

fn detect_session_construct(sql: &str) -> Option<&'static str> {
    let collapsed = sql
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if collapsed.is_empty() {
        return None;
    }
    if collapsed.starts_with("set ") {
        if collapsed.starts_with("set local ")
            || collapsed.starts_with("set transaction ")
            || collapsed.starts_with("set constraints ")
        {
            return None;
        }
        return Some("SESSION_SET");
    }
    if collapsed.starts_with("reset ") || collapsed == "reset all" {
        return Some("SESSION_RESET");
    }
    if collapsed.starts_with("listen ") || collapsed.starts_with("unlisten ") {
        return Some("LISTEN_UNLISTEN");
    }
    if collapsed.contains("create temp table ")
        || collapsed.contains("create temporary table ")
        || collapsed.contains("create temp view ")
        || collapsed.contains("create temporary view ")
    {
        return Some("CREATE_TEMP_TABLE");
    }
    if collapsed.starts_with("prepare ") || collapsed.starts_with("deallocate ") {
        return Some("SQL_PREPARE_DEALLOCATE");
    }
    if collapsed.contains("pg_advisory_lock(")
        || collapsed.contains("pg_try_advisory_lock(")
        || collapsed.contains("pg_advisory_lock_shared(")
        || collapsed.contains("pg_try_advisory_lock_shared(")
    {
        return Some("SESSION_ADVISORY_LOCK");
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(sql: &str) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "POST".to_owned(),
                path: "/api/jobs".to_owned(),
                normalized_route: "/api/jobs".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 130,
                duration_ms: 30,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![QueryEvent {
                id: "q1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                connection_id: "c1".to_owned(),
                request_id: Some("r1".to_owned()),
                attribution: Attribution::Exact,
                sql_normalized: sql.to_owned(),
                sql_fingerprint: "fp1".to_owned(),
                param_count: 0,
                param_types: None,
                params_redacted: Vec::new(),
                command_tag: Some("SET".to_owned()),
                rows_affected: None,
                tx_state: TxState::Idle,
                error_message: None,
                parse_failed: false,
                start_ts_ms: 110,
                end_ts_ms: 120,
                duration_ms: 10,
                traceparent: None,
                meta: IngestMeta::default(),
            }],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn triggers_on_session_set_temp_table_listen_and_session_lock() {
        for sql in [
            "SET search_path TO tenant_a, public",
            "CREATE TEMP TABLE tmp_export (id int)",
            "LISTEN order_updates",
            "SELECT pg_advisory_lock($1)",
            "PREPARE my_plan AS SELECT 1",
        ] {
            let rv = mk_req(sql);
            let findings = RequestRule::check(
                &PoolerIncompatibleSessionStateRule,
                &rv,
                &VeinConfig::default(),
            );
            assert_eq!(findings.len(), 1, "expected trigger for `{sql}`");
            assert_eq!(findings[0].rule_id, RULE_ID);
            assert_eq!(findings[0].class, RuleClass::High);
        }
    }

    #[test]
    fn allows_tx_local_set_xact_locks_and_normal_queries() {
        for sql in [
            "SET LOCAL search_path = tenant_a",
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SELECT pg_advisory_xact_lock($1)",
            "SELECT id, status FROM orders WHERE id = $1",
        ] {
            let rv = mk_req(sql);
            assert!(
                RequestRule::check(
                    &PoolerIncompatibleSessionStateRule,
                    &rv,
                    &VeinConfig::default(),
                )
                .is_empty(),
                "unexpected finding for safe `{sql}`"
            );
        }
    }
}
