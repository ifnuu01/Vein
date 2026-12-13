//! `cross-connection-tx-split` (High): one request uses >= 2 connections touching the same non-ignored table while >= 1 is `InTransaction`.

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, build_finding, is_table_ignored, is_tx_control_sql,
    normalize_table_name, resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass, TxState};
use crate::view::RequestView;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub const RULE_ID: &str = "cross-connection-tx-split";

#[derive(Default)]
struct TableTouch<'a> {
    connections: BTreeSet<&'a str>,
    has_in_tx: bool,
    query_ids: Vec<&'a str>,
}

/// Detects a single request splitting queries on the same non-ignored table across >= 2
/// connections while at least one query is inside a transaction (`TxState::InTransaction`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CrossConnTxRule;

impl RequestRule for CrossConnTxRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let queries = sorted_effective_queries(request);
        let mut all_conns: BTreeSet<&str> = BTreeSet::new();
        let mut any_in_tx = false;
        let mut by_table: BTreeMap<String, TableTouch<'_>> = BTreeMap::new();
        let mut first_attr: Option<Attribution> = None;

        for q in queries {
            if !q.connection_id.is_empty() {
                all_conns.insert(q.connection_id.as_str());
            }
            if q.tx_state == TxState::InTransaction {
                any_in_tx = true;
            }
            if is_tx_control_sql(&q.sql_normalized) != TxControlKind::None {
                continue;
            }
            let Some(facts) = resolve_query_facts(q) else {
                continue;
            };
            for tbl in &facts.tables {
                if is_table_ignored(tbl, config) {
                    continue;
                }
                if first_attr.is_none() {
                    first_attr = Some(q.attribution);
                }
                let entry = by_table.entry(normalize_table_name(tbl)).or_default();
                if !q.connection_id.is_empty() {
                    entry.connections.insert(q.connection_id.as_str());
                }
                if q.tx_state == TxState::InTransaction {
                    entry.has_in_tx = true;
                }
                entry.query_ids.push(q.id.as_str());
            }
        }

        if all_conns.len() < 2 || !any_in_tx {
            return Vec::new();
        }

        let split_tables: Vec<(String, Vec<&str>, Vec<&str>)> = by_table
            .into_iter()
            .filter(|(_, touch)| touch.connections.len() >= 2 && touch.has_in_tx)
            .map(|(tbl, touch)| {
                (
                    tbl,
                    touch.connections.into_iter().collect(),
                    touch.query_ids,
                )
            })
            .collect();

        if split_tables.is_empty() {
            return Vec::new();
        }

        let table_names: Vec<&str> = split_tables.iter().map(|(t, _, _)| t.as_str()).collect();
        let evidence = json!({
            "connections": all_conns.into_iter().collect::<Vec<_>>(),
            "shared_tables": split_tables.iter().map(|(t, c, qids)| json!({
                "table": t,
                "connections": c,
                "query_ids": qids,
            })).collect::<Vec<_>>(),
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Cross-connection transaction split on `{}`: table(s) [{}] touched across multiple connections while transaction is open",
                request.request.normalized_route,
                table_names.join(", ")
            ),
            why: "Querying or writing the same table on a separate pool connection while a transaction is open risks self-deadlocks and dirty/stale reads of uncommitted writes.".to_owned(),
            fix_direction: "Pass the transaction client/handle (`tx`) down to all helper/repository calls within the request.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, QueryEvent};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_q(id: &str, conn: &str, sql: &str, tx: TxState) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: conn.to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: tx,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 110,
            end_ts_ms: 120,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_req(queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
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
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_split_on_same_table_across_connections() {
        let cfg = VeinConfig::default();
        let tp = mk_req(vec![
            mk_q(
                "q1",
                "c1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::InTransaction,
            ),
            mk_q(
                "q2",
                "c2",
                "SELECT * FROM orders WHERE id = $1",
                TxState::Idle,
            ),
        ]);
        assert_eq!(CrossConnTxRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn respects_ignore_tables_distinct_tables_and_single_conn() {
        let cfg = VeinConfig::default();

        let ignored = mk_req(vec![
            mk_q(
                "q1",
                "c1",
                "UPDATE sessions SET data = $1 WHERE id = $2",
                TxState::InTransaction,
            ),
            mk_q(
                "q2",
                "c2",
                "SELECT * FROM sessions WHERE id = $1",
                TxState::Idle,
            ),
        ]);
        assert!(CrossConnTxRule.check(&ignored, &cfg).is_empty());

        let diff_tables = mk_req(vec![
            mk_q(
                "q1",
                "c1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::InTransaction,
            ),
            mk_q(
                "q2",
                "c2",
                "SELECT * FROM users WHERE id = $1",
                TxState::Idle,
            ),
        ]);
        assert!(CrossConnTxRule.check(&diff_tables, &cfg).is_empty());

        let same_conn = mk_req(vec![
            mk_q(
                "q1",
                "c1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::InTransaction,
            ),
            mk_q(
                "q2",
                "c1",
                "SELECT * FROM orders WHERE id = $1",
                TxState::InTransaction,
            ),
        ]);
        assert!(CrossConnTxRule.check(&same_conn, &cfg).is_empty());
    }
}
