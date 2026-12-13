//! `empty-transaction-noop` (Performance): `BEGIN` immediately followed by `COMMIT`/`ROLLBACK` on the same connection.

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, build_finding, is_tx_control_sql, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::RequestView;
use serde_json::json;
use std::collections::HashMap;

pub const RULE_ID: &str = "empty-transaction-noop";

/// Detects `BEGIN` followed immediately by `COMMIT` or `ROLLBACK` on the same connection
/// with no read/write SQL executed in between.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyTxRule;

impl RequestRule for EmptyTxRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let mut pending_begin: HashMap<&str, &QueryEvent> = HashMap::new();
        let mut empty_pairs: Vec<serde_json::Value> = Vec::new();
        let mut first_attr: Option<Attribution> = None;

        for q in sorted_effective_queries(request) {
            let conn = q.connection_id.as_str();
            match is_tx_control_sql(&q.sql_normalized) {
                TxControlKind::Begin => {
                    pending_begin.insert(conn, q);
                }
                TxControlKind::Commit | TxControlKind::Rollback => {
                    if let Some(begin_q) = pending_begin.remove(conn) {
                        if first_attr.is_none() {
                            first_attr = Some(begin_q.attribution);
                        }
                        empty_pairs.push(json!({
                            "connection_id": conn,
                            "begin_query_id": begin_q.id,
                            "end_query_id": q.id,
                            "end_sql": q.sql_normalized,
                        }));
                    }
                }
                TxControlKind::None => {
                    pending_begin.remove(conn);
                }
            }
        }

        if empty_pairs.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "empty_tx_count": empty_pairs.len(),
            "pairs": empty_pairs,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr.or(Some(Attribution::Exact)),
            summary: format!(
                "Empty transaction no-op on `{}` ({} BEGIN/COMMIT-ROLLBACK pair(s) with zero SQL inside)",
                request.request.normalized_route,
                evidence["empty_tx_count"].as_u64().unwrap_or(1)
            ),
            why: "Opening and closing a transaction without running any queries wastes two database round-trips and transaction ID/snapshot setup.".to_owned(),
            fix_direction: "Defer starting a database transaction until a query actually needs to execute, or skip the tx wrapper on no-op branches.".to_owned(),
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
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_q(id: &str, conn: &str, sql: &str, ts: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: conn.to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: None,
            rows_affected: None,
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: ts,
            end_ts_ms: ts + 2,
            duration_ms: 2,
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
                path: "/api/sync".to_owned(),
                normalized_route: "/api/sync".to_owned(),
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

    #[test]
    fn flags_empty_begin_commit_or_rollback() {
        let cfg = VeinConfig::default();
        let tp = mk_req(vec![
            mk_q("q1", "c1", "BEGIN", 105),
            mk_q("q2", "c1", "COMMIT", 110),
        ]);
        assert_eq!(EmptyTxRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn ignores_non_empty_transaction() {
        let cfg = VeinConfig::default();
        let non_empty = mk_req(vec![
            mk_q("q1", "c1", "BEGIN", 105),
            mk_q("q2", "c1", "SELECT 1", 108),
            mk_q("q3", "c1", "COMMIT", 112),
        ]);
        assert!(EmptyTxRule.check(&non_empty, &cfg).is_empty());
    }
}
