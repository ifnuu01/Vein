//! `side-effect-then-fail` (Critical): request committed (or autocommitted) a DB write, then returned HTTP 5xx.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, TxControlKind, build_finding, is_5xx, is_non_ignored_write_query,
    is_tx_control_sql, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, QueryEvent, RuleClass, TxState};
use crate::sql::extract_sql_facts;
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "side-effect-then-fail";

/// Detects requests that persisted non-ignored DB writes (via autocommit or `COMMIT`)
/// before returning a `5xx` HTTP response.
#[derive(Debug, Clone, Copy, Default)]
pub struct SideEffectThenFailRule;

impl SideEffectThenFailRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if !is_5xx(request.request.status) {
            return None;
        }

        let committed_writes = collect_committed_writes(request, config);
        let first_write = committed_writes.first().copied()?;
        let last_write = committed_writes.last().copied().unwrap_or(first_write);

        let sql_samples: Vec<&str> = committed_writes
            .iter()
            .take(5)
            .map(|q| q.sql_normalized.as_str())
            .collect();

        let evidence = json!({
            "http_status": request.request.status,
            "committed_write_count": committed_writes.len(),
            "tx_state": last_write.tx_state.as_str(),
            "sql_normalized": first_write.sql_normalized,
            "committed_queries": sql_samples,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(first_write.attribution),
            summary: format!(
                "Side-effect then HTTP {} on `{}` ({} committed write(s))",
                request.request.status,
                request.request.normalized_route,
                committed_writes.len()
            ),
            why: "Database writes already persisted before the handler failed with 5xx, leaving partial state behind.".to_owned(),
            fix_direction: "Wrap all writes in a single transaction that rolls back on error before returning 5xx.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:r:{}", request.request.id),
            finding,
        })
    }
}

fn collect_committed_writes<'a>(
    request: &'a RequestView,
    config: &VeinConfig,
) -> Vec<&'a QueryEvent> {
    let mut pending_tx_writes: Vec<&'a QueryEvent> = Vec::new();
    let mut committed_writes: Vec<&'a QueryEvent> = Vec::new();

    for query in sorted_effective_queries(request) {
        match is_tx_control_sql(&query.sql_normalized) {
            TxControlKind::Rollback => {
                pending_tx_writes.clear();
            }
            TxControlKind::Commit => {
                if query.error_message.is_none() && query.tx_state != TxState::Failed {
                    committed_writes.append(&mut pending_tx_writes);
                }
            }
            TxControlKind::Begin => {}
            TxControlKind::None => {
                if query.error_message.is_some() || query.tx_state == TxState::Failed {
                    continue;
                }
                let facts = (!query.parse_failed)
                    .then(|| extract_sql_facts(&query.sql_normalized))
                    .flatten();
                if !is_non_ignored_write_query(query, facts.as_ref(), config) {
                    continue;
                }
                match query.tx_state {
                    TxState::Idle => committed_writes.push(query),
                    TxState::InTransaction => pending_tx_writes.push(query),
                    TxState::Failed => {}
                }
            }
        }
    }

    committed_writes
}

impl RequestRule for SideEffectThenFailRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_request(request, config)
            .map(|t| t.finding)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/checkout".to_owned(),
                normalized_route: "/api/checkout".to_owned(),
                query_string: None,
                status,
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

    fn mk_q(id: &str, sql: &str, tag: &str, rows: u64, tx: TxState, ts: i64) -> QueryEvent {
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
            command_tag: Some(tag.to_owned()),
            rows_affected: Some(rows),
            tx_state: tx,
            error_message: None,
            parse_failed: false,
            start_ts_ms: ts,
            end_ts_ms: ts + 5,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_autocommit_and_committed_tx_writes_before_500() {
        let cfg = VeinConfig::default();
        let autocommit = mk_req(
            500,
            vec![mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                "INSERT 0 1",
                1,
                TxState::Idle,
                110,
            )],
        );
        assert_eq!(SideEffectThenFailRule.check(&autocommit, &cfg).len(), 1);

        let committed_tx = mk_req(
            503,
            vec![
                mk_q("q1", "BEGIN", "BEGIN", 0, TxState::InTransaction, 110),
                mk_q(
                    "q2",
                    "INSERT INTO orders (id) VALUES ($1)",
                    "INSERT 0 1",
                    1,
                    TxState::InTransaction,
                    120,
                ),
                mk_q("q3", "COMMIT", "COMMIT", 0, TxState::Idle, 130),
            ],
        );
        assert_eq!(SideEffectThenFailRule.check(&committed_tx, &cfg).len(), 1);
    }

    #[test]
    fn ignores_rolled_back_writes_2xx_and_ignored_tables() {
        let cfg = VeinConfig::default();

        let rolled_back = mk_req(
            500,
            vec![
                mk_q("q1", "BEGIN", "BEGIN", 0, TxState::InTransaction, 110),
                mk_q(
                    "q2",
                    "INSERT INTO orders (id) VALUES ($1)",
                    "INSERT 0 1",
                    1,
                    TxState::InTransaction,
                    120,
                ),
                mk_q("q3", "ROLLBACK", "ROLLBACK", 0, TxState::Idle, 130),
            ],
        );
        assert!(SideEffectThenFailRule.check(&rolled_back, &cfg).is_empty());

        let ignored_only = mk_req(
            500,
            vec![mk_q(
                "q1",
                "INSERT INTO session (sid) VALUES ($1)",
                "INSERT 0 1",
                1,
                TxState::Idle,
                110,
            )],
        );
        assert!(SideEffectThenFailRule.check(&ignored_only, &cfg).is_empty());

        let ok_resp = mk_req(
            200,
            vec![mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                "INSERT 0 1",
                1,
                TxState::Idle,
                110,
            )],
        );
        assert!(SideEffectThenFailRule.check(&ok_resp, &cfg).is_empty());
    }
}
