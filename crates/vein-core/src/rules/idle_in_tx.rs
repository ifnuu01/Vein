//! `idle-in-transaction-gap` (High): gap >= 200 ms on the same connection while `prev.tx_state == InTransaction`.

use super::WindowRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass, TxState};
use crate::view::WindowView;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};

pub const RULE_ID: &str = "idle-in-transaction-gap";

/// Minimum idle gap (ms) inside an open transaction to trigger `idle-in-transaction-gap`.
pub const IDLE_IN_TX_GAP_MS: i64 = 200;

/// Detects >= 200 ms stalls between consecutive queries on the same connection while in a transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdleInTxGapRule;

impl IdleInTxGapRule {
    fn evaluate_window(&self, window: &WindowView) -> Vec<TrackedFinding> {
        let route_by_req: HashMap<&str, &str> = window
            .requests
            .iter()
            .map(|rv| (rv.request.id.as_str(), rv.request.normalized_route.as_str()))
            .collect();

        let mut by_conn: BTreeMap<&str, Vec<&QueryEvent>> = BTreeMap::new();
        for q in window.effective_queries() {
            if q.connection_id.is_empty() {
                continue;
            }
            by_conn.entry(q.connection_id.as_str()).or_default().push(q);
        }

        let mut findings = Vec::new();
        for (conn_id, mut queries) in by_conn {
            queries.sort_by(|a, b| {
                (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
                    b.start_ts_ms,
                    b.end_ts_ms,
                    b.id.as_str(),
                ))
            });

            for pair in queries.windows(2) {
                let [prev, next] = pair else {
                    continue;
                };
                if prev.tx_state != TxState::InTransaction {
                    continue;
                }
                let gap_ms = next.start_ts_ms.saturating_sub(prev.end_ts_ms).max(0);
                if gap_ms < IDLE_IN_TX_GAP_MS {
                    continue;
                }

                let req_id = prev.request_id.as_deref().or(next.request_id.as_deref());
                let route = req_id
                    .and_then(|rid| route_by_req.get(rid).copied())
                    .unwrap_or_else(|| Attribution::Background.as_str());

                let mut evidence = json!({
                    "connection_id": conn_id,
                    "gap_ms": gap_ms,
                    "threshold_ms": IDLE_IN_TX_GAP_MS,
                    "prev_query_id": prev.id,
                    "next_query_id": next.id,
                    "prev_sql_normalized": prev.sql_normalized,
                    "next_sql_normalized": next.sql_normalized,
                    "tx_state": prev.tx_state.as_str(),
                });
                if let Some(rid) = req_id
                    && let Some(obj) = evidence.as_object_mut()
                {
                    obj.insert("request_id".to_owned(), json!(rid));
                }

                let finding = build_finding(FindingInput {
                    capture_id: prev.capture_id.clone().or_else(|| next.capture_id.clone()),
                    rule_id: RULE_ID,
                    class: RuleClass::High,
                    route: route.to_owned(),
                    sql_fingerprint: next.sql_fingerprint.clone(),
                    attribution: Some(prev.attribution),
                    summary: format!(
                        "Idle in transaction on `{route}`: connection `{conn_id}` stalled {gap_ms} ms between queries"
                    ),
                    why: "Holding a PostgreSQL transaction open across application delays or external I/O blocks VACUUM, holds row locks, and exhausts pool connections.".to_owned(),
                    fix_direction: "Move external API calls, LLM calls, and heavy computation outside the BEGIN/COMMIT block.".to_owned(),
                    evidence,
                    first_seen_ts_ms: prev.end_ts_ms,
                    last_seen_ts_ms: next.start_ts_ms,
                });

                findings.push(TrackedFinding {
                    source_key: format!("{RULE_ID}:q:{}:{}", prev.id, next.id),
                    finding,
                });
            }
        }

        findings
    }
}

impl WindowRule for IdleInTxGapRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_window(window)
            .into_iter()
            .map(|t| t.finding)
            .collect()
    }

    fn check_tracked(&self, window: &WindowView, _config: &VeinConfig) -> Vec<TrackedFinding> {
        self.evaluate_window(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::{RequestAggregates, RequestView};
    use std::collections::{BTreeMap, BTreeSet};

    fn mk_q(id: &str, conn: &str, tx: TxState, start: i64, end: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: conn.to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "SELECT 1".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: tx,
            error_message: None,
            parse_failed: false,
            start_ts_ms: start,
            end_ts_ms: end,
            duration_ms: u64::try_from(end.saturating_sub(start).max(0)).unwrap_or(0),
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_window(queries: Vec<QueryEvent>) -> WindowView {
        let rv = RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 0,
                end_ts_ms: 1_000,
                duration_ms: 1_000,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: queries.clone(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        };
        WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![rv],
            queries,
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        }
    }

    #[test]
    fn flags_idle_in_tx_gap_over_200ms() {
        let cfg = VeinConfig::default();
        let tp = mk_window(vec![
            mk_q("q1", "c1", TxState::InTransaction, 100, 120),
            mk_q("q2", "c1", TxState::Idle, 350, 360),
        ]);
        assert_eq!(IdleInTxGapRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn handles_fast_gaps_idle_state_and_inverted_timestamps() {
        let cfg = VeinConfig::default();

        let fast_gap = mk_window(vec![
            mk_q("q1", "c1", TxState::InTransaction, 100, 120),
            mk_q("q2", "c1", TxState::Idle, 200, 210),
        ]);
        assert!(IdleInTxGapRule.check(&fast_gap, &cfg).is_empty());

        let not_in_tx = mk_window(vec![
            mk_q("q1", "c1", TxState::Idle, 100, 120),
            mk_q("q2", "c1", TxState::Idle, 500, 510),
        ]);
        assert!(IdleInTxGapRule.check(&not_in_tx, &cfg).is_empty());

        let inverted = mk_window(vec![
            mk_q("q1", "c1", TxState::InTransaction, 500, 600),
            mk_q("q2", "c1", TxState::InTransaction, 400, 450),
        ]);
        assert!(IdleInTxGapRule.check(&inverted, &cfg).is_empty());
    }
}
