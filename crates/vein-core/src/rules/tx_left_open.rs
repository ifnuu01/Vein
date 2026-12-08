//! `tx-left-open` (High): DB connection remains in `TxState::InTransaction` (`T`) 1.5 s after HTTP response ends.

use super::WindowRule;
use super::common::{FindingInput, TrackedFinding, build_finding, sorted_effective_queries};
use crate::config::VeinConfig;
use crate::event::{Finding, QueryEvent, RuleClass, TxState};
use crate::view::{RequestView, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "tx-left-open";

/// Observation delay (ms) after `http.end_ts_ms` so a `COMMIT` in a `finally` block is not flagged.
pub const TX_LEFT_OPEN_OBSERVATION_MS: i64 = 1_500;

/// Detects connections left in `TxState::InTransaction` >= 1.5 s after an HTTP request completes.
#[derive(Debug, Clone, Copy, Default)]
pub struct TxLeftOpenRule;

impl TxLeftOpenRule {
    pub(super) fn evaluate_window(
        &self,
        window: &WindowView,
        _config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let mut out = Vec::new();

        for rv in &window.requests {
            if let Some(tracked) = check_request_tx_left_open(rv, window) {
                out.push(tracked);
            }
        }

        out
    }
}

fn check_request_tx_left_open(rv: &RequestView, window: &WindowView) -> Option<TrackedFinding> {
    if rv.aggregates.final_tx_state != TxState::InTransaction {
        return None;
    }

    let deadline_ms = rv
        .request
        .end_ts_ms
        .saturating_add(TX_LEFT_OPEN_OBSERVATION_MS);
    let max_conn_ts = window
        .connection_states
        .iter()
        .map(|cs| cs.ts_ms)
        .max()
        .unwrap_or(window.window_end_ms);
    let observed_end_ms = window.window_end_ms.max(max_conn_ts);
    if observed_end_ms < deadline_ms {
        return None;
    }

    let req_queries = sorted_effective_queries(rv);
    let last_open_query = req_queries
        .iter()
        .rfind(|q| q.tx_state == TxState::InTransaction)
        .copied()?;

    if connection_closed_before_deadline(last_open_query, deadline_ms, window) {
        return None;
    }

    let open_duration_ms = observed_end_ms.saturating_sub(rv.request.end_ts_ms);
    let evidence = json!({
        "connection_id": last_open_query.connection_id,
        "tx_state": TxState::InTransaction.as_str(),
        "http_end_ts_ms": rv.request.end_ts_ms,
        "observed_end_ts_ms": observed_end_ms,
        "open_duration_ms": open_duration_ms,
        "sql_normalized": last_open_query.sql_normalized,
    });

    let finding = build_finding(FindingInput {
        capture_id: rv.request.capture_id.clone(),
        rule_id: RULE_ID,
        class: RuleClass::High,
        route: rv.request.normalized_route.clone(),
        sql_fingerprint: String::new(),
        attribution: Some(last_open_query.attribution),
        summary: format!(
            "Transaction left open on `{}`: connection `{}` still in state `T` {open_duration_ms} ms after response",
            rv.request.normalized_route, last_open_query.connection_id
        ),
        why: "Leaving a transaction open after returning an HTTP response leaks connection locks and pool capacity.".to_owned(),
        fix_direction: "Ensure COMMIT or ROLLBACK always runs in a `finally` / `defer` / Drop guard before returning.".to_owned(),
        evidence,
        first_seen_ts_ms: rv.request.end_ts_ms,
        last_seen_ts_ms: observed_end_ms,
    });

    Some(TrackedFinding {
        source_key: format!("{RULE_ID}:r:{}", rv.request.id),
        finding,
    })
}

fn connection_closed_before_deadline(
    last_open_query: &QueryEvent,
    deadline_ms: i64,
    window: &WindowView,
) -> bool {
    let conn_id = last_open_query.connection_id.as_str();

    let closed_by_later_query = window.queries.iter().any(|q| {
        q.connection_id == conn_id
            && (q.end_ts_ms, q.start_ts_ms, q.id.as_str())
                > (
                    last_open_query.end_ts_ms,
                    last_open_query.start_ts_ms,
                    last_open_query.id.as_str(),
                )
            && q.start_ts_ms <= deadline_ms
            && q.tx_state != TxState::InTransaction
    });
    if closed_by_later_query {
        return true;
    }

    if let Some(latest) = window
        .connection_states
        .iter()
        .find(|cs| cs.connection_id == conn_id)
        && latest.ts_ms >= last_open_query.end_ts_ms
        && latest.tx_state != TxState::InTransaction
    {
        return true;
    }

    false
}

impl WindowRule for TxLeftOpenRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_window(window, config)
            .into_iter()
            .map(|t| t.finding)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta};
    use crate::view::{ConnectionLatestState, RequestAggregates};
    use std::collections::{BTreeMap, BTreeSet};

    fn mk_req_and_query(end_ts: i64) -> (RequestView, QueryEvent) {
        let q = QueryEvent {
            id: "q1".to_owned(),
            capture_id: None,
            connection_id: "conn-1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "BEGIN".to_owned(),
            sql_fingerprint: "fp-begin".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("BEGIN".to_owned()),
            rows_affected: Some(0),
            tx_state: TxState::InTransaction,
            error_message: None,
            parse_failed: false,
            start_ts_ms: end_ts - 20,
            end_ts_ms: end_ts - 10,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        };
        let rv = RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: end_ts - 50,
                end_ts_ms: end_ts,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![q.clone()],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates {
                final_tx_state: TxState::InTransaction,
                ..RequestAggregates::default()
            },
        };
        (rv, q)
    }

    #[test]
    fn flags_when_still_in_tx_after_1500ms() {
        let cfg = VeinConfig::default();
        let (rv, q) = mk_req_and_query(1_000);
        let window = WindowView {
            window_start_ms: 950,
            window_end_ms: 2_600,
            requests: vec![rv],
            queries: vec![q],
            connection_states: vec![ConnectionLatestState {
                connection_id: "conn-1".to_owned(),
                tx_state: TxState::InTransaction,
                ts_ms: 990,
            }],
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = TxLeftOpenRule.check(&window, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "tx-left-open");
    }

    #[test]
    fn ignores_before_1500ms_or_when_committed_in_finally() {
        let cfg = VeinConfig::default();
        let (rv, q) = mk_req_and_query(1_000);

        // Before 1.5 s observation delay
        let too_early = WindowView {
            window_start_ms: 950,
            window_end_ms: 2_000,
            requests: vec![rv.clone()],
            queries: vec![q.clone()],
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(TxLeftOpenRule.check(&too_early, &cfg).is_empty());

        // COMMIT arrived in `finally` block 200 ms later
        let mut commit_q = q.clone();
        commit_q.id = "q2".to_owned();
        commit_q.sql_normalized = "COMMIT".to_owned();
        commit_q.tx_state = TxState::Idle;
        commit_q.start_ts_ms = 1_190;
        commit_q.end_ts_ms = 1_200;

        let committed = WindowView {
            window_start_ms: 950,
            window_end_ms: 2_600,
            requests: vec![rv],
            queries: vec![q, commit_q],
            connection_states: vec![ConnectionLatestState {
                connection_id: "conn-1".to_owned(),
                tx_state: TxState::Idle,
                ts_ms: 1_200,
            }],
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(TxLeftOpenRule.check(&committed, &cfg).is_empty());
    }
}
