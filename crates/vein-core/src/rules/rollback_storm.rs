//! `rollback-storm` (High): one route experiences >= 3 `ROLLBACK` or `TxState::Failed` events in a window.

use super::WindowRule;
use super::common::{
    FindingInput, TrackedFinding, TxControlKind, build_finding, is_tx_control_sql,
    sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass, TxState};
use crate::view::WindowView;
use serde_json::json;
use std::collections::{BTreeMap, HashMap};

pub const RULE_ID: &str = "rollback-storm";
pub const MIN_ROLLBACK_EVENTS: usize = 3;

#[derive(Default)]
struct RouteRollbacks<'a> {
    count: usize,
    capture_id: Option<String>,
    first_ts: i64,
    last_ts: i64,
    request_ids: Vec<&'a str>,
    query_ids: Vec<&'a str>,
    last_query_id: &'a str,
}

/// Detects routes suffering >= 3 transaction rollbacks or `TxState::Failed` episodes within a window.
#[derive(Debug, Clone, Copy, Default)]
pub struct RollbackStormRule;

impl RollbackStormRule {
    fn evaluate_window(&self, window: &WindowView) -> Vec<TrackedFinding> {
        let mut by_route: BTreeMap<&str, RouteRollbacks<'_>> = BTreeMap::new();

        for rv in &window.requests {
            let route = rv.request.normalized_route.as_str();
            let queries = sorted_effective_queries(rv);
            let events = count_request_rollback_episodes(&queries);
            if events.is_empty() {
                continue;
            }

            let entry = by_route.entry(route).or_insert_with(|| RouteRollbacks {
                count: 0,
                capture_id: rv.request.capture_id.clone(),
                first_ts: i64::MAX,
                last_ts: i64::MIN,
                request_ids: Vec::new(),
                query_ids: Vec::new(),
                last_query_id: "",
            });

            entry.count += events.len();
            entry.request_ids.push(rv.request.id.as_str());
            for q in events {
                entry.first_ts = entry.first_ts.min(q.start_ts_ms);
                entry.last_ts = entry.last_ts.max(q.end_ts_ms);
                entry.query_ids.push(q.id.as_str());
                entry.last_query_id = q.id.as_str();
            }
        }

        let mut findings = Vec::new();
        for (route, info) in by_route {
            if info.count < MIN_ROLLBACK_EVENTS {
                continue;
            }

            let first_req = info.request_ids.first().copied();
            let evidence = json!({
                "rollback_count": info.count,
                "threshold": MIN_ROLLBACK_EVENTS,
                "request_id": first_req,
                "request_ids": info.request_ids,
                "query_ids": info.query_ids,
            });

            let finding = build_finding(FindingInput {
                capture_id: info.capture_id,
                rule_id: RULE_ID,
                class: RuleClass::High,
                route: route.to_owned(),
                sql_fingerprint: String::new(),
                attribution: Some(Attribution::Exact),
                summary: format!(
                    "Rollback storm on `{route}`: {} rollbacks/failed transactions in window",
                    info.count
                ),
                why: "Repeated transaction rollbacks or failed transaction states waste DB CPU/WAL work and indicate lock contention, constraint errors, or retry loops.".to_owned(),
                fix_direction: "Inspect the failing constraint/serialization error and add pre-validation or backoff before retrying.".to_owned(),
                evidence,
                first_seen_ts_ms: info.first_ts,
                last_seen_ts_ms: info.last_ts,
            });

            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID}:{route}:{}", info.last_query_id),
                finding,
            });
        }

        findings
    }
}

fn count_request_rollback_episodes<'a>(queries: &[&'a QueryEvent]) -> Vec<&'a QueryEvent> {
    let mut episodes = Vec::new();
    let mut last_failed_by_conn: HashMap<&str, bool> = HashMap::new();

    for &q in queries {
        let conn = q.connection_id.as_str();
        if is_tx_control_sql(&q.sql_normalized) == TxControlKind::Rollback {
            if !last_failed_by_conn.remove(conn).unwrap_or(false) {
                episodes.push(q);
            }
        } else if q.tx_state == TxState::Failed {
            last_failed_by_conn.insert(conn, true);
            episodes.push(q);
        } else {
            last_failed_by_conn.insert(conn, false);
        }
    }

    episodes
}

impl WindowRule for RollbackStormRule {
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
    use std::collections::BTreeSet;

    fn mk_q(id: &str, sql: &str, tx: TxState, ts: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: None,
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: None,
            rows_affected: None,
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

    fn mk_rv(id: &str, route: &str, queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: route.to_owned(),
                normalized_route: route.to_owned(),
                query_string: None,
                status: 500,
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
    fn flags_three_rollback_or_failed_episodes_on_same_route() {
        let cfg = VeinConfig::default();
        let tp = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![
                mk_rv(
                    "r1",
                    "/api/pay",
                    vec![
                        mk_q("q1", "INSERT INTO pay VALUES (1)", TxState::Failed, 10),
                        mk_q("q2", "ROLLBACK", TxState::Idle, 20),
                    ],
                ),
                mk_rv(
                    "r2",
                    "/api/pay",
                    vec![mk_q("q3", "ROLLBACK", TxState::Idle, 30)],
                ),
                mk_rv(
                    "r3",
                    "/api/pay",
                    vec![mk_q("q4", "UPDATE pay SET x=1", TxState::Failed, 40)],
                ),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert_eq!(RollbackStormRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn ignores_two_rollback_episodes_or_different_routes() {
        let cfg = VeinConfig::default();
        let two_episodes = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![
                mk_rv(
                    "r1",
                    "/api/pay",
                    vec![
                        mk_q("q1", "INSERT INTO pay VALUES (1)", TxState::Failed, 10),
                        mk_q("q2", "ROLLBACK", TxState::Idle, 20),
                    ],
                ),
                mk_rv(
                    "r2",
                    "/api/pay",
                    vec![mk_q("q3", "ROLLBACK", TxState::Idle, 30)],
                ),
                mk_rv(
                    "r3",
                    "/api/other",
                    vec![mk_q("q4", "ROLLBACK", TxState::Idle, 40)],
                ),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(RollbackStormRule.check(&two_episodes, &cfg).is_empty());
    }
}
