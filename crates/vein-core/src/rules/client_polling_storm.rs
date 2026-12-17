//! `client-polling-storm` (High): >= 10 identical requests within 5 seconds (e.g. broken React `useEffect` loop).

use super::WindowRule;
use super::common::{FindingInput, build_finding, has_any_route_segment};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, TwinRole, WindowView};
use serde_json::json;
use std::collections::BTreeMap;

pub const RULE_ID: &str = "client-polling-storm";

/// Minimum repeated identical requests within the burst window to trigger `client-polling-storm`.
pub const POLLING_STORM_MIN_COUNT: usize = 10;

/// Maximum sliding burst window duration (ms) for `client-polling-storm`.
pub const POLLING_STORM_WINDOW_MS: i64 = 5_000;

const IGNORED_HEALTH_SEGMENTS: [&str; 6] =
    ["health", "healthz", "ready", "readyz", "metrics", "livez"];

/// Detects tight polling bursts (>= 10 identical non-twin HTTP requests in <= 5 s).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientPollingStormRule;

impl WindowRule for ClientPollingStormRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        let mut by_endpoint: BTreeMap<(String, String, String), Vec<&RequestView>> =
            BTreeMap::new();

        for rv in &window.requests {
            if rv
                .twin
                .as_ref()
                .is_some_and(|t| t.role == TwinRole::Secondary)
            {
                continue;
            }
            if has_any_route_segment(
                &rv.request.normalized_route,
                &rv.request.path,
                &IGNORED_HEALTH_SEGMENTS,
            ) {
                continue;
            }
            let key = (
                rv.request.method.trim().to_ascii_uppercase(),
                rv.request.normalized_route.clone(),
                rv.request.query_string.clone().unwrap_or_default(),
            );
            by_endpoint.entry(key).or_default().push(rv);
        }

        let mut findings = Vec::new();
        for ((method, route, query_string), mut reqs) in by_endpoint {
            if reqs.len() < POLLING_STORM_MIN_COUNT {
                continue;
            }
            reqs.sort_by(|a, b| {
                (a.request.start_ts_ms, a.request.id.as_str())
                    .cmp(&(b.request.start_ts_ms, b.request.id.as_str()))
            });

            if let Some((start_idx, end_idx)) = find_densest_burst(&reqs) {
                let burst = &reqs[start_idx..=end_idx];
                let first = burst[0];
                let last = burst[burst.len() - 1];
                let span_ms = last
                    .request
                    .start_ts_ms
                    .saturating_sub(first.request.start_ts_ms);
                let req_ids: Vec<&str> = burst.iter().map(|r| r.request.id.as_str()).collect();

                findings.push(build_finding(FindingInput {
                    capture_id: first.request.capture_id.clone(),
                    rule_id: RULE_ID,
                    class: RuleClass::High,
                    route: route.clone(),
                    sql_fingerprint: String::new(),
                    attribution: Some(Attribution::Exact),
                    summary: format!(
                        "Client polling storm on `{method} {route}` ({} requests in {span_ms} ms)",
                        burst.len()
                    ),
                    why: "A frontend polling loop or re-render dependency bug hammered the same endpoint repeatedly within 5 seconds, wasting server and DB capacity.".to_owned(),
                    fix_direction: "Fix unstable `useEffect` dependencies, deduplicate shared fetches (SWR/React Query), or add backoff/SSE instead of tight polling.".to_owned(),
                    evidence: json!({
                        "request_id": first.request.id,
                        "request_ids": req_ids,
                        "count": burst.len(),
                        "window_ms": span_ms,
                        "threshold_count": POLLING_STORM_MIN_COUNT,
                        "threshold_window_ms": POLLING_STORM_WINDOW_MS,
                        "has_query_string": !query_string.is_empty(),
                    }),
                    first_seen_ts_ms: first.request.start_ts_ms,
                    last_seen_ts_ms: last.request.end_ts_ms,
                }));
            }
        }

        findings
    }
}

fn find_densest_burst(reqs: &[&RequestView]) -> Option<(usize, usize)> {
    let mut left = 0_usize;
    let mut best: Option<(usize, usize, usize)> = None;

    for right in 0..reqs.len() {
        while reqs[right]
            .request
            .start_ts_ms
            .saturating_sub(reqs[left].request.start_ts_ms)
            > POLLING_STORM_WINDOW_MS
        {
            left += 1;
        }
        let count = right - left + 1;
        if count >= POLLING_STORM_MIN_COUNT
            && best.is_none_or(|(_, _, best_count)| count > best_count)
        {
            best = Some((left, right, count));
        }
    }

    best.map(|(l, r, _)| (l, r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::{RequestAggregates, TwinMetadata};
    use std::collections::{BTreeMap, BTreeSet};

    fn mk_req(id: &str, path: &str, start_ts_ms: i64, role: Option<TwinRole>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: path.to_owned(),
                normalized_route: path.to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms,
                end_ts_ms: start_ts_ms + 15,
                duration_ms: 15,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: role.map(|r| TwinMetadata {
                group_id: "g1".to_owned(),
                role: r,
                peer_request_id: "peer".to_owned(),
                delta_ms: 10,
            }),
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates {
                http_total_ms: 15,
                db_total_ms: 0,
                query_count: 0,
                rows_read: 0,
                rows_written: 0,
                final_tx_state: TxState::Idle,
            },
        }
    }

    fn mk_window(requests: Vec<RequestView>) -> WindowView {
        WindowView {
            window_start_ms: 0,
            window_end_ms: 30_000,
            requests,
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        }
    }

    #[test]
    fn triggers_on_ten_identical_requests_within_five_seconds() {
        let reqs: Vec<_> = (0..10)
            .map(|i| {
                mk_req(
                    &format!("r{i}"),
                    "/api/notifications",
                    1_000 + i * 200,
                    None,
                )
            })
            .collect();
        let findings = ClientPollingStormRule.check(&mk_window(reqs), &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);
        assert_eq!(findings[0].evidence["count"], 10);
    }

    #[test]
    fn does_not_trigger_below_threshold_or_when_spread_out() {
        let nine: Vec<_> = (0..9)
            .map(|i| {
                mk_req(
                    &format!("r{i}"),
                    "/api/notifications",
                    1_000 + i * 100,
                    None,
                )
            })
            .collect();
        assert!(
            ClientPollingStormRule
                .check(&mk_window(nine), &VeinConfig::default())
                .is_empty()
        );

        let spread: Vec<_> = (0..10)
            .map(|i| {
                mk_req(
                    &format!("s{i}"),
                    "/api/notifications",
                    1_000 + i * 1_000,
                    None,
                )
            })
            .collect();
        assert!(
            ClientPollingStormRule
                .check(&mk_window(spread), &VeinConfig::default())
                .is_empty()
        );
    }

    #[test]
    fn ignores_secondary_twins_and_health_routes() {
        let mut reqs: Vec<_> = (0..8)
            .map(|i| mk_req(&format!("p{i}"), "/api/orders", 1_000 + i * 100, None))
            .collect();
        for i in 0..4 {
            reqs.push(mk_req(
                &format!("t{i}"),
                "/api/orders",
                1_050 + i * 100,
                Some(TwinRole::Secondary),
            ));
        }
        assert!(
            ClientPollingStormRule
                .check(&mk_window(reqs), &VeinConfig::default())
                .is_empty()
        );

        let health: Vec<_> = (0..12)
            .map(|i| mk_req(&format!("h{i}"), "/healthz", 1_000 + i * 50, None))
            .collect();
        assert!(
            ClientPollingStormRule
                .check(&mk_window(health), &VeinConfig::default())
                .is_empty()
        );
    }
}
