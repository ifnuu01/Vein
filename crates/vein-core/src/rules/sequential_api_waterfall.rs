//! `sequential-api-waterfall` (Performance): >= 4 distinct serial GET requests chained in sequence (>= 200 ms total).

use super::WindowRule;
use super::common::{FindingInput, build_finding, has_any_route_segment};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, TwinRole, WindowView};
use serde_json::json;

pub const RULE_ID: &str = "sequential-api-waterfall";

/// Minimum number of serial distinct GET calls forming a waterfall.
pub const WATERFALL_MIN_CHAIN: usize = 4;

/// Minimum total chain wall-clock duration (ms) before flagging.
pub const WATERFALL_MIN_TOTAL_MS: i64 = 200;

/// Maximum positive inter-request gap (ms) considered part of the same waterfall.
pub const WATERFALL_MAX_GAP_MS: i64 = 50;

/// Allowed overlap jitter (ms) when browser pipelines back-to-back calls.
pub const WATERFALL_JITTER_MS: i64 = 15;

const IGNORED_SEGMENTS: [&str; 7] = [
    "health",
    "healthz",
    "ready",
    "readyz",
    "metrics",
    "livez",
    "favicon.ico",
];

/// Detects >= 4 serial dependent GET calls that could be fetched in parallel or consolidated.
#[derive(Debug, Clone, Copy, Default)]
pub struct SequentialApiWaterfallRule;

impl WindowRule for SequentialApiWaterfallRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        let mut gets: Vec<&RequestView> = window
            .requests
            .iter()
            .filter(|rv| {
                rv.request.method.eq_ignore_ascii_case("GET")
                    && rv
                        .twin
                        .as_ref()
                        .is_none_or(|t| t.role != TwinRole::Secondary)
                    && !has_any_route_segment(
                        &rv.request.normalized_route,
                        &rv.request.path,
                        &IGNORED_SEGMENTS,
                    )
            })
            .collect();

        if gets.len() < WATERFALL_MIN_CHAIN {
            return Vec::new();
        }

        gets.sort_by(|a, b| {
            (
                a.request.start_ts_ms,
                a.request.end_ts_ms,
                a.request.id.as_str(),
            )
                .cmp(&(
                    b.request.start_ts_ms,
                    b.request.end_ts_ms,
                    b.request.id.as_str(),
                ))
        });

        let mut findings = Vec::new();
        let mut chain: Vec<&RequestView> = vec![gets[0]];

        for &candidate in &gets[1..] {
            let Some(&prev) = chain.last() else {
                continue;
            };
            let min_start = prev.request.end_ts_ms.saturating_sub(WATERFALL_JITTER_MS);
            let max_start = prev.request.end_ts_ms.saturating_add(WATERFALL_MAX_GAP_MS);
            let in_sequence = candidate.request.start_ts_ms >= min_start
                && candidate.request.start_ts_ms <= max_start;
            let distinct_route = !chain
                .iter()
                .any(|r| r.request.normalized_route == candidate.request.normalized_route);

            if in_sequence && distinct_route {
                chain.push(candidate);
            } else {
                emit_if_waterfall(&chain, &mut findings);
                chain.clear();
                chain.push(candidate);
            }
        }
        emit_if_waterfall(&chain, &mut findings);

        findings
    }
}

fn emit_if_waterfall(chain: &[&RequestView], out: &mut Vec<Finding>) {
    if chain.len() < WATERFALL_MIN_CHAIN {
        return;
    }
    let first = chain[0];
    let last = chain[chain.len() - 1];
    let total_ms = last
        .request
        .end_ts_ms
        .saturating_sub(first.request.start_ts_ms);
    if total_ms < WATERFALL_MIN_TOTAL_MS {
        return;
    }

    let routes: Vec<&str> = chain
        .iter()
        .map(|r| r.request.normalized_route.as_str())
        .collect();
    let req_ids: Vec<&str> = chain.iter().map(|r| r.request.id.as_str()).collect();

    out.push(build_finding(FindingInput {
        capture_id: first.request.capture_id.clone(),
        rule_id: RULE_ID,
        class: RuleClass::Performance,
        route: first.request.normalized_route.clone(),
        sql_fingerprint: String::new(),
        attribution: Some(Attribution::Exact),
        summary: format!(
            "Sequential API waterfall: {} serial GET calls starting at `{}` ({total_ms} ms total)",
            chain.len(),
            first.request.normalized_route
        ),
        why: "Chaining independent GET calls sequentially with `await fetch(...)` or nested components multiplies network round-trip latency unnecessarily.".to_owned(),
        fix_direction: "Batch independent fetches with `Promise.all(...)` or combine into a single backend loader/BFF endpoint.".to_owned(),
        evidence: json!({
            "request_id": first.request.id,
            "request_ids": req_ids,
            "routes": routes,
            "chain_length": chain.len(),
            "total_ms": total_ms,
        }),
        first_seen_ts_ms: first.request.start_ts_ms,
        last_seen_ts_ms: last.request.end_ts_ms,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::{BTreeMap, BTreeSet};

    fn mk_get(id: &str, route: &str, start_ts_ms: i64, end_ts_ms: i64) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: route.to_owned(),
                normalized_route: route.to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms,
                end_ts_ms,
                duration_ms: u64::try_from((end_ts_ms - start_ts_ms).max(0)).unwrap_or(0),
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
            aggregates: RequestAggregates {
                final_tx_state: TxState::Idle,
                ..RequestAggregates::default()
            },
        }
    }

    fn mk_window(requests: Vec<RequestView>) -> WindowView {
        WindowView {
            window_start_ms: 0,
            window_end_ms: 10_000,
            requests,
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        }
    }

    #[test]
    fn triggers_on_four_serial_distinct_gets() {
        let reqs = vec![
            mk_get("r1", "/api/me", 1_000, 1_080),
            mk_get("r2", "/api/org", 1_090, 1_170),
            mk_get("r3", "/api/projects", 1_175, 1_260),
            mk_get("r4", "/api/notifications", 1_265, 1_350),
        ];
        let findings = SequentialApiWaterfallRule.check(&mk_window(reqs), &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::Performance);
        assert_eq!(findings[0].evidence["chain_length"], 4);
    }

    #[test]
    fn does_not_trigger_when_parallel_or_short_or_repeated() {
        let parallel = vec![
            mk_get("r1", "/api/me", 1_000, 1_090),
            mk_get("r2", "/api/org", 1_002, 1_095),
            mk_get("r3", "/api/projects", 1_004, 1_100),
            mk_get("r4", "/api/notifications", 1_005, 1_110),
        ];
        assert!(
            SequentialApiWaterfallRule
                .check(&mk_window(parallel), &VeinConfig::default())
                .is_empty()
        );

        let fast = vec![
            mk_get("r1", "/api/a", 1_000, 1_020),
            mk_get("r2", "/api/b", 1_022, 1_042),
            mk_get("r3", "/api/c", 1_045, 1_065),
            mk_get("r4", "/api/d", 1_068, 1_090),
        ];
        assert!(
            SequentialApiWaterfallRule
                .check(&mk_window(fast), &VeinConfig::default())
                .is_empty()
        );

        let repeated = vec![
            mk_get("r1", "/api/items", 1_000, 1_080),
            mk_get("r2", "/api/items", 1_085, 1_170),
            mk_get("r3", "/api/items", 1_175, 1_260),
            mk_get("r4", "/api/items", 1_265, 1_350),
        ];
        assert!(
            SequentialApiWaterfallRule
                .check(&mk_window(repeated), &VeinConfig::default())
                .is_empty()
        );
    }
}
