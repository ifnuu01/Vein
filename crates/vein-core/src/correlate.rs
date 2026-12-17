//! Pure, deterministic query-to-request correlation and StrictMode twin linking.
//!
//! Operates strictly over in-memory event slices with zero OS-specific APIs.

mod attribution;
mod twins;

#[cfg(test)]
mod tests;

use crate::config::VeinConfig;
use crate::event::{Attribution, ConnectionStateEvent, HttpEvent, QueryEvent, RedisEvent};
use crate::route::NoiseFilter;
use crate::sql::SqlCommenter;
use crate::view::{ConnectionLatestState, RequestView, WindowView, compute_request_aggregates};
use attribution::{
    ConnectionAffinity, attribute_query, build_query_bursts, request_covers_span, score_candidate,
};
use std::collections::{BTreeMap, HashMap};
use twins::link_strict_mode_twins;

/// Default clock-skew tolerance (ms) for queries recorded slightly before request start.
pub const DEFAULT_CLOCK_SKEW_TOLERANCE_MS: i64 = 5;

/// Default window (ms) for linking identical requests as React StrictMode twins.
pub const DEFAULT_STRICT_MODE_TWIN_WINDOW_MS: i64 = 200;

/// Default maximum gap (ms) between consecutive queries in a connection burst.
pub const DEFAULT_BURST_GAP_MS: i64 = 25;

/// Parameters controlling query correlation and StrictMode twin linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationConfig {
    pub clock_skew_tolerance_ms: i64,
    pub strict_mode_twin_window_ms: i64,
    pub burst_gap_ms: i64,
    pub route_rules: Vec<String>,
    pub noise_filter: NoiseFilter,
}

impl Default for CorrelationConfig {
    fn default() -> Self {
        Self {
            clock_skew_tolerance_ms: DEFAULT_CLOCK_SKEW_TOLERANCE_MS,
            strict_mode_twin_window_ms: DEFAULT_STRICT_MODE_TWIN_WINDOW_MS,
            burst_gap_ms: DEFAULT_BURST_GAP_MS,
            route_rules: Vec::new(),
            noise_filter: NoiseFilter::default(),
        }
    }
}

impl CorrelationConfig {
    /// Derives correlation settings from [`VeinConfig`].
    #[must_use]
    pub fn from_vein_config(config: &VeinConfig) -> Self {
        Self {
            route_rules: config.routes.normalize.clone(),
            noise_filter: NoiseFilter::from(&config.noise),
            ..Self::default()
        }
    }
}

/// Result of running pure correlation over a slice of captured events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationOutput {
    pub window: WindowView,
}

/// Correlates queries to non-filtered HTTP requests, links StrictMode twins,
/// computes per-request aggregates, and builds a [`WindowView`].
#[must_use]
pub fn correlate(
    requests: &[HttpEvent],
    queries: &[QueryEvent],
    connection_states: &[ConnectionStateEvent],
    config: &CorrelationConfig,
) -> CorrelationOutput {
    correlate_with_commenters(requests, queries, connection_states, None, config)
}

/// Same as [`correlate`], with optional per-query [`SqlCommenter`] attributes
/// keyed by `QueryEvent::id` (used when `route`/`controller` attributes were
/// extracted prior to SQL normalization).
#[must_use]
pub fn correlate_with_commenters(
    requests: &[HttpEvent],
    queries: &[QueryEvent],
    connection_states: &[ConnectionStateEvent],
    commenters: Option<&BTreeMap<String, SqlCommenter>>,
    config: &CorrelationConfig,
) -> CorrelationOutput {
    let mut eligible_requests: Vec<&HttpEvent> = requests
        .iter()
        .filter(|req| !config.noise_filter.is_noise(&req.path))
        .collect();
    eligible_requests.sort_by(|a, b| {
        (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
            b.start_ts_ms,
            b.end_ts_ms,
            b.id.as_str(),
        ))
    });

    let bursts = build_query_bursts(queries, &eligible_requests, config.burst_gap_ms);

    let mut sorted_queries: Vec<&QueryEvent> = queries.iter().collect();
    sorted_queries.sort_by(|a, b| {
        (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
            b.start_ts_ms,
            b.end_ts_ms,
            b.id.as_str(),
        ))
    });

    let mut correlated_queries = Vec::with_capacity(sorted_queries.len());
    let mut queries_by_request: HashMap<String, Vec<QueryEvent>> = HashMap::new();
    let mut attribution_details = BTreeMap::new();
    let mut connection_affinity: HashMap<String, ConnectionAffinity> = HashMap::new();

    for query in sorted_queries {
        let burst = bursts
            .get(&query.id)
            .copied()
            .unwrap_or((query.start_ts_ms, query.end_ts_ms.max(query.start_ts_ms)));
        let external_commenter = commenters.and_then(|map| map.get(&query.id));
        let affinity = connection_affinity.get(&query.connection_id);
        let detail = attribute_query(
            query,
            burst,
            &eligible_requests,
            external_commenter,
            affinity,
            config,
        );

        let mut updated = query.clone();
        updated.request_id.clone_from(&detail.request_id);
        updated.attribution = detail.attribution;

        if let Some(req_id) = detail.request_id.as_ref() {
            queries_by_request
                .entry(req_id.clone())
                .or_default()
                .push(updated.clone());
            connection_affinity.insert(
                query.connection_id.clone(),
                ConnectionAffinity {
                    request_id: req_id.clone(),
                    end_ts_ms: query.end_ts_ms.max(query.start_ts_ms),
                    in_transaction: query.tx_state == crate::event::TxState::InTransaction,
                    strong: matches!(
                        detail.attribution,
                        crate::event::Attribution::Exact | crate::event::Attribution::Likely
                    ),
                },
            );
        }

        attribution_details.insert(query.id.clone(), detail);
        correlated_queries.push(updated);
    }

    let twin_analysis = link_strict_mode_twins(
        &eligible_requests,
        &queries_by_request,
        config.strict_mode_twin_window_ms,
    );

    let request_views: Vec<RequestView> = eligible_requests
        .iter()
        .map(|req| {
            let req_queries = queries_by_request.remove(&req.id).unwrap_or_default();
            let aggregates = compute_request_aggregates(req, &req_queries);
            let twin = twin_analysis.per_request.get(&req.id).cloned();
            let deduplicated_query_ids = twin_analysis
                .deduplicated_by_request
                .get(&req.id)
                .cloned()
                .unwrap_or_default();
            RequestView {
                request: (*req).clone(),
                queries: req_queries,
                twin,
                deduplicated_query_ids,
                aggregates,
            }
        })
        .collect();

    let latest_states = latest_connection_states(connection_states);
    let (window_start_ms, window_end_ms) =
        compute_window_bounds(&eligible_requests, &correlated_queries, connection_states);

    CorrelationOutput {
        window: WindowView {
            window_start_ms,
            window_end_ms,
            requests: request_views,
            queries: correlated_queries,
            connection_states: latest_states,
            twin_links: twin_analysis.pairs,
            deduplicated_query_ids: twin_analysis.all_deduplicated_query_ids,
            attribution_details,
        },
    }
}

/// Attributes Redis command events against eligible non-noise HTTP requests using active time windows.
#[must_use]
pub fn correlate_redis_events(
    requests: &[HttpEvent],
    redis_events: &[RedisEvent],
    config: &CorrelationConfig,
) -> Vec<RedisEvent> {
    let mut eligible_requests: Vec<&HttpEvent> = requests
        .iter()
        .filter(|req| !config.noise_filter.is_noise(&req.path))
        .collect();
    eligible_requests.sort_by(|a, b| {
        (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
            b.start_ts_ms,
            b.end_ts_ms,
            b.id.as_str(),
        ))
    });

    let mut out = Vec::with_capacity(redis_events.len());
    for ev in redis_events {
        let mut updated = ev.clone();
        let span_start = ev.start_ts_ms;
        let span_end = ev.end_ts_ms.max(ev.start_ts_ms);
        let covering: Vec<&HttpEvent> = eligible_requests
            .iter()
            .copied()
            .filter(|req| {
                request_covers_span(req, span_start, span_end, config.clock_skew_tolerance_ms)
            })
            .collect();

        match covering.as_slice() {
            [] => {
                updated.request_id = None;
                updated.attribution = Attribution::Background;
            }
            [single] => {
                updated.request_id = Some(single.id.clone());
                updated.attribution = Attribution::Likely;
            }
            many => {
                let mut best: Option<(&HttpEvent, u32, u32, i64)> = None;
                for &cand in many {
                    let score = score_candidate(
                        cand,
                        (span_start, span_end),
                        config.clock_skew_tolerance_ms,
                    );
                    let dist = (span_start - cand.start_ts_ms).abs();
                    let replace = match best {
                        None => true,
                        Some((best_cand, best_share, best_tight, best_dist)) => {
                            (score.share_bps, score.tightness_bps) > (best_share, best_tight)
                                || ((score.share_bps, score.tightness_bps)
                                    == (best_share, best_tight)
                                    && (dist, cand.id.as_str())
                                        < (best_dist, best_cand.id.as_str()))
                        }
                    };
                    if replace {
                        best = Some((cand, score.share_bps, score.tightness_bps, dist));
                    }
                }
                updated.request_id = best.map(|(req, _, _, _)| req.id.clone());
                updated.attribution = Attribution::Ambiguous;
            }
        }
        out.push(updated);
    }
    out
}

fn latest_connection_states(events: &[ConnectionStateEvent]) -> Vec<ConnectionLatestState> {
    let mut latest: BTreeMap<&str, &ConnectionStateEvent> = BTreeMap::new();
    for ev in events {
        match latest.get(ev.connection_id.as_str()) {
            None => {
                latest.insert(ev.connection_id.as_str(), ev);
            }
            Some(prev) => {
                if (ev.ts_ms, ev.id.as_str()) > (prev.ts_ms, prev.id.as_str()) {
                    latest.insert(ev.connection_id.as_str(), ev);
                }
            }
        }
    }

    latest
        .into_values()
        .map(|ev| ConnectionLatestState {
            connection_id: ev.connection_id.clone(),
            tx_state: ev.tx_state,
            ts_ms: ev.ts_ms,
        })
        .collect()
}

fn compute_window_bounds(
    requests: &[&HttpEvent],
    queries: &[QueryEvent],
    states: &[ConnectionStateEvent],
) -> (i64, i64) {
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;

    for r in requests {
        min_ts = Some(min_ts.map_or(r.start_ts_ms, |m| m.min(r.start_ts_ms)));
        max_ts = Some(max_ts.map_or(r.end_ts_ms, |m| m.max(r.end_ts_ms)));
    }
    for q in queries {
        min_ts = Some(min_ts.map_or(q.start_ts_ms, |m| m.min(q.start_ts_ms)));
        max_ts = Some(max_ts.map_or(q.end_ts_ms, |m| m.max(q.end_ts_ms)));
    }
    for s in states {
        min_ts = Some(min_ts.map_or(s.ts_ms, |m| m.min(s.ts_ms)));
        max_ts = Some(max_ts.map_or(s.ts_ms, |m| m.max(s.ts_ms)));
    }

    match (min_ts, max_ts) {
        (Some(start), Some(end)) => (start, end.max(start)),
        _ => (0, 0),
    }
}
