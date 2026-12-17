//! Burst grouping, exact `sqlcommenter`/traceparent matching, and overlap scoring.

use super::CorrelationConfig;
use crate::event::{Attribution, HttpEvent, QueryEvent, TxState};
use crate::route;
use crate::sql::{SqlCommenter, extract_sqlcommenter};
use crate::view::{CandidateScore, QueryAttributionDetail};
use std::collections::HashMap;

pub(super) fn build_query_bursts(
    queries: &[QueryEvent],
    eligible_requests: &[&HttpEvent],
    burst_gap_ms: i64,
) -> HashMap<String, (i64, i64)> {
    let mut by_conn: HashMap<&str, Vec<&QueryEvent>> = HashMap::new();
    for q in queries {
        by_conn.entry(q.connection_id.as_str()).or_default().push(q);
    }

    let mut bursts = HashMap::with_capacity(queries.len());
    for conn_queries in by_conn.values_mut() {
        conn_queries.sort_by(|a, b| {
            (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
                b.start_ts_ms,
                b.end_ts_ms,
                b.id.as_str(),
            ))
        });
        assign_connection_bursts(conn_queries, eligible_requests, burst_gap_ms, &mut bursts);
    }
    bursts
}

fn assign_connection_bursts(
    conn_queries: &[&QueryEvent],
    eligible_requests: &[&HttpEvent],
    burst_gap_ms: i64,
    out: &mut HashMap<String, (i64, i64)>,
) {
    let mut idx = 0;
    while idx < conn_queries.len() {
        let first = conn_queries[idx];
        let mut burst_start = first.start_ts_ms;
        let mut burst_end = first.end_ts_ms.max(first.start_ts_ms);
        let mut end_idx = idx + 1;

        while end_idx < conn_queries.len() {
            let prev = conn_queries[end_idx - 1];
            let next = conn_queries[end_idx];
            if !queries_share_burst(prev, next, eligible_requests, burst_gap_ms) {
                break;
            }
            burst_start = burst_start.min(next.start_ts_ms);
            burst_end = burst_end.max(next.end_ts_ms.max(next.start_ts_ms));
            end_idx += 1;
        }

        for q in &conn_queries[idx..end_idx] {
            out.insert(q.id.clone(), (burst_start, burst_end));
        }
        idx = end_idx;
    }
}

fn queries_share_burst(
    prev: &QueryEvent,
    next: &QueryEvent,
    eligible_requests: &[&HttpEvent],
    burst_gap_ms: i64,
) -> bool {
    let prev_end = prev.end_ts_ms.max(prev.start_ts_ms);
    let gap = next.start_ts_ms.saturating_sub(prev_end);
    if gap < 0 {
        return true;
    }

    if let (Some(tp_a), Some(tp_b)) = (prev.traceparent.as_deref(), next.traceparent.as_deref()) {
        return traceparents_match(tp_a, tp_b);
    }

    if gap > burst_gap_ms {
        return false;
    }

    // Do not merge across a request boundary where an HTTP request completed in the gap.
    let request_ended_between = eligible_requests
        .iter()
        .any(|req| req.end_ts_ms >= prev_end && req.end_ts_ms < next.start_ts_ms);
    if request_ended_between {
        return false;
    }

    prev.tx_state == TxState::InTransaction || gap <= burst_gap_ms
}

pub(super) struct ConnectionAffinity {
    pub(super) request_id: String,
    pub(super) end_ts_ms: i64,
    pub(super) in_transaction: bool,
    pub(super) strong: bool,
}

pub(super) fn attribute_query(
    query: &QueryEvent,
    burst: (i64, i64),
    eligible_requests: &[&HttpEvent],
    external_commenter: Option<&SqlCommenter>,
    affinity: Option<&ConnectionAffinity>,
    config: &CorrelationConfig,
) -> QueryAttributionDetail {
    let commenter_owned;
    let commenter = match external_commenter.or(query.meta.sqlcommenter.as_ref()) {
        Some(c) => c,
        None => {
            commenter_owned = extract_sqlcommenter(&query.sql_normalized);
            &commenter_owned
        }
    };
    let q_start = query.start_ts_ms;
    let q_end = query.end_ts_ms.max(query.start_ts_ms);

    let query_tp = query
        .traceparent
        .as_deref()
        .or_else(|| commenter.traceparent());
    if let Some(tp) = query_tp
        && let Some(detail) =
            match_by_traceparent(query, tp, burst, eligible_requests, affinity, config)
    {
        return detail;
    }

    if let Some(detail) =
        match_by_commenter_route(query, commenter, burst, eligible_requests, affinity, config)
    {
        return detail;
    }

    let mut covering: Vec<&HttpEvent> = eligible_requests
        .iter()
        .copied()
        .filter(|req| request_covers_span(req, q_start, q_end, config.clock_skew_tolerance_ms))
        .collect();

    if covering.is_empty() {
        return QueryAttributionDetail {
            query_id: query.id.clone(),
            request_id: None,
            attribution: Attribution::Background,
            confidence_bps: 0,
            reason: "background".to_owned(),
            candidates: Vec::new(),
        };
    }

    if covering.len() == 1 {
        let winner = covering[0];
        let score = score_candidate(winner, (q_start, q_end), config.clock_skew_tolerance_ms);
        return QueryAttributionDetail {
            query_id: query.id.clone(),
            request_id: Some(winner.id.clone()),
            attribution: Attribution::Likely,
            confidence_bps: 8_500,
            reason: "unique_window".to_owned(),
            candidates: vec![score],
        };
    }

    let burst_end = burst.1.max(q_end);
    let burst_surviving: Vec<&HttpEvent> = covering
        .iter()
        .copied()
        .filter(|req| {
            req.end_ts_ms
                .max(req.start_ts_ms)
                .saturating_add(config.clock_skew_tolerance_ms)
                >= burst_end
        })
        .collect();

    let (scoring_span, pool) = if burst_surviving.is_empty() {
        ((q_start, q_end), &mut covering)
    } else {
        covering = burst_surviving;
        ((burst.0.min(q_start), burst_end), &mut covering)
    };

    if pool.len() == 1 {
        let winner = pool[0];
        let score = score_candidate(winner, scoring_span, config.clock_skew_tolerance_ms);
        return QueryAttributionDetail {
            query_id: query.id.clone(),
            request_id: Some(winner.id.clone()),
            attribution: Attribution::Likely,
            confidence_bps: 7_500,
            reason: "burst_window".to_owned(),
            candidates: vec![score],
        };
    }

    if let Some(aff) = affinity
        && aff.in_transaction
        && aff.strong
        && q_start.saturating_sub(aff.end_ts_ms) <= config.burst_gap_ms
        && let Some(winner) = pool.iter().copied().find(|req| req.id == aff.request_id)
    {
        let mut ranked = rank_candidates(
            pool,
            q_start,
            scoring_span,
            Some(aff.request_id.as_str()),
            config.clock_skew_tolerance_ms,
        );
        if let Some(pos) = ranked.iter().position(|c| c.request_id == winner.id)
            && pos > 0
        {
            let promoted = ranked.remove(pos);
            ranked.insert(0, promoted);
        }
        return QueryAttributionDetail {
            query_id: query.id.clone(),
            request_id: Some(winner.id.clone()),
            attribution: Attribution::Likely,
            confidence_bps: 8_000,
            reason: "tx_connection_affinity".to_owned(),
            candidates: ranked,
        };
    }

    let preferred_req = affinity
        .filter(|aff| aff.strong)
        .map(|aff| aff.request_id.as_str());
    let ranked = rank_candidates(
        pool,
        q_start,
        scoring_span,
        preferred_req,
        config.clock_skew_tolerance_ms,
    );
    let top_id = ranked.first().map(|c| c.request_id.clone());
    let count = u32::try_from(ranked.len()).unwrap_or(u32::MAX).max(2);
    let confidence_bps = (10_000 / count).min(5_000);

    QueryAttributionDetail {
        query_id: query.id.clone(),
        request_id: top_id,
        attribution: Attribution::Ambiguous,
        confidence_bps,
        reason: "ambiguous_overlap".to_owned(),
        candidates: ranked,
    }
}

fn match_by_traceparent(
    query: &QueryEvent,
    query_tp: &str,
    burst: (i64, i64),
    eligible_requests: &[&HttpEvent],
    affinity: Option<&ConnectionAffinity>,
    config: &CorrelationConfig,
) -> Option<QueryAttributionDetail> {
    let matches: Vec<&HttpEvent> = eligible_requests
        .iter()
        .copied()
        .filter(|req| {
            req.traceparent
                .as_deref()
                .is_some_and(|req_tp| traceparents_match(query_tp, req_tp))
        })
        .collect();

    if matches.is_empty() {
        return None;
    }

    let q_start = query.start_ts_ms;
    let q_end = query.end_ts_ms.max(query.start_ts_ms);
    let span = (burst.0.min(q_start), burst.1.max(q_end));
    let preferred = affinity
        .filter(|aff| aff.strong)
        .map(|aff| aff.request_id.as_str());
    let ranked = rank_candidates(
        &matches,
        q_start,
        span,
        preferred,
        config.clock_skew_tolerance_ms,
    );
    let winner_id = ranked.first().map(|c| c.request_id.clone())?;

    Some(QueryAttributionDetail {
        query_id: query.id.clone(),
        request_id: Some(winner_id),
        attribution: Attribution::Exact,
        confidence_bps: 10_000,
        reason: "traceparent".to_owned(),
        candidates: ranked,
    })
}

fn match_by_commenter_route(
    query: &QueryEvent,
    commenter: &SqlCommenter,
    burst: (i64, i64),
    eligible_requests: &[&HttpEvent],
    affinity: Option<&ConnectionAffinity>,
    config: &CorrelationConfig,
) -> Option<QueryAttributionDetail> {
    let commenter_route = commenter.route();
    let commenter_controller = commenter.attributes.get("controller").map(String::as_str);

    if commenter_route.is_none() && commenter_controller.is_none() {
        return None;
    }

    let normalized_commenter_route =
        commenter_route.map(|raw| route::normalize(raw, &config.route_rules));
    let q_start = query.start_ts_ms;
    let q_end = query.end_ts_ms.max(query.start_ts_ms);

    let mut candidates: Vec<&HttpEvent> = eligible_requests
        .iter()
        .copied()
        .filter(|req| {
            request_covers_span(req, q_start, q_end, config.clock_skew_tolerance_ms)
                && request_matches_commenter(
                    req,
                    commenter_route,
                    normalized_commenter_route.as_deref(),
                    commenter_controller,
                )
        })
        .collect();

    if candidates.is_empty() {
        candidates = eligible_requests
            .iter()
            .copied()
            .filter(|req| {
                let r_start = req
                    .start_ts_ms
                    .saturating_sub(config.clock_skew_tolerance_ms);
                let r_end = req.end_ts_ms.max(req.start_ts_ms);
                q_end >= r_start
                    && q_start <= r_end
                    && request_matches_commenter(
                        req,
                        commenter_route,
                        normalized_commenter_route.as_deref(),
                        commenter_controller,
                    )
            })
            .collect();
    }

    if candidates.is_empty() {
        return None;
    }

    let span = (burst.0.min(q_start), burst.1.max(q_end));
    let preferred = affinity
        .filter(|aff| aff.strong)
        .map(|aff| aff.request_id.as_str());
    let ranked = rank_candidates(
        &candidates,
        q_start,
        span,
        preferred,
        config.clock_skew_tolerance_ms,
    );
    let winner_id = ranked.first().map(|c| c.request_id.clone())?;
    let (attribution, confidence_bps, reason) = if ranked.len() == 1 {
        (Attribution::Exact, 10_000, "sqlcommenter".to_owned())
    } else {
        let count = u32::try_from(ranked.len()).unwrap_or(u32::MAX).max(2);
        (
            Attribution::Ambiguous,
            (10_000 / count).min(5_000),
            "sqlcommenter_ambiguous".to_owned(),
        )
    };

    Some(QueryAttributionDetail {
        query_id: query.id.clone(),
        request_id: Some(winner_id),
        attribution,
        confidence_bps,
        reason,
        candidates: ranked,
    })
}

fn request_matches_commenter(
    req: &HttpEvent,
    raw_route: Option<&str>,
    normalized_route: Option<&str>,
    controller: Option<&str>,
) -> bool {
    let req_route = strip_action_route(&req.normalized_route);
    if let Some(norm) = normalized_route
        && (req_route == norm || req.normalized_route == norm)
    {
        return true;
    }
    if let Some(raw) = raw_route {
        let trimmed = raw.trim();
        if req.path == trimmed || req_route == trimmed {
            return true;
        }
    }
    if let Some(ctrl) = controller {
        let needle = normalize_controller_name(ctrl);
        if !needle.is_empty()
            && req_route
                .split('/')
                .filter(|seg| !seg.is_empty())
                .any(|seg| seg.eq_ignore_ascii_case(&needle))
        {
            return true;
        }
    }
    false
}

fn strip_action_route(route: &str) -> &str {
    let Some(rest) = route.strip_prefix("POST ") else {
        return route;
    };
    rest.strip_suffix(" [action]").unwrap_or(route)
}

fn normalize_controller_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/').to_ascii_lowercase();
    trimmed
        .strip_suffix("controller")
        .unwrap_or(&trimmed)
        .trim_end_matches(['_', '-'])
        .to_owned()
}

fn traceparents_match(a: &str, b: &str) -> bool {
    let a_trim = a.trim();
    let b_trim = b.trim();
    if a_trim.is_empty() || b_trim.is_empty() {
        return false;
    }
    if a_trim.eq_ignore_ascii_case(b_trim) {
        return true;
    }
    match (extract_w3c_trace_id(a_trim), extract_w3c_trace_id(b_trim)) {
        (Some(ta), Some(tb)) => ta.eq_ignore_ascii_case(tb),
        _ => false,
    }
}

fn extract_w3c_trace_id(tp: &str) -> Option<&str> {
    let mut parts = tp.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2 || trace_id.len() != 32 || parent_id.len() != 16 || flags.len() != 2 {
        return None;
    }
    let valid_hex = [version, trace_id, parent_id, flags]
        .into_iter()
        .all(|part| part.bytes().all(|b| b.is_ascii_hexdigit()));
    if !valid_hex || trace_id.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(trace_id)
}

pub(super) fn request_covers_span(
    req: &HttpEvent,
    span_start: i64,
    span_end: i64,
    skew_ms: i64,
) -> bool {
    let effective_start = req.start_ts_ms.saturating_sub(skew_ms);
    let req_end = req.end_ts_ms.max(req.start_ts_ms);
    let effective_end = req_end.saturating_add(skew_ms);
    span_start >= effective_start && span_start <= req_end && span_end <= effective_end
}

fn rank_candidates(
    candidates: &[&HttpEvent],
    query_start: i64,
    span: (i64, i64),
    preferred_request_id: Option<&str>,
    skew_ms: i64,
) -> Vec<CandidateScore> {
    let mut scored: Vec<(CandidateScore, bool, i64)> = candidates
        .iter()
        .map(|req| {
            let score = score_candidate(req, span, skew_ms);
            let is_preferred = preferred_request_id == Some(req.id.as_str());
            let start_dist = (query_start - req.start_ts_ms).abs();
            (score, is_preferred, start_dist)
        })
        .collect();

    scored.sort_by(|(a, a_pref, a_dist), (b, b_pref, b_dist)| {
        b.share_bps
            .cmp(&a.share_bps)
            .then_with(|| b.tightness_bps.cmp(&a.tightness_bps))
            .then_with(|| b_pref.cmp(a_pref))
            .then_with(|| a_dist.cmp(b_dist))
            .then_with(|| a.request_id.cmp(&b.request_id))
    });

    scored.into_iter().map(|(score, _, _)| score).collect()
}

pub(super) fn score_candidate(req: &HttpEvent, span: (i64, i64), skew_ms: i64) -> CandidateScore {
    let (span_start, span_end) = span;
    let span_end = span_end.max(span_start);
    let req_effective_start = req.start_ts_ms.saturating_sub(skew_ms);
    let req_base_end = req.end_ts_ms.max(req.start_ts_ms);
    let req_end = req_base_end.saturating_add(skew_ms);

    let overlap_ms = compute_overlap_ms(span_start, span_end, req_effective_start, req_end);
    let span_len = u64::try_from(span_end.saturating_sub(span_start).max(1)).unwrap_or(1);
    let req_len = u64::try_from(req_base_end.saturating_sub(req.start_ts_ms).max(1)).unwrap_or(1);

    let share_bps = u32::try_from(
        overlap_ms
            .saturating_mul(10_000)
            .checked_div(span_len)
            .unwrap_or(0)
            .min(10_000),
    )
    .unwrap_or(10_000);
    let tightness_bps = u32::try_from(
        overlap_ms
            .saturating_mul(10_000)
            .checked_div(req_len)
            .unwrap_or(0)
            .min(10_000),
    )
    .unwrap_or(10_000);

    CandidateScore {
        request_id: req.id.clone(),
        normalized_route: req.normalized_route.clone(),
        overlap_ms,
        share_bps,
        tightness_bps,
    }
}

fn compute_overlap_ms(span_start: i64, span_end: i64, req_start: i64, req_end: i64) -> u64 {
    if span_end < req_start || span_start > req_end {
        return 0;
    }
    if span_start == span_end {
        return 1;
    }
    let start = span_start.max(req_start);
    let end = span_end.min(req_end);
    u64::try_from(end.saturating_sub(start).max(0)).unwrap_or(0)
}
