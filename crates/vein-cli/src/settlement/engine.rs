//! Synchronous correlation, diff computation, and store update pass for settlement.

use super::{
    GRACE_WINDOW_MS, LATE_EVENT_LOOKBACK_MS, MAX_SETTLEMENT_BATCH, SettlementOptions,
    TX_LEFT_OPEN_OBSERVATION_MS,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use vein_core::correlate::{correlate_redis_events, correlate_with_commenters};
use vein_core::event::{HttpEvent, QueryEvent, RedisEvent, TxState};
use vein_core::sql::SqlCommenter;
use vein_core::view::{RequestView, WindowView};
use vein_store::{
    SettledQueryUpdate, SettledRequestUpdate, Store, StoreError, StoredQuery, StoredRequest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SettleMode {
    Periodic,
    Flush,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PassStats {
    pub findings_emitted: u64,
    pub requests_settled: u64,
    pub queries_settled: u64,
    pub requests_resettled: u64,
}

pub(super) fn pop_matured_tx_observations(
    tx_watch: &mut VecDeque<(i64, i64)>,
    mode: SettleMode,
    now_ms: i64,
) -> Option<(i64, i64)> {
    let mut span: Option<(i64, i64)> = None;
    let mut kept = VecDeque::with_capacity(tx_watch.len());

    while let Some((obs_deadline, req_end)) = tx_watch.pop_front() {
        let matured = match mode {
            SettleMode::Flush => true,
            SettleMode::Periodic => now_ms >= obs_deadline,
        };
        if matured {
            span = Some(match span {
                None => (req_end, req_end),
                Some((min_e, max_e)) => (min_e.min(req_end), max_e.max(req_end)),
            });
        } else {
            kept.push_back((obs_deadline, req_end));
        }
    }

    *tx_watch = kept;
    span
}

pub(super) fn execute_settlement_sync(
    store: &Arc<dyn Store>,
    options: &SettlementOptions,
    mode: SettleMode,
    now_ms: i64,
    matured_tx_span: Option<(i64, i64)>,
) -> Result<(PassStats, Vec<(i64, i64)>), StoreError> {
    let cutoff_ms = match mode {
        SettleMode::Periodic => now_ms.saturating_sub(GRACE_WINDOW_MS),
        SettleMode::Flush => i64::MAX,
    };

    let unsettled_pg_bounds = store.unsettled_window_bounds(cutoff_ms, MAX_SETTLEMENT_BATCH)?;
    let unsettled_redis_bounds = store.unsettled_redis_bounds(cutoff_ms, MAX_SETTLEMENT_BATCH)?;
    let merge_bounds = |a: Option<(i64, i64)>, b: Option<(i64, i64)>| match (a, b) {
        (Some((s1, e1)), Some((s2, e2))) => Some((s1.min(s2), e1.max(e2))),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    };
    let combined_bounds = merge_bounds(
        merge_bounds(unsettled_pg_bounds, unsettled_redis_bounds),
        matured_tx_span,
    );
    let Some((min_start, max_end)) = combined_bounds else {
        return Ok((PassStats::default(), Vec::new()));
    };

    let lookback_start =
        min_start.saturating_sub(LATE_EVENT_LOOKBACK_MS.saturating_add(GRACE_WINDOW_MS));
    let context_end = match mode {
        SettleMode::Periodic => now_ms
            .max(max_end)
            .saturating_add(TX_LEFT_OPEN_OBSERVATION_MS),
        SettleMode::Flush => max_end.saturating_add(LATE_EVENT_LOOKBACK_MS),
    };

    let window_data =
        store.load_settlement_window(lookback_start, context_end, MAX_SETTLEMENT_BATCH)?;
    let requests: Vec<HttpEvent> = window_data
        .requests
        .iter()
        .map(|r| r.event.clone())
        .collect();
    let queries: Vec<QueryEvent> = window_data
        .queries
        .iter()
        .map(|q| q.event.clone())
        .collect();

    let existing_reqs: HashMap<&str, &StoredRequest> = window_data
        .requests
        .iter()
        .map(|r| (r.event.id.as_str(), r))
        .collect();
    let existing_qrys: HashMap<&str, &StoredQuery> = window_data
        .queries
        .iter()
        .map(|q| (q.event.id.as_str(), q))
        .collect();

    let commenters: BTreeMap<String, SqlCommenter> = queries
        .iter()
        .filter_map(|q| {
            q.meta
                .sqlcommenter
                .as_ref()
                .filter(|c| !c.is_empty())
                .map(|c| (q.id.clone(), c.clone()))
        })
        .collect();

    let mut correlated = correlate_with_commenters(
        &requests,
        &queries,
        &window_data.connection_states,
        (!commenters.is_empty()).then_some(&commenters),
        &options.correlation,
    );

    let diff = diff_updates(
        &correlated.window,
        &existing_reqs,
        &existing_qrys,
        cutoff_ms,
        mode,
        options.observer.is_some(),
    );
    let mut stats = diff.stats;

    store.apply_settlement_updates(&diff.req_updates, &diff.qry_updates, now_ms)?;

    let raw_redis =
        store.list_redis_events_in_window(lookback_start, context_end, MAX_SETTLEMENT_BATCH)?;
    let settled_redis: Vec<RedisEvent> = if raw_redis.is_empty() {
        Vec::new()
    } else {
        let correlated_redis = correlate_redis_events(&requests, &raw_redis, &options.correlation);
        let redis_updates: Vec<_> = correlated_redis
            .iter()
            .filter(|ev| ev.end_ts_ms <= cutoff_ms)
            .map(|ev| (ev.id.clone(), ev.request_id.clone(), ev.attribution))
            .collect();
        store.apply_redis_settlement(&redis_updates)?;
        correlated_redis
            .into_iter()
            .filter(|ev| cutoff_ms == i64::MAX || ev.end_ts_ms <= cutoff_ms)
            .collect()
    };

    if let Some(observer) = options.observer.as_ref() {
        filter_window_to_settled(&mut correlated.window, cutoff_ms);
        if matured_tx_span.is_some() || matches!(mode, SettleMode::Flush) {
            correlated.window.window_end_ms = correlated.window.window_end_ms.max(now_ms);
        }
        stats.findings_emitted = observer.on_settled(&correlated.window, &diff.affected_requests);
        if !settled_redis.is_empty() {
            stats.findings_emitted = stats
                .findings_emitted
                .saturating_add(observer.on_settled_redis(&correlated.window, &settled_redis));
        }
    }

    Ok((stats, diff.new_tx_watch))
}

struct SettlementDiff {
    req_updates: Vec<SettledRequestUpdate>,
    qry_updates: Vec<SettledQueryUpdate>,
    affected_requests: Vec<RequestView>,
    stats: PassStats,
    new_tx_watch: Vec<(i64, i64)>,
}

fn diff_updates(
    window: &WindowView,
    existing_reqs: &HashMap<&str, &StoredRequest>,
    existing_qrys: &HashMap<&str, &StoredQuery>,
    cutoff_ms: i64,
    mode: SettleMode,
    track_tx_watch: bool,
) -> SettlementDiff {
    let mut qry_updates = Vec::new();
    let mut changed_req_ids: HashSet<String> = HashSet::new();
    let mut stats = PassStats::default();

    for q in &window.queries {
        if q.end_ts_ms > cutoff_ms {
            continue;
        }
        let candidates = window
            .attribution_details
            .get(&q.id)
            .map(|d| d.candidates.clone())
            .unwrap_or_default();
        let Some(prev) = existing_qrys.get(q.id.as_str()) else {
            continue;
        };
        let attribution_changed = prev.event.request_id != q.request_id
            || prev.event.attribution != q.attribution
            || prev.candidates != candidates;
        if !prev.settled || attribution_changed {
            if !prev.settled {
                stats.queries_settled = stats.queries_settled.saturating_add(1);
            }
            if attribution_changed {
                if let Some(old_id) = prev.event.request_id.as_ref() {
                    changed_req_ids.insert(old_id.clone());
                }
                if let Some(new_id) = q.request_id.as_ref() {
                    changed_req_ids.insert(new_id.clone());
                }
            }
            qry_updates.push(SettledQueryUpdate {
                query_id: q.id.clone(),
                request_id: q.request_id.clone(),
                attribution: q.attribution,
                candidates,
            });
        }
    }

    let mut req_updates = Vec::new();
    let mut affected_requests = Vec::new();
    let mut new_tx_watch = Vec::new();

    for rv in &window.requests {
        if rv.request.end_ts_ms > cutoff_ms {
            continue;
        }
        let Some(prev) = existing_reqs.get(rv.request.id.as_str()) else {
            continue;
        };
        let changed = !prev.settled
            || prev.aggregates != rv.aggregates
            || prev.twin != rv.twin
            || changed_req_ids.contains(&rv.request.id);

        if changed {
            if prev.settled {
                stats.requests_resettled = stats.requests_resettled.saturating_add(1);
            } else {
                stats.requests_settled = stats.requests_settled.saturating_add(1);
                if track_tx_watch
                    && matches!(mode, SettleMode::Periodic)
                    && rv.aggregates.final_tx_state == TxState::InTransaction
                {
                    let deadline = rv
                        .request
                        .end_ts_ms
                        .saturating_add(TX_LEFT_OPEN_OBSERVATION_MS);
                    new_tx_watch.push((deadline, rv.request.end_ts_ms));
                }
            }
            req_updates.push(SettledRequestUpdate {
                request_id: rv.request.id.clone(),
                aggregates: rv.aggregates,
                twin: rv.twin.clone(),
            });
            affected_requests.push(rv.clone());
        }
    }

    SettlementDiff {
        req_updates,
        qry_updates,
        affected_requests,
        stats,
        new_tx_watch,
    }
}

fn filter_window_to_settled(window: &mut WindowView, cutoff_ms: i64) {
    if cutoff_ms == i64::MAX {
        return;
    }
    window
        .requests
        .retain(|rv| rv.request.end_ts_ms <= cutoff_ms);
    window.queries.retain(|q| q.end_ts_ms <= cutoff_ms);
}
