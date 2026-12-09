//! Settlement loop (500 ms tick + explicit `flush()` API) wiring correlation and store persistence.
//!
//! TKT-VEIN-05 plugs its `RequestRule` and `WindowRule` evaluation into [`SettlementObserver`].

#[cfg(test)]
mod tests;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use vein_core::config::VeinConfig;
use vein_core::correlate::{CorrelationConfig, correlate_with_commenters};
use vein_core::event::{HttpEvent, QueryEvent, TxState};
use vein_core::rules::RuleEngine;
use vein_core::sql::SqlCommenter;
use vein_core::view::{RequestView, WindowView};
use vein_store::{
    SettledQueryUpdate, SettledRequestUpdate, Store, StoreError, StoredQuery, StoredRequest,
};

/// Periodic settlement cadence (architecture v0.1 section 4).
pub const SETTLEMENT_TICK: Duration = Duration::from_millis(500);

/// Grace window after event `end_ts_ms` before periodic settlement runs.
pub const GRACE_WINDOW_MS: i64 = 500;

/// Observation window after `http.end_ts_ms` for `tx-left-open` detection (1.5 s).
pub const TX_LEFT_OPEN_OBSERVATION_MS: i64 = 1_500;

/// Lookback horizon for late-arriving queries that trigger idempotent re-settlement (2 s).
pub const LATE_EVENT_LOOKBACK_MS: i64 = 2_000;

/// Maximum remaining grace-window wait performed by `flush()` (architecture v0.1 section 4).
pub const MAX_FLUSH_GRACE_WAIT: Duration = Duration::from_secs(2);

/// Client timeout for [`SettlementHandle::flush`] (allows up to 2 s grace wait plus DB commit).
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum rows loaded or settled per pass to keep memory bounded.
pub const MAX_SETTLEMENT_BATCH: usize = 4_096;

/// Bounded capacity for pending `tx-left-open` observation checks.
const MAX_PENDING_TX_OBSERVATIONS: usize = 4_096;

/// Bounded capacity for seen finding source keys so 2 s lookback re-scans never double-count.
const MAX_SEEN_FINDING_SOURCES: usize = 16_384;

/// Errors emitted by [`SettlementHandle::flush`].
#[derive(Debug, Error)]
pub enum SettlementError {
    #[error("settlement loop is no longer running")]
    Closed,
    #[error("settlement flush timed out after {0:?}")]
    Timeout(Duration),
}

/// Summary returned after an explicit [`SettlementHandle::flush`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementReport {
    pub ticks_completed: u64,
    pub flushed_at_ms: i64,
    pub findings_emitted: u64,
    pub requests_settled: u64,
    pub queries_settled: u64,
    pub requests_resettled: u64,
}

/// Hook invoked after each correlation & persistence pass for rule evaluation (`TKT-VEIN-05`).
pub trait SettlementObserver: Send + Sync {
    fn on_settled(&self, window: &WindowView, affected_requests: &[RequestView]) -> u64;
}

/// Optional configuration and rule-evaluation hook for the settlement loop.
#[derive(Clone, Default)]
pub struct SettlementOptions {
    pub correlation: CorrelationConfig,
    pub observer: Option<Arc<dyn SettlementObserver>>,
}

#[derive(Default)]
struct SeenFindingSources {
    capacity: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenFindingSources {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert_if_new(&mut self, key: String) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        if self.set.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.set.insert(key);
        true
    }
}

/// [`SettlementObserver`] that runs [`RuleEngine`] against settled windows and persists
/// deduplicated findings into [`Store`].
pub struct RuleEngineObserver {
    store: Arc<dyn Store>,
    config: VeinConfig,
    engine: RuleEngine,
    seen: Mutex<SeenFindingSources>,
}

impl RuleEngineObserver {
    /// Creates a rule-evaluating observer backed by `store` and `config`.
    #[must_use]
    pub fn new(store: Arc<dyn Store>, config: VeinConfig) -> Self {
        Self {
            store,
            config,
            engine: RuleEngine::new(),
            seen: Mutex::new(SeenFindingSources::new(MAX_SEEN_FINDING_SOURCES)),
        }
    }
}

impl SettlementObserver for RuleEngineObserver {
    fn on_settled(&self, window: &WindowView, _affected_requests: &[RequestView]) -> u64 {
        let tracked = self.engine.evaluate_tracked(window, &self.config);
        if tracked.is_empty() {
            return 0;
        }

        let new_findings = {
            let Ok(mut seen) = self.seen.lock() else {
                warn!("rule observer seen-sources lock poisoned");
                return 0;
            };
            tracked
                .into_iter()
                .filter(|item| seen.insert_if_new(item.source_key.clone()))
                .map(|item| item.finding)
                .collect::<Vec<_>>()
        };

        if new_findings.is_empty() {
            return 0;
        }

        let deduped = RuleEngine::deduplicate(new_findings);
        if let Err(err) = self.store.upsert_findings(&deduped) {
            warn!(error = %err, "failed to persist settled findings");
            return 0;
        }

        let count = u64::try_from(deduped.len()).unwrap_or(u64::MAX);
        debug!(findings_upserted = count, "persisted settled findings");
        count
    }
}

/// Cloneable control handle for requesting an immediate settlement flush.
#[derive(Clone)]
pub struct SettlementHandle {
    flush_tx: mpsc::Sender<oneshot::Sender<SettlementReport>>,
}

impl SettlementHandle {
    /// Forces an immediate settlement pass after waiting out any remaining grace window (max 2 s).
    pub async fn flush(&self) -> Result<SettlementReport, SettlementError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.flush_tx
            .send(reply_tx)
            .await
            .map_err(|_| SettlementError::Closed)?;
        tokio::time::timeout(FLUSH_TIMEOUT, reply_rx)
            .await
            .map_err(|_| SettlementError::Timeout(FLUSH_TIMEOUT))?
            .map_err(|_| SettlementError::Closed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SettleMode {
    Periodic,
    Flush,
}

#[derive(Debug, Clone, Copy, Default)]
struct PassStats {
    findings_emitted: u64,
    requests_settled: u64,
    queries_settled: u64,
    requests_resettled: u64,
}

/// Spawns the background 500 ms settlement loop with default options.
#[must_use]
pub fn spawn_settlement_loop(
    store: Arc<dyn Store>,
    shutdown: watch::Receiver<bool>,
) -> (SettlementHandle, JoinHandle<()>) {
    spawn_settlement_loop_with_options(store, SettlementOptions::default(), shutdown)
}

/// Spawns the background 500 ms settlement loop with explicit correlation options and observer.
#[must_use]
pub fn spawn_settlement_loop_with_options(
    store: Arc<dyn Store>,
    options: SettlementOptions,
    shutdown: watch::Receiver<bool>,
) -> (SettlementHandle, JoinHandle<()>) {
    spawn_settlement_loop_with_tick(store, options, SETTLEMENT_TICK, shutdown)
}

pub(crate) fn spawn_settlement_loop_with_tick(
    store: Arc<dyn Store>,
    options: SettlementOptions,
    tick_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> (SettlementHandle, JoinHandle<()>) {
    let (flush_tx, mut flush_rx) = mpsc::channel::<oneshot::Sender<SettlementReport>>(16);

    let handle = tokio::spawn(async move {
        let start = tokio::time::Instant::now() + tick_interval;
        let mut ticker = tokio::time::interval_at(start, tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ticks_completed = 0_u64;
        let mut tx_watch: VecDeque<(i64, i64)> = VecDeque::new();

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now_ms = Utc::now().timestamp_millis();
                    let _ = run_settlement_pass(
                        &store,
                        &options,
                        SettleMode::Periodic,
                        now_ms,
                        &mut tx_watch,
                    )
                    .await;
                    ticks_completed = ticks_completed.saturating_add(1);
                }
                maybe_reply = flush_rx.recv() => {
                    let Some(reply_tx) = maybe_reply else {
                        break;
                    };
                    wait_remaining_grace_window(&store, &mut shutdown).await;
                    let now_ms = Utc::now().timestamp_millis();
                    let stats = run_settlement_pass(
                        &store,
                        &options,
                        SettleMode::Flush,
                        now_ms,
                        &mut tx_watch,
                    )
                    .await;
                    ticks_completed = ticks_completed.saturating_add(1);
                    let _ = reply_tx.send(SettlementReport {
                        ticks_completed,
                        flushed_at_ms: now_ms,
                        findings_emitted: stats.findings_emitted,
                        requests_settled: stats.requests_settled,
                        queries_settled: stats.queries_settled,
                        requests_resettled: stats.requests_resettled,
                    });
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    (SettlementHandle { flush_tx }, handle)
}

async fn wait_remaining_grace_window(store: &Arc<dyn Store>, shutdown: &mut watch::Receiver<bool>) {
    let store_clone = Arc::clone(store);
    let latest_res =
        tokio::task::spawn_blocking(move || store_clone.latest_unsettled_end_ts()).await;
    let Ok(Ok(Some(latest_end))) = latest_res else {
        return;
    };

    let now_ms = Utc::now().timestamp_millis();
    let remaining_ms = latest_end
        .saturating_add(GRACE_WINDOW_MS)
        .saturating_sub(now_ms);
    if remaining_ms <= 0 {
        return;
    }

    let wait_dur =
        Duration::from_millis(u64::try_from(remaining_ms).unwrap_or(0)).min(MAX_FLUSH_GRACE_WAIT);
    if wait_dur.is_zero() {
        return;
    }

    tokio::select! {
        _ = tokio::time::sleep(wait_dur) => {}
        _ = shutdown.changed() => {}
    }
}

async fn run_settlement_pass(
    store: &Arc<dyn Store>,
    options: &SettlementOptions,
    mode: SettleMode,
    now_ms: i64,
    tx_watch: &mut VecDeque<(i64, i64)>,
) -> PassStats {
    let matured_watch = pop_matured_tx_observations(tx_watch, mode, now_ms);
    let store_clone = Arc::clone(store);
    let options_clone = options.clone();

    let result = tokio::task::spawn_blocking(move || {
        execute_settlement_sync(&store_clone, &options_clone, mode, now_ms, matured_watch)
    })
    .await;

    match result {
        Ok(Ok((stats, new_watch))) => {
            for entry in new_watch {
                if tx_watch.len() >= MAX_PENDING_TX_OBSERVATIONS {
                    let _ = tx_watch.pop_front();
                }
                tx_watch.push_back(entry);
            }
            if stats.requests_settled > 0
                || stats.queries_settled > 0
                || stats.requests_resettled > 0
            {
                debug!(
                    requests_settled = stats.requests_settled,
                    queries_settled = stats.queries_settled,
                    requests_resettled = stats.requests_resettled,
                    findings_emitted = stats.findings_emitted,
                    "completed settlement pass"
                );
            }
            stats
        }
        Ok(Err(err)) => {
            warn!(error = %err, "settlement pass store error");
            PassStats::default()
        }
        Err(err) => {
            warn!(error = %err, "settlement pass blocking task panicked or cancelled");
            PassStats::default()
        }
    }
}

fn pop_matured_tx_observations(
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

fn execute_settlement_sync(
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

    let unsettled_bounds = store.unsettled_window_bounds(cutoff_ms, MAX_SETTLEMENT_BATCH)?;
    let combined_bounds = match (unsettled_bounds, matured_tx_span) {
        (Some((s1, e1)), Some((s2, e2))) => Some((s1.min(s2), e1.max(e2))),
        (Some(b), None) | (None, Some(b)) => Some(b),
        (None, None) => None,
    };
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

    if let Some(observer) = options.observer.as_ref() {
        filter_window_to_settled(&mut correlated.window, cutoff_ms);
        if matured_tx_span.is_some() || matches!(mode, SettleMode::Flush) {
            correlated.window.window_end_ms = correlated.window.window_end_ms.max(now_ms);
        }
        stats.findings_emitted = observer.on_settled(&correlated.window, &diff.affected_requests);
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
