//! Settlement loop (500 ms tick + explicit `flush()` API) wiring correlation and store persistence.
//!
//! TKT-VEIN-05 plugs its `RequestRule` and `WindowRule` evaluation into [`SettlementObserver`].

mod engine;
mod observer;
#[cfg(test)]
mod tests;

pub use observer::RuleEngineObserver;

use chrono::Utc;
use engine::{PassStats, SettleMode, execute_settlement_sync, pop_matured_tx_observations};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use vein_core::correlate::CorrelationConfig;
use vein_core::event::RedisEvent;
use vein_core::view::{RequestView, WindowView};
use vein_store::Store;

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

    /// Evaluates protocol-specific Redis findings for settled Redis command events.
    fn on_settled_redis(&self, _window: &WindowView, _redis_events: &[RedisEvent]) -> u64 {
        0
    }
}

/// Optional configuration and rule-evaluation hook for the settlement loop.
#[derive(Clone, Default)]
pub struct SettlementOptions {
    pub correlation: CorrelationConfig,
    pub observer: Option<Arc<dyn SettlementObserver>>,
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
