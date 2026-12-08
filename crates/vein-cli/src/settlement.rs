//! Settlement loop skeleton (500 ms tick + explicit `flush()` API).
//!
//! TKT-VEIN-04 (correlator) and TKT-VEIN-05 (rule engine) plug their
//! `RequestRule` and `WindowRule` passes into [`run_settlement_pass`].

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use vein_store::Store;

/// Periodic settlement cadence (architecture v0.1 section 4).
pub const SETTLEMENT_TICK: Duration = Duration::from_millis(500);

/// Maximum wait time for an explicit `flush()` call (architecture v0.1 section 4).
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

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
}

/// Cloneable control handle for requesting an immediate settlement flush.
#[derive(Clone)]
pub struct SettlementHandle {
    flush_tx: mpsc::Sender<oneshot::Sender<SettlementReport>>,
}

impl SettlementHandle {
    /// Forces an immediate settlement pass and returns once it finishes (bounded by 2 s).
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

/// Spawns the background 500 ms settlement loop.
#[must_use]
pub fn spawn_settlement_loop(
    store: Arc<dyn Store>,
    mut shutdown: watch::Receiver<bool>,
) -> (SettlementHandle, JoinHandle<()>) {
    let (flush_tx, mut flush_rx) = mpsc::channel::<oneshot::Sender<SettlementReport>>(16);

    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SETTLEMENT_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ticks_completed = 0_u64;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _ = run_settlement_pass(&store).await;
                    ticks_completed = ticks_completed.saturating_add(1);
                }
                maybe_reply = flush_rx.recv() => {
                    let Some(reply_tx) = maybe_reply else {
                        break;
                    };
                    let findings_emitted = run_settlement_pass(&store).await;
                    ticks_completed = ticks_completed.saturating_add(1);
                    let _ = reply_tx.send(SettlementReport {
                        ticks_completed,
                        flushed_at_ms: Utc::now().timestamp_millis(),
                        findings_emitted,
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

/// Single settlement pass.
///
/// In TKT-VEIN-01 this is a no-op skeleton; TKT-VEIN-04 and TKT-VEIN-05 wire
/// correlation and rule evaluation here.
async fn run_settlement_pass(_store: &Arc<dyn Store>) -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use vein_store::SqliteStore;

    #[tokio::test]
    async fn settlement_loop_ticks_and_supports_explicit_flush() {
        let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (handle, join) = spawn_settlement_loop(store, shutdown_rx);

        let report = handle.flush().await.unwrap();
        assert!(report.ticks_completed >= 1);
        assert_eq!(report.findings_emitted, 0);

        let _ = shutdown_tx.send(true);
        join.await.unwrap();
    }
}
