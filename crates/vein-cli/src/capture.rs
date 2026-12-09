//! Capture window lifecycle manager (`start`, `stop`, timeout auto-stop, `pin`)
//! and `vein capture` CLI subcommands.

mod cli;

pub use cli::{CaptureCommand, run_capture_command};
pub(crate) use cli::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};

use crate::settlement::{SettlementError, SettlementHandle};
use crate::workspace::random_hex;
use chrono::Utc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use vein_core::event::{Capture, CaptureStatus};
use vein_mcp::{MAX_CAPTURE_TIMEOUT_SECS, StartCaptureOutcome, StoppedCaptureNotice};
use vein_store::{CaptureSummary, Store, StoreError};

#[derive(Debug, Clone)]
struct ActiveCapture {
    id: String,
    label: String,
    started_ts_ms: i64,
    timeout_s: u64,
    expires_ts_ms: i64,
}

/// Errors emitted by [`CaptureManager`].
#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("invalid capture input: {0}")]
    InvalidInput(String),
    #[error("no active capture{0}")]
    NoActiveCapture(String),
    #[error("capture `{0}` not found")]
    NotFound(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Settlement(#[from] SettlementError),
    #[error("capture task join error: {0}")]
    Join(String),
}

/// Thread-safe coordinator for single-active-capture windowing and timeout auto-stop.
pub struct CaptureManager {
    store: Arc<dyn Store>,
    active: Mutex<Option<ActiveCapture>>,
    notify: Notify,
}

impl CaptureManager {
    /// Creates a [`CaptureManager`] backed by `store`.
    #[must_use]
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self {
            store,
            active: Mutex::new(None),
            notify: Notify::new(),
        }
    }

    /// Synchronously resolves the active capture ID for ingest inside a `spawn_blocking` task,
    /// auto-stopping an expired capture in SQLite if its deadline has elapsed.
    pub fn resolve_for_ingest_sync(&self, now_ms: i64) -> Option<String> {
        let expired = {
            let Ok(mut guard) = self.active.lock() else {
                return None;
            };
            match guard.as_ref() {
                Some(act) if now_ms < act.expires_ts_ms => return Some(act.id.clone()),
                Some(_) => guard.take(),
                None => return None,
            }
        };

        if let Some(exp) = expired
            && let Err(err) =
                self.store
                    .stop_capture(&exp.id, exp.expires_ts_ms, CaptureStatus::AutoStopped)
        {
            warn!(capture_id = %exp.id, error = %err, "failed to mark expired capture auto-stopped");
        }
        None
    }

    /// Transitions the active capture to `auto-stopped` if its timeout deadline has passed.
    pub async fn expire_if_due(&self, now_ms: i64) -> Result<(), CaptureError> {
        let expired = {
            let Ok(mut guard) = self.active.lock() else {
                return Err(CaptureError::Store(StoreError::LockPoisoned));
            };
            match guard.as_ref() {
                Some(act) if now_ms >= act.expires_ts_ms => guard.take(),
                _ => None,
            }
        };

        if let Some(exp) = expired {
            let exp_id_log = exp.id.clone();
            let store = Arc::clone(&self.store);
            tokio::task::spawn_blocking(move || {
                store.stop_capture(&exp.id, exp.expires_ts_ms, CaptureStatus::AutoStopped)
            })
            .await
            .map_err(|e| CaptureError::Join(e.to_string()))??;
            debug!(capture_id = %exp_id_log, "auto-stopped expired capture window");
        }
        Ok(())
    }

    /// Returns the currently active capture (after checking timeout expiry).
    pub async fn active_capture(&self) -> Result<Option<Capture>, CaptureError> {
        self.expire_if_due(Utc::now().timestamp_millis()).await?;
        let snapshot = {
            let Ok(guard) = self.active.lock() else {
                return Err(CaptureError::Store(StoreError::LockPoisoned));
            };
            guard.clone()
        };
        Ok(snapshot.map(|act| Capture {
            id: act.id,
            label: act.label,
            started_ts_ms: act.started_ts_ms,
            stopped_ts_ms: None,
            status: CaptureStatus::Active,
            timeout_s: act.timeout_s,
            pinned: false,
        }))
    }

    /// Starts a new capture window, cleanly stopping any currently active capture first.
    pub async fn start_capture(
        &self,
        label: &str,
        timeout_s: u64,
        settlement: &SettlementHandle,
    ) -> Result<StartCaptureOutcome, CaptureError> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return Err(CaptureError::InvalidInput(
                "capture label must not be empty".to_owned(),
            ));
        }
        if trimmed.chars().count() > 200 {
            return Err(CaptureError::InvalidInput(
                "capture label must be <= 200 characters".to_owned(),
            ));
        }
        if timeout_s == 0 || timeout_s > MAX_CAPTURE_TIMEOUT_SECS {
            return Err(CaptureError::InvalidInput(format!(
                "capture timeout must be between 1 and {MAX_CAPTURE_TIMEOUT_SECS} seconds"
            )));
        }

        let now_ms = Utc::now().timestamp_millis();
        self.expire_if_due(now_ms).await?;

        let previous = {
            let Ok(mut guard) = self.active.lock() else {
                return Err(CaptureError::Store(StoreError::LockPoisoned));
            };
            guard.take()
        };

        let stopped_previous = if let Some(prev) = previous {
            let store = Arc::clone(&self.store);
            let prev_id = prev.id.clone();
            tokio::task::spawn_blocking(move || {
                store.stop_capture(&prev_id, now_ms, CaptureStatus::Stopped)
            })
            .await
            .map_err(|e| CaptureError::Join(e.to_string()))??;
            settlement.flush().await?;
            Some(StoppedCaptureNotice {
                capture_id: prev.id,
                label: prev.label,
            })
        } else {
            None
        };

        let capture_id = format!("cap-{now_ms}-{}", random_hex(4));
        let capture = Capture {
            id: capture_id.clone(),
            label: trimmed.to_owned(),
            started_ts_ms: now_ms,
            stopped_ts_ms: None,
            status: CaptureStatus::Active,
            timeout_s,
            pinned: false,
        };

        let store = Arc::clone(&self.store);
        let to_save = capture.clone();
        tokio::task::spawn_blocking(move || store.create_capture(&to_save))
            .await
            .map_err(|e| CaptureError::Join(e.to_string()))??;

        let timeout_ms = i64::try_from(timeout_s.saturating_mul(1_000)).unwrap_or(i64::MAX);
        let expires_ts_ms = now_ms.saturating_add(timeout_ms);
        {
            let Ok(mut guard) = self.active.lock() else {
                return Err(CaptureError::Store(StoreError::LockPoisoned));
            };
            *guard = Some(ActiveCapture {
                id: capture_id,
                label: trimmed.to_owned(),
                started_ts_ms: now_ms,
                timeout_s,
                expires_ts_ms,
            });
        }
        self.notify.notify_one();

        Ok(StartCaptureOutcome {
            capture,
            stopped_previous,
        })
    }

    /// Stops the active capture, flushes settlement, and returns its summary.
    pub async fn stop_capture(
        &self,
        settlement: &SettlementHandle,
    ) -> Result<CaptureSummary, CaptureError> {
        let now_ms = Utc::now().timestamp_millis();
        self.expire_if_due(now_ms).await?;

        let current = {
            let Ok(mut guard) = self.active.lock() else {
                return Err(CaptureError::Store(StoreError::LockPoisoned));
            };
            guard.take()
        };

        let Some(act) = current else {
            let store = Arc::clone(&self.store);
            let latest = tokio::task::spawn_blocking(move || store.list_captures(1))
                .await
                .map_err(|e| CaptureError::Join(e.to_string()))??;
            let detail = match latest.first() {
                Some(cap) if cap.status == CaptureStatus::AutoStopped => {
                    format!(
                        " (most recent capture `{}` already auto-stopped on timeout)",
                        cap.id
                    )
                }
                _ => String::new(),
            };
            return Err(CaptureError::NoActiveCapture(detail));
        };

        let store = Arc::clone(&self.store);
        let cap_id = act.id.clone();
        tokio::task::spawn_blocking(move || {
            store.stop_capture(&cap_id, now_ms, CaptureStatus::Stopped)
        })
        .await
        .map_err(|e| CaptureError::Join(e.to_string()))??;

        settlement.flush().await?;

        let store = Arc::clone(&self.store);
        let summary_id = act.id.clone();
        let summary = tokio::task::spawn_blocking(move || store.capture_summary(&summary_id))
            .await
            .map_err(|e| CaptureError::Join(e.to_string()))??;

        summary.ok_or(CaptureError::NotFound(act.id))
    }

    /// Stops any active capture when the daemon shuts down cleanly.
    pub async fn stop_active_on_shutdown(&self) {
        let now_ms = Utc::now().timestamp_millis();
        let current = {
            let Ok(mut guard) = self.active.lock() else {
                return;
            };
            guard.take()
        };
        if let Some(act) = current {
            let status = if now_ms >= act.expires_ts_ms {
                CaptureStatus::AutoStopped
            } else {
                CaptureStatus::Stopped
            };
            let stop_ts = if status == CaptureStatus::AutoStopped {
                act.expires_ts_ms
            } else {
                now_ms
            };
            let store = Arc::clone(&self.store);
            let _ =
                tokio::task::spawn_blocking(move || store.stop_capture(&act.id, stop_ts, status))
                    .await;
        }
    }

    fn next_deadline_ms(&self) -> Option<i64> {
        let Ok(guard) = self.active.lock() else {
            return None;
        };
        guard.as_ref().map(|act| act.expires_ts_ms)
    }
}

/// Spawns the background capture timeout watchdog that marks expired captures `auto-stopped`.
#[must_use]
pub fn spawn_capture_watchdog(
    manager: Arc<CaptureManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let maybe_deadline = manager.next_deadline_ms();
            match maybe_deadline {
                None => {
                    tokio::select! {
                        _ = manager.notify.notified() => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
                Some(deadline_ms) => {
                    let now_ms = Utc::now().timestamp_millis();
                    if now_ms >= deadline_ms {
                        let _ = manager.expire_if_due(now_ms).await;
                        continue;
                    }
                    let wait_ms = u64::try_from(deadline_ms.saturating_sub(now_ms)).unwrap_or(0);
                    let wait_dur = Duration::from_millis(wait_ms.max(1));
                    tokio::select! {
                        _ = tokio::time::sleep(wait_dur) => {
                            let _ = manager.expire_if_due(Utc::now().timestamp_millis()).await;
                        }
                        _ = manager.notify.notified() => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    })
}
