//! Redacting [`EventSink`] and background retention pruning loop for the Vein daemon.

use super::PRUNE_INTERVAL;
use crate::capture::CaptureManager;
use async_trait::async_trait;
use chrono::Utc;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::event::{ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, SinkError};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_store::{PruningPolicy, Store};

/// Redacting [`EventSink`] that scrubs every event before persisting to SQLite.
pub struct DaemonEventSink {
    store: Arc<dyn Store>,
    captures: Arc<CaptureManager>,
    max_body_bytes: usize,
}

impl DaemonEventSink {
    #[must_use]
    pub fn new(
        store: Arc<dyn Store>,
        captures: Arc<CaptureManager>,
        max_body_bytes: usize,
    ) -> Self {
        Self {
            store,
            captures,
            max_body_bytes,
        }
    }
}

#[async_trait]
impl EventSink for DaemonEventSink {
    async fn record_http(&self, mut event: HttpEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        let max_body_bytes = self.max_body_bytes;
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let redacted = redact_http_event(event, max_body_bytes);
            store.insert_request(&redacted)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }

    async fn record_query(&self, mut event: QueryEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let redacted = redact_query_event(event);
            store.insert_query(&redacted)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }

    async fn record_connection_state(
        &self,
        mut event: ConnectionStateEvent,
    ) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.ts_ms);
            }
            store.insert_connection_state(&event)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }
}

pub(super) fn spawn_pruning_loop(
    store: Arc<dyn Store>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PRUNE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so startup does not prune unnecessarily.
        ticker.tick().await;

        let policy = PruningPolicy::default();
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let store_clone = Arc::clone(&store);
                    let now_ms = Utc::now().timestamp_millis();
                    let _ = tokio::task::spawn_blocking(move || store_clone.prune(now_ms, &policy)).await;
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}
