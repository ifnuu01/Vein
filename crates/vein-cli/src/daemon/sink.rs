//! Redacting [`EventSink`] and background retention pruning loop for the Vein daemon.

use super::PRUNE_INTERVAL;
use crate::capture::CaptureManager;
use crate::ui_server::{UiBroadcaster, UiEvent};
use async_trait::async_trait;
use chrono::Utc;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::event::{
    ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, RedisEvent, SinkError, format_endpoint,
};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_store::{PruningPolicy, Store};

/// Redacting [`EventSink`] that scrubs every event before persisting to SQLite.
pub struct DaemonEventSink {
    store: Arc<dyn Store>,
    captures: Arc<CaptureManager>,
    max_body_bytes: usize,
    broadcaster: Option<Arc<UiBroadcaster>>,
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
            broadcaster: None,
        }
    }

    #[must_use]
    pub fn with_broadcaster(
        store: Arc<dyn Store>,
        captures: Arc<CaptureManager>,
        max_body_bytes: usize,
        broadcaster: Arc<UiBroadcaster>,
    ) -> Self {
        Self {
            store,
            captures,
            max_body_bytes,
            broadcaster: Some(broadcaster),
        }
    }
}

#[async_trait]
impl EventSink for DaemonEventSink {
    async fn record_http(&self, mut event: HttpEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        let max_body_bytes = self.max_body_bytes;
        let persisted = tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let redacted = redact_http_event(event, max_body_bytes);
            store.insert_request(&redacted)?;
            Ok::<_, vein_store::StoreError>(redacted)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))?;

        if let Some(broadcaster) = &self.broadcaster {
            let ev = persisted.event();
            broadcaster.emit(UiEvent::RequestCompleted {
                ts_ms: ev.end_ts_ms,
                capture_id: ev.capture_id.clone(),
                id: ev.id.clone(),
                request_id: ev.id.clone(),
                method: ev.method.clone(),
                normalized_route: ev.normalized_route.clone(),
                endpoint: format_endpoint(&ev.method, &ev.normalized_route),
                status: ev.status,
                start_ts_ms: ev.start_ts_ms,
                end_ts_ms: ev.end_ts_ms,
                duration_ms: ev.duration_ms,
            });
        }
        Ok(())
    }

    async fn record_query(&self, mut event: QueryEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        let cap_and_ts = tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let cap_id = event.capture_id.clone();
            let end_ts_ms = event.end_ts_ms;
            let redacted = redact_query_event(event);
            store.insert_query(&redacted)?;
            Ok::<_, vein_store::StoreError>((cap_id, end_ts_ms))
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))?;

        if let Some(broadcaster) = &self.broadcaster {
            broadcaster.record_query_ingested(cap_and_ts.0, cap_and_ts.1);
        }
        Ok(())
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

    async fn record_redis(&self, mut event: RedisEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        let cap_and_ts = tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let cap_id = event.capture_id.clone();
            let end_ts_ms = event.end_ts_ms;
            store.insert_redis_event(&event)?;
            Ok::<_, vein_store::StoreError>((cap_id, end_ts_ms))
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))?;

        if let Some(broadcaster) = &self.broadcaster {
            broadcaster.record_query_ingested(cap_and_ts.0, cap_and_ts.1);
        }
        Ok(())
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
