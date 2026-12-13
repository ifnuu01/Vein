//! Bounded WebSocket broadcaster (`GET /api/ws`) and [`UiEvent`] live contract.

use crate::daemon::ApiState;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use chrono::Utc;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use vein_core::event::RuleClass;
use vein_store::AttributionMix;

/// Bounded broadcast channel capacity (`512` frames per 07a AC#5).
pub const WS_BROADCAST_CAPACITY: usize = 512;
const QUERY_THROTTLE_MS: i64 = 100; // <= 10/s

/// Live UI events emitted over `/api/ws` matching `ws_recording_cap_after.jsonl`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    RequestCompleted {
        ts_ms: i64,
        capture_id: Option<String>,
        id: String,
        request_id: String,
        method: String,
        normalized_route: String,
        endpoint: String,
        status: u16,
        start_ts_ms: i64,
        end_ts_ms: i64,
        duration_ms: u64,
    },
    QueryIngested {
        ts_ms: i64,
        capture_id: Option<String>,
        count_unattributed: u64,
    },
    RequestSettled {
        ts_ms: i64,
        capture_id: Option<String>,
        request_id: String,
        revision: u32,
        query_count: u64,
        db_total_ms: u64,
        attribution_mix: AttributionMix,
        findings_count: usize,
        highest_severity: Option<RuleClass>,
        finding_ids: Vec<String>,
    },
    FindingDetected {
        ts_ms: i64,
        capture_id: Option<String>,
        finding_id: String,
        rule_id: String,
        class: RuleClass,
        endpoint: String,
        route: String,
        sql_fingerprint: String,
        summary: String,
    },
    CaptureStarted {
        ts_ms: i64,
        capture_id: String,
        label: String,
    },
    CaptureStopped {
        ts_ms: i64,
        capture_id: String,
        label: String,
        flow_id: Option<String>,
    },
    ResyncNeeded {
        dropped: u64,
    },
}

/// Non-blocking broadcast hub shared between sink, settlement observer, capture handlers, and `/api/ws`.
pub struct UiBroadcaster {
    tx: broadcast::Sender<UiEvent>,
    last_query_emit_ms: AtomicI64,
    pending_unattributed: AtomicU64,
    pending_capture_id: Mutex<Option<String>>,
    flush_scheduled: AtomicBool,
}

impl Default for UiBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl UiBroadcaster {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(WS_BROADCAST_CAPACITY);
        Self {
            tx,
            last_query_emit_ms: AtomicI64::new(0),
            pending_unattributed: AtomicU64::new(0),
            pending_capture_id: Mutex::new(None),
            flush_scheduled: AtomicBool::new(false),
        }
    }

    /// Emits an event to all active WebSocket subscribers without ever blocking the caller.
    pub fn emit(&self, event: UiEvent) {
        let _ = self.tx.send(event);
    }

    /// Subscribes to live UI events (used by tests and `/api/ws` handler).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<UiEvent> {
        self.tx.subscribe()
    }

    /// Flushes any throttled `QueryIngested` count accumulated within the 100 ms window.
    pub fn flush_pending_queries(&self) {
        self.flush_scheduled.store(false, Ordering::Release);
        let drained = self.pending_unattributed.swap(0, Ordering::AcqRel);
        if drained == 0 {
            return;
        }
        let now_ms = Utc::now().timestamp_millis();
        self.last_query_emit_ms.store(now_ms, Ordering::Relaxed);
        let capture_id = self
            .pending_capture_id
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        self.emit(UiEvent::QueryIngested {
            ts_ms: now_ms,
            capture_id,
            count_unattributed: drained,
        });
    }

    /// Accumulates unattributed query ingest notifications, emitting at most once per 100 ms (10/s)
    /// and scheduling a trailing timer flush so bursts never drop their final counts.
    pub fn record_query_ingested(self: &Arc<Self>, capture_id: Option<String>, now_ms: i64) {
        if let Ok(mut guard) = self.pending_capture_id.lock() {
            *guard = capture_id;
        }
        self.pending_unattributed.fetch_add(1, Ordering::AcqRel);

        let last = self.last_query_emit_ms.load(Ordering::Relaxed);
        let elapsed = now_ms.saturating_sub(last);
        if elapsed >= QUERY_THROTTLE_MS
            && self
                .last_query_emit_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let drained = self.pending_unattributed.swap(0, Ordering::AcqRel);
            if drained > 0 {
                let cap = self
                    .pending_capture_id
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.take());
                self.emit(UiEvent::QueryIngested {
                    ts_ms: now_ms.max(Utc::now().timestamp_millis()),
                    capture_id: cap,
                    count_unattributed: drained,
                });
            }
            return;
        }

        if !self.flush_scheduled.swap(true, Ordering::AcqRel) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let remaining = (QUERY_THROTTLE_MS - elapsed).clamp(1, QUERY_THROTTLE_MS);
                let delay_ms = u64::try_from(remaining).unwrap_or(100);
                let weak = Arc::downgrade(self);
                handle.spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    if let Some(this) = weak.upgrade() {
                        this.flush_pending_queries();
                    }
                });
            } else {
                self.flush_scheduled.store(false, Ordering::Release);
            }
        }
    }
}

pub(crate) async fn handle_ws(ws: WebSocketUpgrade, State(state): State<ApiState>) -> Response {
    ws.on_upgrade(move |socket| serve_ws(socket, state))
}

async fn serve_ws(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.broadcaster.subscribe();
    let mut shutdown = state.shutdown_tx.subscribe();

    loop {
        tokio::select! {
            recv = rx.recv() => match recv {
                Ok(event) => {
                    if let Ok(text) = serde_json::to_string(&event)
                        && socket.send(Message::Text(text.into())).await.is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Lagged(dropped)) => {
                    if let Ok(text) = serde_json::to_string(&UiEvent::ResyncNeeded { dropped })
                        && socket.send(Message::Text(text.into())).await.is_err()
                    {
                        break;
                    }
                }
                Err(RecvError::Closed) => break,
            },
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn throttled_query_ingested_flushes_trailing_count() {
        let broadcaster = Arc::new(UiBroadcaster::new());
        let mut rx = broadcaster.subscribe();
        let base_ms = Utc::now().timestamp_millis();

        broadcaster.record_query_ingested(Some("cap-1".to_owned()), base_ms);
        broadcaster.record_query_ingested(Some("cap-1".to_owned()), base_ms + 10);
        broadcaster.record_query_ingested(Some("cap-1".to_owned()), base_ms + 20);

        let first = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("first event")
            .expect("recv first");
        let UiEvent::QueryIngested {
            count_unattributed: first_count,
            ..
        } = first
        else {
            panic!("expected QueryIngested");
        };
        assert_eq!(first_count, 1);

        let trailing = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("trailing flush")
            .expect("recv trailing");
        let UiEvent::QueryIngested {
            count_unattributed: trailing_count,
            capture_id,
            ..
        } = trailing
        else {
            panic!("expected trailing QueryIngested");
        };
        assert_eq!(trailing_count, 2);
        assert_eq!(capture_id.as_deref(), Some("cap-1"));
    }
}
