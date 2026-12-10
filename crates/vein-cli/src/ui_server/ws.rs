//! Bounded WebSocket broadcaster (`GET /api/ws`) and [`UiEvent`] live contract.

use crate::daemon::ApiState;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use chrono::Utc;
use serde::Serialize;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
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

    /// Accumulates unattributed query ingest notifications, emitting at most once per 100 ms (10/s).
    pub fn record_query_ingested(&self, capture_id: Option<String>, now_ms: i64) {
        let count = self.pending_unattributed.fetch_add(1, Ordering::Relaxed) + 1;
        let last = self.last_query_emit_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) >= QUERY_THROTTLE_MS
            && self
                .last_query_emit_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let drained = self.pending_unattributed.swap(0, Ordering::Relaxed);
            self.emit(UiEvent::QueryIngested {
                ts_ms: now_ms.max(Utc::now().timestamp_millis()),
                capture_id,
                count_unattributed: drained.max(count),
            });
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
