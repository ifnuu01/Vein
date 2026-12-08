//! Bounded non-blocking PostgreSQL event channel, metrics, and `CancelRequest` routing table.

use crate::upstream::UpstreamEndpoint;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::warn;
use vein_core::event::{ConnectionStateEvent, EventSink, QueryEvent};
use vein_core::redact::redact_query_event;

/// Default capacity of the bounded PG event channel before dropping oldest events.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 1_024;

/// Maximum active `(process_id, secret_key)` entries tracked for `CancelRequest` routing.
pub const MAX_CANCEL_ENTRIES: usize = 16_384;

/// Controls whether `vein-pg` redacts [`QueryEvent`]s before calling [`EventSink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RedactionMode {
    /// Redact query events inside `vein-pg` before emitting (safe default for standalone use).
    #[default]
    RedactOnEmit,
    /// Delegate redaction to the downstream [`EventSink`] (e.g. `DaemonEventSink`).
    DelegatedToSink,
}

/// Lock-free runtime counters for the PostgreSQL wire proxy.
#[derive(Debug, Default)]
pub struct PgProxyMetrics {
    connections_accepted: AtomicU64,
    queries_recorded: AtomicU64,
    connection_states_recorded: AtomicU64,
    dropped_events: AtomicU64,
    sink_errors: AtomicU64,
    cancel_requests_routed: AtomicU64,
    scram_plus_rejections: AtomicU64,
    upstream_errors: AtomicU64,
}

/// Point-in-time snapshot of [`PgProxyMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PgProxyMetricsSnapshot {
    pub connections_accepted: u64,
    pub queries_recorded: u64,
    pub connection_states_recorded: u64,
    pub dropped_events: u64,
    pub sink_errors: u64,
    pub cancel_requests_routed: u64,
    pub scram_plus_rejections: u64,
    pub upstream_errors: u64,
}

impl PgProxyMetrics {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connections_accepted: AtomicU64::new(0),
            queries_recorded: AtomicU64::new(0),
            connection_states_recorded: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            sink_errors: AtomicU64::new(0),
            cancel_requests_routed: AtomicU64::new(0),
            scram_plus_rejections: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
        }
    }

    pub(super) fn inc_connections_accepted(&self) {
        self.connections_accepted.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_queries_recorded(&self) {
        self.queries_recorded.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_connection_states_recorded(&self) {
        self.connection_states_recorded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_dropped_events(&self) {
        self.dropped_events.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_sink_errors(&self) {
        self.sink_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_cancel_requests_routed(&self) {
        self.cancel_requests_routed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_scram_plus_rejections(&self) {
        self.scram_plus_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_upstream_errors(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> PgProxyMetricsSnapshot {
        PgProxyMetricsSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            queries_recorded: self.queries_recorded.load(Ordering::Relaxed),
            connection_states_recorded: self.connection_states_recorded.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            sink_errors: self.sink_errors.load(Ordering::Relaxed),
            cancel_requests_routed: self.cancel_requests_routed.load(Ordering::Relaxed),
            scram_plus_rejections: self.scram_plus_rejections.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
        }
    }
}

pub(super) enum PgEvent {
    Query(Box<QueryEvent>),
    ConnectionState(ConnectionStateEvent),
}

struct EventQueueState {
    events: VecDeque<PgEvent>,
    closed: bool,
}

struct SharedEventQueue {
    state: Mutex<EventQueueState>,
    notify: Notify,
    hard_capacity: usize,
    redaction_mode: RedactionMode,
    metrics: Arc<PgProxyMetrics>,
}

/// Cloneable, non-blocking producer handle for forwarding PG events to [`EventSink`].
#[derive(Clone)]
pub(super) struct PgEventSender {
    shared: Arc<SharedEventQueue>,
}

impl PgEventSender {
    pub(super) fn emit(&self, event: PgEvent) {
        let should_notify = {
            let Ok(mut guard) = self.shared.state.lock() else {
                return;
            };
            if guard.closed {
                return;
            }
            if guard.events.len() >= self.shared.hard_capacity {
                let _ = guard.events.pop_front();
                self.shared.metrics.inc_dropped_events();
            }
            guard.events.push_back(event);
            true
        };

        if should_notify {
            self.shared.notify.notify_one();
        }
    }

    pub(super) fn close(&self) {
        if let Ok(mut guard) = self.shared.state.lock() {
            guard.closed = true;
        }
        self.shared.notify.notify_waiters();
    }
}

pub(super) fn spawn_pg_event_channel(
    sink: Arc<dyn EventSink>,
    capacity: usize,
    redaction_mode: RedactionMode,
    metrics: Arc<PgProxyMetrics>,
) -> (PgEventSender, JoinHandle<()>) {
    let cap = capacity.max(1);
    let hard_cap = cap.saturating_mul(4).max(cap.saturating_add(64));

    let shared = Arc::new(SharedEventQueue {
        state: Mutex::new(EventQueueState {
            events: VecDeque::with_capacity(cap.min(1_024)),
            closed: false,
        }),
        notify: Notify::new(),
        hard_capacity: hard_cap,
        redaction_mode,
        metrics,
    });

    let sender = PgEventSender {
        shared: Arc::clone(&shared),
    };

    let worker = tokio::spawn(async move {
        loop {
            let notified = shared.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let next_event = {
                let Ok(mut guard) = shared.state.lock() else {
                    break;
                };
                match guard.events.pop_front() {
                    Some(ev) => Some(ev),
                    None if guard.closed => break,
                    None => None,
                }
            };

            if let Some(event) = next_event {
                dispatch_to_sink(&sink, shared.redaction_mode, &shared.metrics, event).await;
                continue;
            }

            notified.await;
        }
    });

    (sender, worker)
}

async fn dispatch_to_sink(
    sink: &Arc<dyn EventSink>,
    redaction_mode: RedactionMode,
    metrics: &Arc<PgProxyMetrics>,
    event: PgEvent,
) {
    match event {
        PgEvent::Query(query) => {
            let to_write = match redaction_mode {
                RedactionMode::RedactOnEmit => redact_query_event(*query).into_event(),
                RedactionMode::DelegatedToSink => *query,
            };
            if let Err(err) = sink.record_query(to_write).await {
                metrics.inc_sink_errors();
                warn!(error = %err, "failed to persist PostgreSQL query event to sink");
            } else {
                metrics.inc_queries_recorded();
            }
        }
        PgEvent::ConnectionState(state_ev) => {
            if let Err(err) = sink.record_connection_state(state_ev).await {
                metrics.inc_sink_errors();
                warn!(error = %err, "failed to persist PostgreSQL connection state event");
            } else {
                metrics.inc_connection_states_recorded();
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct CancelTarget {
    pub(super) endpoint: UpstreamEndpoint,
    pub(super) use_tls: bool,
}

#[derive(Default)]
struct CancelState {
    entries: HashMap<(i32, Vec<u8>), CancelTarget>,
    order: VecDeque<(i32, Vec<u8>)>,
}

/// Bounded map from `BackendKeyData` `(process_id, secret_key)` to upstream target.
#[derive(Default)]
pub(super) struct CancelRegistry {
    state: Mutex<CancelState>,
}

impl CancelRegistry {
    pub(super) fn insert(&self, process_id: i32, secret_key: Vec<u8>, target: CancelTarget) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let key = (process_id, secret_key);
        if let Some(slot) = guard.entries.get_mut(&key) {
            *slot = target;
            return;
        }
        if guard.entries.len() >= MAX_CANCEL_ENTRIES
            && let Some(oldest) = guard.order.pop_front()
        {
            guard.entries.remove(&oldest);
        }
        guard.order.push_back(key.clone());
        guard.entries.insert(key, target);
    }

    pub(super) fn lookup(&self, process_id: i32, secret_key: &[u8]) -> Option<CancelTarget> {
        let Ok(guard) = self.state.lock() else {
            return None;
        };
        guard
            .entries
            .iter()
            .find(|((pid, key), _)| *pid == process_id && key.as_slice() == secret_key)
            .map(|(_, target)| target.clone())
    }

    pub(super) fn remove(&self, process_id: i32, secret_key: &[u8]) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let target_key = (process_id, secret_key.to_vec());
        if guard.entries.remove(&target_key).is_some() {
            guard.order.retain(|k| k != &target_key);
        }
    }
}
