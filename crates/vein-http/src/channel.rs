//! Bounded, non-blocking HTTP event channel that drops oldest body previews
//! under backpressure so live proxy traffic is never stalled by slow sinks.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use vein_core::event::{EventSink, HttpEvent};

/// Default soft capacity (maximum events kept with full body previews in flight).
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 1_024;

/// Lock-free runtime counters for the HTTP reverse proxy.
#[derive(Debug, Default)]
pub struct ProxyMetrics {
    noise_filtered: AtomicU64,
    dropped_previews: AtomicU64,
    dropped_events: AtomicU64,
    sink_errors: AtomicU64,
}

/// Point-in-time snapshot of [`ProxyMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyMetricsSnapshot {
    pub noise_filtered: u64,
    pub dropped_previews: u64,
    pub dropped_events: u64,
    pub sink_errors: u64,
}

impl ProxyMetrics {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            noise_filtered: AtomicU64::new(0),
            dropped_previews: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            sink_errors: AtomicU64::new(0),
        }
    }

    pub fn inc_noise_filtered(&self) {
        self.noise_filtered.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dropped_previews(&self) {
        self.dropped_previews.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dropped_events(&self) {
        self.dropped_events.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sink_errors(&self) {
        self.sink_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> ProxyMetricsSnapshot {
        ProxyMetricsSnapshot {
            noise_filtered: self.noise_filtered.load(Ordering::Relaxed),
            dropped_previews: self.dropped_previews.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            sink_errors: self.sink_errors.load(Ordering::Relaxed),
        }
    }
}

struct QueueState {
    events: VecDeque<HttpEvent>,
    closed: bool,
}

struct SharedQueue {
    state: Mutex<QueueState>,
    notify: Notify,
    preview_capacity: usize,
    hard_capacity: usize,
    metrics: Arc<ProxyMetrics>,
}

/// Cloneable, non-blocking producer handle for emitting [`HttpEvent`]s to the background sink task.
#[derive(Clone)]
pub struct EventChannelSender {
    shared: Arc<SharedQueue>,
}

impl EventChannelSender {
    /// Enqueues an [`HttpEvent`] without ever blocking or awaiting.
    ///
    /// When the queue reaches `preview_capacity`, the oldest queued event's
    /// `request_body` and `response_body` previews are dropped to shed memory while
    /// keeping route, timing, status, and [`vein_core::event::IngestMeta`].
    /// If the queue reaches `hard_capacity`, the oldest event is evicted so memory
    /// stays strictly bounded even if the sink stalls indefinitely.
    pub fn emit(&self, event: HttpEvent) {
        let should_notify = {
            let Ok(mut guard) = self.shared.state.lock() else {
                return;
            };
            if guard.closed {
                return;
            }

            if guard.events.len() >= self.shared.preview_capacity {
                if let Some(oldest_with_preview) = guard
                    .events
                    .iter_mut()
                    .find(|ev| ev.request_body.is_some() || ev.response_body.is_some())
                {
                    oldest_with_preview.request_body = None;
                    oldest_with_preview.response_body = None;
                    self.shared.metrics.inc_dropped_previews();
                }

                if guard.events.len() >= self.shared.hard_capacity {
                    let _ = guard.events.pop_front();
                    self.shared.metrics.inc_dropped_events();
                }
            }

            guard.events.push_back(event);
            true
        };

        if should_notify {
            self.shared.notify.notify_one();
        }
    }

    /// Marks the channel closed so the background consumer drains remaining events and exits.
    pub fn close(&self) {
        if let Ok(mut guard) = self.shared.state.lock() {
            guard.closed = true;
        }
        self.shared.notify.notify_waiters();
    }
}

/// Spawns a bounded event channel whose background worker forwards events to `sink`.
///
/// The worker never holds any lock across `.await`.
#[must_use]
pub fn spawn_event_channel(
    sink: Arc<dyn EventSink>,
    preview_capacity: usize,
    metrics: Arc<ProxyMetrics>,
) -> (EventChannelSender, JoinHandle<()>) {
    let preview_cap = preview_capacity.max(1);
    let hard_cap = preview_cap
        .saturating_mul(4)
        .max(preview_cap.saturating_add(64));

    let shared = Arc::new(SharedQueue {
        state: Mutex::new(QueueState {
            events: VecDeque::with_capacity(preview_cap.min(1_024)),
            closed: false,
        }),
        notify: Notify::new(),
        preview_capacity: preview_cap,
        hard_capacity: hard_cap,
        metrics,
    });

    let sender = EventChannelSender {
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
                if let Err(err) = sink.record_http(event).await {
                    shared.metrics.inc_sink_errors();
                    tracing::warn!(error = %err, "failed to persist HTTP event to sink");
                }
                continue;
            }

            notified.await;
        }
    });

    (sender, worker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tokio::sync::Notify as AsyncNotify;
    use vein_core::event::{ConnectionStateEvent, IngestMeta, QueryEvent, SinkError};

    struct GatedSink {
        gate: Arc<AsyncNotify>,
        events: Mutex<Vec<HttpEvent>>,
    }

    #[async_trait]
    impl EventSink for GatedSink {
        async fn record_http(&self, event: HttpEvent) -> Result<(), SinkError> {
            self.gate.notified().await;
            self.events.lock().unwrap().push(event);
            Ok(())
        }

        async fn record_query(&self, _event: QueryEvent) -> Result<(), SinkError> {
            Ok(())
        }

        async fn record_connection_state(
            &self,
            _event: ConnectionStateEvent,
        ) -> Result<(), SinkError> {
            Ok(())
        }
    }

    fn dummy_event(id: &str) -> HttpEvent {
        HttpEvent {
            id: id.to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: "/api/test".to_owned(),
            normalized_route: "/api/test".to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: 1000,
            end_ts_ms: 1001,
            duration_ms: 1,
            request_headers: vec![],
            response_headers: vec![],
            request_body: Some(format!(r#"{{"req":"{id}"}}"#)),
            response_body: Some(format!(r#"{{"resp":"{id}"}}"#)),
            request_meta: IngestMeta {
                body_bytes: 16,
                ..IngestMeta::default()
            },
            response_meta: IngestMeta {
                body_bytes: 17,
                ..IngestMeta::default()
            },
            traceparent: None,
        }
    }

    #[tokio::test]
    async fn full_channel_drops_oldest_body_previews_without_blocking() {
        let gate = Arc::new(AsyncNotify::new());
        let sink = Arc::new(GatedSink {
            gate: Arc::clone(&gate),
            events: Mutex::new(Vec::new()),
        });
        let metrics = Arc::new(ProxyMetrics::new());

        // Preview capacity = 2. Emit 4 events while the worker is blocked on event 1.
        let (tx, worker) = spawn_event_channel(
            Arc::clone(&sink) as Arc<dyn EventSink>,
            2,
            Arc::clone(&metrics),
        );

        tx.emit(dummy_event("ev-1"));
        // Let worker pop ev-1 and block on gate.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        // Now ev-2, ev-3 fill preview_capacity=2; ev-4 forces ev-2's body previews to drop.
        tx.emit(dummy_event("ev-2"));
        tx.emit(dummy_event("ev-3"));
        tx.emit(dummy_event("ev-4"));
        tx.close();

        assert_eq!(metrics.snapshot().dropped_previews, 1);
        assert_eq!(metrics.snapshot().dropped_events, 0);

        // Release all 4 events through the gated sink.
        for _ in 0..4 {
            gate.notify_one();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        worker.await.unwrap();

        let recorded = sink.events.lock().unwrap();
        assert_eq!(recorded.len(), 4);
        assert!(recorded[0].request_body.is_some());
        // ev-2 had its previews dropped while keeping metadata intact.
        assert_eq!(recorded[1].id, "ev-2");
        assert!(recorded[1].request_body.is_none());
        assert!(recorded[1].response_body.is_none());
        assert_eq!(recorded[1].response_meta.body_bytes, 17);
        // Newer events kept their previews.
        assert!(recorded[2].response_body.is_some());
        assert!(recorded[3].response_body.is_some());
    }
}
