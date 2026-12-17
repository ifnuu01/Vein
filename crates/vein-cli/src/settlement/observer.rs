//! Settlement observer that evaluates [`RuleEngine`] rules, persists deduplicated findings,
//! and emits live WebSocket events (`finding_detected`, `request_settled` with monotonic `revision`).

use super::SettlementObserver;
use crate::ui_server::{UiBroadcaster, UiEvent};
use chrono::Utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use tracing::{debug, warn};
use vein_core::config::VeinConfig;
use vein_core::event::{Attribution, Finding, RedisEvent, RuleClass};
use vein_core::rules::RuleEngine;
use vein_core::view::{RequestView, WindowView};
use vein_store::{AttributionMix, Store};

/// Bounded capacity for seen finding source keys so 2 s lookback re-scans never double-count.
const MAX_SEEN_FINDING_SOURCES: usize = 16_384;
/// Bounded capacity for per-request settlement revision tracking.
const MAX_TRACKED_REQUEST_REVISIONS: usize = 16_384;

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

struct RequestRevisionTracker {
    capacity: usize,
    revisions: HashMap<String, u32>,
    order: VecDeque<String>,
}

impl RequestRevisionTracker {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            revisions: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn next_revision(&mut self, request_id: &str) -> u32 {
        if let Some(rev) = self.revisions.get_mut(request_id) {
            *rev = rev.saturating_add(1);
            return *rev;
        }
        if self.revisions.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.revisions.remove(&oldest);
        }
        self.order.push_back(request_id.to_owned());
        self.revisions.insert(request_id.to_owned(), 1);
        1
    }
}

/// [`SettlementObserver`] that runs [`RuleEngine`] against settled windows and persists
/// deduplicated findings into [`Store`].
pub struct RuleEngineObserver {
    store: Arc<dyn Store>,
    config: VeinConfig,
    engine: RuleEngine,
    seen: Mutex<SeenFindingSources>,
    revisions: Mutex<RequestRevisionTracker>,
    broadcaster: Option<Arc<UiBroadcaster>>,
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
            revisions: Mutex::new(RequestRevisionTracker::new(MAX_TRACKED_REQUEST_REVISIONS)),
            broadcaster: None,
        }
    }

    /// Creates a rule-evaluating observer that also broadcasts live WS events.
    #[must_use]
    pub fn with_broadcaster(
        store: Arc<dyn Store>,
        config: VeinConfig,
        broadcaster: Arc<UiBroadcaster>,
    ) -> Self {
        Self {
            store,
            config,
            engine: RuleEngine::new(),
            seen: Mutex::new(SeenFindingSources::new(MAX_SEEN_FINDING_SOURCES)),
            revisions: Mutex::new(RequestRevisionTracker::new(MAX_TRACKED_REQUEST_REVISIONS)),
            broadcaster: Some(broadcaster),
        }
    }

    fn emit_settled_events(
        &self,
        broadcaster: &UiBroadcaster,
        affected_requests: &[RequestView],
        window_findings: &[Finding],
        newly_detected: &[Finding],
    ) {
        let now_ms = Utc::now().timestamp_millis();

        for rv in affected_requests {
            let revision = {
                let Ok(mut tracker) = self.revisions.lock() else {
                    warn!("rule observer revision lock poisoned");
                    return;
                };
                tracker.next_revision(&rv.request.id)
            };

            let mut mix = AttributionMix::default();
            for q in &rv.queries {
                match q.attribution {
                    Attribution::Exact => mix.exact = mix.exact.saturating_add(1),
                    Attribution::Likely => mix.likely = mix.likely.saturating_add(1),
                    Attribution::Ambiguous => mix.ambiguous = mix.ambiguous.saturating_add(1),
                    Attribution::Background => {}
                }
            }

            let matched: Vec<&Finding> = window_findings
                .iter()
                .filter(|f| finding_matches_request(f, rv))
                .collect();
            let finding_ids: Vec<String> = matched.iter().map(|f| f.id.clone()).collect();
            let highest_severity: Option<RuleClass> = matched.iter().map(|f| f.class).min();

            broadcaster.emit(UiEvent::RequestSettled {
                ts_ms: now_ms,
                capture_id: rv.request.capture_id.clone(),
                request_id: rv.request.id.clone(),
                revision,
                query_count: rv.aggregates.query_count,
                db_total_ms: rv.aggregates.db_total_ms,
                attribution_mix: mix,
                findings_count: finding_ids.len(),
                highest_severity,
                finding_ids,
            });
        }

        for f in newly_detected {
            broadcaster.emit(UiEvent::FindingDetected {
                ts_ms: now_ms,
                capture_id: f.capture_id.clone(),
                finding_id: f.id.clone(),
                rule_id: f.rule_id.clone(),
                class: f.class,
                endpoint: f.endpoint(),
                route: f.route.clone(),
                sql_fingerprint: f.sql_fingerprint.clone(),
                summary: f.summary.clone(),
            });
        }
    }
}

impl SettlementObserver for RuleEngineObserver {
    fn on_settled(&self, window: &WindowView, affected_requests: &[RequestView]) -> u64 {
        let tracked = self.engine.evaluate_tracked(window, &self.config);
        let all_window_findings: Vec<Finding> = if tracked.is_empty() {
            Vec::new()
        } else {
            RuleEngine::deduplicate(tracked.iter().map(|t| t.finding.clone()).collect())
        };

        let mut persisted_count = 0_u64;
        let mut deduped_new = Vec::new();

        if !tracked.is_empty() {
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

            if !new_findings.is_empty() {
                let deduped = RuleEngine::deduplicate(new_findings);
                if let Err(err) = self.store.upsert_findings(&deduped) {
                    warn!(error = %err, "failed to persist settled findings");
                } else {
                    persisted_count = u64::try_from(deduped.len()).unwrap_or(u64::MAX);
                    debug!(
                        findings_upserted = persisted_count,
                        "persisted settled findings"
                    );
                    deduped_new = deduped;
                }
            }
        }

        if let Some(broadcaster) = &self.broadcaster {
            self.emit_settled_events(
                broadcaster,
                affected_requests,
                &all_window_findings,
                &deduped_new,
            );
        }

        persisted_count
    }

    fn on_settled_redis(&self, window: &WindowView, redis_events: &[RedisEvent]) -> u64 {
        let tracked = self
            .engine
            .evaluate_redis_tracked(window, redis_events, &self.config);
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
            warn!(error = %err, "failed to persist settled Redis findings");
            return 0;
        }

        let count = u64::try_from(deduped.len()).unwrap_or(u64::MAX);
        if let Some(broadcaster) = &self.broadcaster {
            let now_ms = Utc::now().timestamp_millis();
            for f in &deduped {
                broadcaster.emit(UiEvent::FindingDetected {
                    ts_ms: now_ms,
                    capture_id: f.capture_id.clone(),
                    finding_id: f.id.clone(),
                    rule_id: f.rule_id.clone(),
                    class: f.class,
                    endpoint: f.endpoint(),
                    route: f.route.clone(),
                    sql_fingerprint: f.sql_fingerprint.clone(),
                    summary: f.summary.clone(),
                });
            }
        }
        count
    }
}

fn finding_matches_request(finding: &Finding, rv: &RequestView) -> bool {
    if finding.capture_id != rv.request.capture_id {
        return false;
    }
    if finding.method != rv.request.method || finding.route != rv.request.normalized_route {
        return false;
    }
    if let Some(rid) = finding
        .evidence
        .get("request_id")
        .and_then(serde_json::Value::as_str)
    {
        return rid == rv.request.id;
    }
    if let Some(rids) = finding
        .evidence
        .get("request_ids")
        .and_then(serde_json::Value::as_array)
    {
        return rids
            .iter()
            .any(|v| v.as_str() == Some(rv.request.id.as_str()));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use vein_core::event::{HttpEvent, IngestMeta, TxState};
    use vein_core::view::RequestAggregates;
    use vein_store::SqliteStore;

    #[test]
    fn emits_clean_request_settled_and_increments_revision_on_resettle() {
        let store = Arc::new(SqliteStore::open_in_memory().unwrap());
        let broadcaster = Arc::new(UiBroadcaster::new());
        let mut rx = broadcaster.subscribe();
        let observer =
            RuleEngineObserver::with_broadcaster(store, VeinConfig::default(), broadcaster);

        let rv = RequestView {
            request: HttpEvent {
                id: "req-clean-1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: "/api/ok".to_owned(),
                normalized_route: "/api/ok".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 120,
                duration_ms: 20,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: Default::default(),
            aggregates: RequestAggregates {
                http_total_ms: 20,
                db_total_ms: 0,
                query_count: 0,
                rows_read: 0,
                rows_written: 0,
                final_tx_state: TxState::Idle,
            },
        };

        let window = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![rv.clone()],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: Default::default(),
            attribution_details: Default::default(),
        };

        assert_eq!(observer.on_settled(&window, std::slice::from_ref(&rv)), 0);
        assert_eq!(observer.on_settled(&window, std::slice::from_ref(&rv)), 0);

        match rx.try_recv().unwrap() {
            UiEvent::RequestSettled {
                request_id,
                revision,
                findings_count,
                ..
            } => {
                assert_eq!(request_id, "req-clean-1");
                assert_eq!(revision, 1);
                assert_eq!(findings_count, 0);
            }
            other => panic!("expected RequestSettled rev 1, got {other:?}"),
        }

        match rx.try_recv().unwrap() {
            UiEvent::RequestSettled { revision, .. } => assert_eq!(revision, 2),
            other => panic!("expected RequestSettled rev 2, got {other:?}"),
        }
    }
}
