//! Settlement observer that evaluates [`RuleEngine`] rules and persists deduplicated findings.

use super::SettlementObserver;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use tracing::{debug, warn};
use vein_core::config::VeinConfig;
use vein_core::rules::RuleEngine;
use vein_core::view::{RequestView, WindowView};
use vein_store::Store;

/// Bounded capacity for seen finding source keys so 2 s lookback re-scans never double-count.
const MAX_SEEN_FINDING_SOURCES: usize = 16_384;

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

/// [`SettlementObserver`] that runs [`RuleEngine`] against settled windows and persists
/// deduplicated findings into [`Store`].
pub struct RuleEngineObserver {
    store: Arc<dyn Store>,
    config: VeinConfig,
    engine: RuleEngine,
    seen: Mutex<SeenFindingSources>,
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
        }
    }
}

impl SettlementObserver for RuleEngineObserver {
    fn on_settled(&self, window: &WindowView, _affected_requests: &[RequestView]) -> u64 {
        let tracked = self.engine.evaluate_tracked(window, &self.config);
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
            warn!(error = %err, "failed to persist settled findings");
            return 0;
        }

        let count = u64::try_from(deduped.len()).unwrap_or(u64::MAX);
        debug!(findings_upserted = count, "persisted settled findings");
        count
    }
}
