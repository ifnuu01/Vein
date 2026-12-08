//! `app-overhead` (Performance): slow HTTP response with small `db_total_ms` ("cold start / app compute, not DB").

use super::RequestRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "app-overhead";

/// Minimum non-DB application time (ms) before flagging `app-overhead`.
pub const APP_OVERHEAD_MIN_MS: u64 = 200;

/// Detects slow HTTP requests whose latency comes from cold start or app compute rather than DB time.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppOverheadRule;

impl AppOverheadRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let http_ms = request.aggregates.http_total_ms;
        let db_ms = request.aggregates.db_total_ms;
        let app_ms = http_ms.saturating_sub(db_ms);

        // Slow HTTP where non-DB compute/cold-start dominates (> 200 ms and DB < 25% of HTTP time).
        if http_ms <= APP_OVERHEAD_MIN_MS
            || app_ms <= APP_OVERHEAD_MIN_MS
            || db_ms.saturating_mul(4) >= http_ms
        {
            return None;
        }

        let evidence = json!({
            "http_total_ms": http_ms,
            "db_total_ms": db_ms,
            "app_compute_ms": app_ms,
            "query_count": request.aggregates.query_count,
            "diagnosis": "cold start / app compute, not DB",
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "App overhead on `{}` ({http_ms} ms total, {db_ms} ms DB): cold start / app compute, not DB",
                request.request.normalized_route
            ),
            why: "HTTP latency was high while database time remained small, pointing to cold start, serialization, or app compute rather than DB.".to_owned(),
            fix_direction: "Profile handler CPU work, external HTTP calls, or serverless cold-start initialization.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:r:{}", request.request.id),
            finding,
        })
    }
}

impl RequestRule for AppOverheadRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_request(request, config)
            .map(|t| t.finding)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_rv(http_ms: u64, db_ms: u64) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/dashboard".to_owned(),
                normalized_route: "/api/dashboard".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 100 + i64::try_from(http_ms).unwrap_or(0),
                duration_ms: http_ms,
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
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates {
                http_total_ms: http_ms,
                db_total_ms: db_ms,
                query_count: 1,
                ..RequestAggregates::default()
            },
        }
    }

    #[test]
    fn flags_slow_http_with_small_db_time_and_skips_db_bound_requests() {
        let cfg = VeinConfig::default();

        let cold_start = mk_rv(800, 12);
        let findings = AppOverheadRule.check(&cold_start, &cfg);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].summary.contains("cold start / app compute"));

        let db_bound = mk_rv(350, 300);
        assert!(AppOverheadRule.check(&db_bound, &cfg).is_empty());

        let fast = mk_rv(50, 5);
        assert!(AppOverheadRule.check(&fast, &cfg).is_empty());
    }
}
