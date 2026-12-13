//! `sync-heavy-webhook-handler` (High): `/webhook*` or `/hooks/*` routes running >= 5 queries or >= 500 ms synchronously.

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, build_finding, is_tx_control_sql, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "sync-heavy-webhook-handler";
pub const MIN_WEBHOOK_QUERIES: usize = 5;
pub const MIN_WEBHOOK_DURATION_MS: u64 = 500;

/// Detects synchronous webhook handlers executing >= 5 non-tx-control queries or taking >= 500 ms.
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncWebhookRule;

impl RequestRule for SyncWebhookRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        if !is_webhook_route(&request.request.normalized_route, &request.request.path) {
            return Vec::new();
        }

        let query_count = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| is_tx_control_sql(&q.sql_normalized) == TxControlKind::None)
            .count();
        let duration_ms = request.request.duration_ms;

        if query_count < MIN_WEBHOOK_QUERIES && duration_ms < MIN_WEBHOOK_DURATION_MS {
            return Vec::new();
        }

        let evidence = json!({
            "query_count": query_count,
            "query_threshold": MIN_WEBHOOK_QUERIES,
            "duration_ms": duration_ms,
            "duration_threshold_ms": MIN_WEBHOOK_DURATION_MS,
            "http_status": request.request.status,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Synchronous heavy webhook handler `{}` ({query_count} queries, {duration_ms} ms)",
                request.request.normalized_route
            ),
            why: "Doing heavy synchronous DB work or slow processing inside a webhook receiver causes upstream provider timeouts and duplicate webhook deliveries.".to_owned(),
            fix_direction: "Verify signature, enqueue the payload into a background job/outbox table, and immediately return 200/202 Accepted.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

fn is_webhook_route(normalized_route: &str, raw_path: &str) -> bool {
    [normalized_route, raw_path].iter().any(|p| {
        let clean = p.split(['?', '#']).next().unwrap_or("");
        clean.split('/').filter(|s| !s.is_empty()).any(|seg| {
            let lower = seg.to_ascii_lowercase();
            lower.starts_with("webhook") || lower == "hooks"
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_q(id: &str) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "SELECT 1".to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 105,
            end_ts_ms: 110,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_req(path: &str, duration_ms: u64, queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: path.to_owned(),
                normalized_route: path.to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 100 + i64::try_from(duration_ms).unwrap_or(0),
                duration_ms,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_heavy_webhooks_by_query_count_or_duration() {
        let cfg = VeinConfig::default();

        let tp_queries = mk_req(
            "/api/webhooks/stripe",
            120,
            (0..5).map(|i| mk_q(&format!("q{i}"))).collect(),
        );
        assert_eq!(SyncWebhookRule.check(&tp_queries, &cfg).len(), 1);

        let tp_slow = mk_req("/hooks/github", 520, vec![mk_q("q1")]);
        assert_eq!(SyncWebhookRule.check(&tp_slow, &cfg).len(), 1);
    }

    #[test]
    fn ignores_fast_webhooks_and_non_webhook_routes() {
        let cfg = VeinConfig::default();

        let fast_webhook = mk_req("/webhooks/stripe", 25, vec![mk_q("q1")]);
        assert!(SyncWebhookRule.check(&fast_webhook, &cfg).is_empty());

        let non_webhook = mk_req(
            "/api/orders",
            600,
            (0..6).map(|i| mk_q(&format!("q{i}"))).collect(),
        );
        assert!(SyncWebhookRule.check(&non_webhook, &cfg).is_empty());
    }
}
