//! `oversized-request-body` (Performance): `request_meta.body_bytes > 1_048_576` (1 MB) with HTTP 2xx.

use super::RequestRule;
use super::common::{FindingInput, build_finding, is_2xx};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "oversized-request-body";
pub const MAX_REQUEST_BODY_BYTES: u64 = 1_048_576;

/// Detects `2xx` HTTP requests carrying request bodies larger than 1 MB (`1_048_576` bytes).
#[derive(Debug, Clone, Copy, Default)]
pub struct OversizedBodyRule;

impl RequestRule for OversizedBodyRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let body_bytes = request.request.request_meta.body_bytes;
        if body_bytes <= MAX_REQUEST_BODY_BYTES || !is_2xx(request.request.status) {
            return Vec::new();
        }

        let evidence = json!({
            "body_bytes": body_bytes,
            "threshold_bytes": MAX_REQUEST_BODY_BYTES,
            "http_status": request.request.status,
            "method": request.request.method,
            "scan_truncated": request.request.request_meta.scan_truncated,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Oversized request body on `{} {}`: {} bytes (> 1 MB)",
                request.request.method, request.request.normalized_route, body_bytes
            ),
            why: "Accepting > 1 MB request bodies without limits increases JSON parsing memory pressure, event-loop stalls, and DoS exposure.".to_owned(),
            fix_direction: "Enforce explicit per-route body size limits and offload large file/import uploads to pre-signed object storage.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, body_bytes: u64) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/import".to_owned(),
                normalized_route: "/api/import".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 200,
                duration_ms: 100,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta {
                    body_bytes,
                    ..IngestMeta::default()
                },
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_body_over_one_mb_on_2xx() {
        let cfg = VeinConfig::default();
        assert_eq!(
            OversizedBodyRule.check(&mk_req(200, 1_048_577), &cfg).len(),
            1
        );
    }

    #[test]
    fn ignores_exact_1mb_zero_bytes_and_413() {
        let cfg = VeinConfig::default();
        assert!(
            OversizedBodyRule
                .check(&mk_req(200, 1_048_576), &cfg)
                .is_empty()
        );
        assert!(OversizedBodyRule.check(&mk_req(200, 0), &cfg).is_empty());
        assert!(
            OversizedBodyRule
                .check(&mk_req(413, 2_000_000), &cfg)
                .is_empty()
        );
    }
}
