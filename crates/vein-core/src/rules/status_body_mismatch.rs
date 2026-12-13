//! `response-status-body-mismatch` (High): HTTP `200` returning top-level error keys (`error`, `errors`, `exception`, `stack`, `stacktrace`).

use super::RequestRule;
use super::common::{FindingInput, build_finding};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "response-status-body-mismatch";

const TOP_LEVEL_ERROR_KEYS: [&str; 5] = ["error", "errors", "exception", "stack", "stacktrace"];

/// Detects HTTP `200` responses whose root JSON object contains an exact error key
/// (`error`, `errors`, `exception`, `stack`, `stacktrace`).
#[derive(Debug, Clone, Copy, Default)]
pub struct StatusBodyMismatchRule;

impl RequestRule for StatusBodyMismatchRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        if request.request.status != 200 {
            return Vec::new();
        }

        let matched: Vec<&str> = request
            .request
            .response_meta
            .json_key_paths
            .iter()
            .filter(|path| is_exact_top_level_error_key(path))
            .map(String::as_str)
            .collect();
        if matched.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "http_status": request.request.status,
            "matched_top_level_keys": matched,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "HTTP 200 response on `{}` contains top-level error key(s): {}",
                request.request.normalized_route,
                matched.join(", ")
            ),
            why: "Returning error payloads with HTTP 200 masks failures from HTTP clients, monitors, caches, and retry logic.".to_owned(),
            fix_direction: "Return an appropriate 4xx or 5xx HTTP status code whenever the response indicates an error or exception.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

fn is_exact_top_level_error_key(path: &str) -> bool {
    if path.contains('.') {
        return false;
    }
    let root = path.trim_end_matches("[]").to_ascii_lowercase();
    TOP_LEVEL_ERROR_KEYS.contains(&root.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, keys: Vec<&str>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/checkout".to_owned(),
                normalized_route: "/api/checkout".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 140,
                duration_ms: 40,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta {
                    json_key_paths: keys.into_iter().map(ToOwned::to_owned).collect(),
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_exact_top_level_error_keys_on_200() {
        let cfg = VeinConfig::default();

        let tp = mk_req(200, vec!["error"]);
        assert_eq!(StatusBodyMismatchRule.check(&tp, &cfg).len(), 1);

        let tp_arr = mk_req(200, vec!["errors[]"]);
        assert_eq!(StatusBodyMismatchRule.check(&tp_arr, &cfg).len(), 1);
    }

    #[test]
    fn avoids_substrings_nested_keys_and_non_200_statuses() {
        let cfg = VeinConfig::default();

        let anti_fp = mk_req(
            200,
            vec!["error_count", "has_error", "meta.error", "items[].errors"],
        );
        assert!(StatusBodyMismatchRule.check(&anti_fp, &cfg).is_empty());

        let status_500 = mk_req(500, vec!["error", "stacktrace"]);
        assert!(StatusBodyMismatchRule.check(&status_500, &cfg).is_empty());
    }
}
