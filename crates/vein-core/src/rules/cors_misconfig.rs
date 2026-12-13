//! `cors-wildcard-misconfig` (High): `Access-Control-Allow-Credentials: true` paired with `*` or reflected `Origin`.

use super::RequestRule;
use super::common::{FindingInput, build_finding, header_value};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "cors-wildcard-misconfig";

/// Detects dangerous CORS credential configurations (`Allow-Credentials: true` with wildcard `*`
/// or blind `Origin` reflection).
#[derive(Debug, Clone, Copy, Default)]
pub struct CorsMisconfigRule;

impl RequestRule for CorsMisconfigRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let allow_creds = header_value(
            &request.request.response_headers,
            "access-control-allow-credentials",
        );
        if !allow_creds.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            return Vec::new();
        }

        let Some(allow_origin) = header_value(
            &request.request.response_headers,
            "access-control-allow-origin",
        ) else {
            return Vec::new();
        };

        let req_origin = header_value(&request.request.request_headers, "origin");
        let is_wildcard = allow_origin == "*";
        let is_reflected = !is_wildcard
            && req_origin.is_some_and(|origin| origin.eq_ignore_ascii_case(allow_origin));

        if !is_wildcard && !is_reflected {
            return Vec::new();
        }

        let is_localhost_origin = is_localhost_url(allow_origin);
        let mode = if is_wildcard {
            "wildcard_with_credentials"
        } else {
            "reflected_origin_with_credentials"
        };

        let evidence = json!({
            "mode": mode,
            "allow_origin": allow_origin,
            "request_origin": req_origin,
            "allow_credentials": true,
            "is_localhost_origin": is_localhost_origin,
            "http_status": request.request.status,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: if is_wildcard {
                format!(
                    "CORS misconfiguration on `{}`: Allow-Credentials: true with Allow-Origin: *",
                    request.request.normalized_route
                )
            } else {
                format!(
                    "CORS misconfiguration on `{}`: Allow-Credentials: true reflects request Origin `{allow_origin}`",
                    request.request.normalized_route
                )
            },
            why: "Combining Access-Control-Allow-Credentials: true with wildcard or unvalidated Origin reflection allows arbitrary cross-origin sites to read authenticated responses.".to_owned(),
            fix_direction: "Validate the Origin header against an explicit static allowlist of trusted origins before setting Access-Control-Allow-Origin and Vary: Origin.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

fn is_localhost_url(origin: &str) -> bool {
    let lower = origin.to_ascii_lowercase();
    let host = lower
        .split_once("://")
        .map_or(lower.as_str(), |(_, rest)| rest)
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("");
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(req_headers: Vec<(&str, &str)>, resp_headers: Vec<(&str, &str)>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/me".to_owned(),
                normalized_route: "/api/me".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 120,
                duration_ms: 20,
                request_headers: req_headers
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                response_headers: resp_headers
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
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
    fn flags_wildcard_and_reflected_origin_with_credentials() {
        let cfg = VeinConfig::default();

        let wildcard = mk_req(
            vec![],
            vec![
                ("Access-Control-Allow-Credentials", "true"),
                ("Access-Control-Allow-Origin", "*"),
            ],
        );
        assert_eq!(CorsMisconfigRule.check(&wildcard, &cfg).len(), 1);

        let reflected = mk_req(
            vec![("Origin", "https://evil.example")],
            vec![
                ("access-control-allow-credentials", "TRUE"),
                ("access-control-allow-origin", "https://evil.example"),
            ],
        );
        assert_eq!(CorsMisconfigRule.check(&reflected, &cfg).len(), 1);
    }

    #[test]
    fn ignores_static_allowlisted_origin_or_missing_credentials() {
        let cfg = VeinConfig::default();

        let static_origin = mk_req(
            vec![("Origin", "https://evil.example")],
            vec![
                ("Access-Control-Allow-Credentials", "true"),
                ("Access-Control-Allow-Origin", "https://app.example.com"),
            ],
        );
        assert!(CorsMisconfigRule.check(&static_origin, &cfg).is_empty());

        let no_creds = mk_req(
            vec![("Origin", "https://evil.example")],
            vec![("Access-Control-Allow-Origin", "*")],
        );
        assert!(CorsMisconfigRule.check(&no_creds, &cfg).is_empty());
    }
}
