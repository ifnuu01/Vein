//! `open-redirect-unvalidated` (High, CWE-601): 30x redirect to an external host driven by query redirect param.

use super::RequestRule;
use super::common::{FindingInput, build_finding, header_value};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "open-redirect-unvalidated";

const REDIRECT_PARAM_KEYS: [&str; 13] = [
    "next",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "return_to",
    "returnurl",
    "continue",
    "url",
    "goto",
    "callback",
    "dest",
    "destination",
];

/// Detects unvalidated external HTTP `Location` redirects triggered from redirect query parameters.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenRedirectUnvalidatedRule;

impl RequestRule for OpenRedirectUnvalidatedRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        if !(301..=308).contains(&http.status) {
            return Vec::new();
        }
        let Some(query_str) = http.query_string.as_deref() else {
            return Vec::new();
        };
        let Some(location) = header_value(&http.response_headers, "location") else {
            return Vec::new();
        };
        let Some(param_key) = find_redirect_param(query_str) else {
            return Vec::new();
        };

        let request_host = header_value(&http.request_headers, "host").map(normalize_host_port);
        let Some(target_host) = extract_external_redirect_host(location, request_host.as_deref())
        else {
            return Vec::new();
        };

        vec![build_finding(FindingInput {
            capture_id: http.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: http.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Potential open redirect on `{}` via `?{param_key}=` -> external host `{target_host}`",
                http.normalized_route
            ),
            why: "Redirecting directly to an untrusted URL from query parameters allows phishing attacks under your trusted domain.".to_owned(),
            fix_direction: "Restrict redirects to relative `/` paths (not `//`) or validate target URLs against an explicit allowlisted origin.".to_owned(),
            evidence: json!({
                "request_id": http.id,
                "http_status": http.status,
                "redirect_param": param_key,
                "target_host": target_host,
                "request_host": request_host,
            }),
            first_seen_ts_ms: http.start_ts_ms,
            last_seen_ts_ms: http.end_ts_ms,
        })]
    }
}

fn find_redirect_param(query_str: &str) -> Option<String> {
    let trimmed = query_str.trim_start_matches('?');
    for pair in trimmed.split('&') {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k).trim();
        let lower = key.to_ascii_lowercase();
        if REDIRECT_PARAM_KEYS.contains(&lower.as_str()) {
            return Some(key.to_owned());
        }
    }
    None
}

fn normalize_host_port(host: &str) -> String {
    let lower = host.trim().to_ascii_lowercase();
    if let Some(bracketed) = lower.strip_prefix('[')
        && let Some((v6, _)) = bracketed.split_once(']')
    {
        return v6.to_owned();
    }
    lower
        .split_once(':')
        .map_or(lower.clone(), |(h, _)| h.to_owned())
}

fn extract_external_redirect_host(location: &str, request_host: Option<&str>) -> Option<String> {
    let trimmed = location.trim();
    let authority_and_rest = if let Some(rest) = trimmed.strip_prefix("//") {
        // `///path` is a triple-slash local path, not a protocol-relative host.
        if rest.starts_with('/') || rest.is_empty() {
            return None;
        }
        rest
    } else {
        strip_http_scheme_ignore_case(trimmed)?
    };

    let authority = authority_and_rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_part = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let target_host = normalize_host_port(host_part);
    if target_host.is_empty() {
        return None;
    }

    match request_host {
        Some(req_h) if !req_h.is_empty() => (target_host != req_h).then_some(target_host),
        _ => (!matches!(target_host.as_str(), "localhost" | "127.0.0.1")).then_some(target_host),
    }
}

fn strip_http_scheme_ignore_case(input: &str) -> Option<&str> {
    if input.len() >= 7 && input[..7].eq_ignore_ascii_case("http://") {
        return Some(&input[7..]);
    }
    if input.len() >= 8 && input[..8].eq_ignore_ascii_case("https://") {
        return Some(&input[8..]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_redirect(
        status: u16,
        query: Option<&str>,
        host: Option<&str>,
        location: &str,
    ) -> RequestView {
        let mut req_headers = Vec::new();
        if let Some(h) = host {
            req_headers.push(("Host".to_owned(), h.to_owned()));
        }
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: "/auth/callback".to_owned(),
                normalized_route: "/auth/callback".to_owned(),
                query_string: query.map(ToOwned::to_owned),
                status,
                start_ts_ms: 100,
                end_ts_ms: 110,
                duration_ms: 10,
                request_headers: req_headers,
                response_headers: vec![("Location".to_owned(), location.to_owned())],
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
    fn triggers_on_external_absolute_or_protocol_relative_redirect() {
        let external = mk_redirect(
            302,
            Some("next=https%3A%2F%2Fevil.test"),
            Some("app.local:3000"),
            "https://evil.test/phish",
        );
        let findings = OpenRedirectUnvalidatedRule.check(&external, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);

        let proto_rel = mk_redirect(
            307,
            Some("return_to=//evil.test"),
            Some("app.local"),
            "//evil.test/login",
        );
        assert_eq!(
            OpenRedirectUnvalidatedRule
                .check(&proto_rel, &VeinConfig::default())
                .len(),
            1
        );
    }

    #[test]
    fn ignores_relative_same_origin_and_non_redirect_responses() {
        let rel = mk_redirect(
            302,
            Some("next=/dashboard"),
            Some("app.local"),
            "/dashboard",
        );
        assert!(
            OpenRedirectUnvalidatedRule
                .check(&rel, &VeinConfig::default())
                .is_empty()
        );

        let same_host = mk_redirect(
            302,
            Some("next=https://app.local/home"),
            Some("app.local:3000"),
            "https://app.local:3000/home",
        );
        assert!(
            OpenRedirectUnvalidatedRule
                .check(&same_host, &VeinConfig::default())
                .is_empty()
        );

        let ok_200 = mk_redirect(
            200,
            Some("next=https://evil.test"),
            Some("app.local"),
            "https://evil.test",
        );
        assert!(
            OpenRedirectUnvalidatedRule
                .check(&ok_200, &VeinConfig::default())
                .is_empty()
        );
    }
}
