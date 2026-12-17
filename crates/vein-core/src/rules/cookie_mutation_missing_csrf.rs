//! `cookie-mutation-missing-csrf` (High, CWE-352): cookie-authenticated mutation vulnerable to CSRF.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, has_any_route_segment, has_non_empty_header, header_value, is_2xx,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "cookie-mutation-missing-csrf";

const PUBLIC_AUTH_OR_WEBHOOK_SEGMENTS: [&str; 12] = [
    "login", "signin", "signup", "register", "logout", "signout", "webhook", "webhooks", "stripe",
    "oauth", "callback", "refresh",
];

const BEARER_AUTH_HEADERS: [&str; 2] = ["authorization", "x-api-key"];

const CSRF_TOKEN_HEADERS: [&str; 5] = [
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "x-requested-with",
    "next-action",
];

/// Detects state-changing HTTP routes authenticated purely via Cookie that accept simple/cross-site requests without CSRF tokens.
#[derive(Debug, Clone, Copy, Default)]
pub struct CookieMutationMissingCsrfRule;

impl RequestRule for CookieMutationMissingCsrfRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        let method = http.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") || !is_2xx(http.status) {
            return Vec::new();
        }
        if has_any_route_segment(
            &http.normalized_route,
            &http.path,
            &PUBLIC_AUTH_OR_WEBHOOK_SEGMENTS,
        ) {
            return Vec::new();
        }
        if !has_non_empty_header(&http.request_headers, "cookie") {
            return Vec::new();
        }
        if BEARER_AUTH_HEADERS
            .iter()
            .any(|h| has_non_empty_header(&http.request_headers, h))
        {
            return Vec::new();
        }
        if CSRF_TOKEN_HEADERS
            .iter()
            .any(|h| has_non_empty_header(&http.request_headers, h))
        {
            return Vec::new();
        }

        let content_type = header_value(&http.request_headers, "content-type").map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase()
        });
        let is_simple_content_type = matches!(
            content_type.as_deref(),
            None | Some("")
                | Some("application/x-www-form-urlencoded")
                | Some("multipart/form-data")
                | Some("text/plain")
        );
        let sec_fetch_site =
            header_value(&http.request_headers, "sec-fetch-site").map(str::to_ascii_lowercase);
        let is_cross_site = sec_fetch_site.as_deref() == Some("cross-site");

        if !is_simple_content_type && !is_cross_site {
            return Vec::new();
        }

        vec![build_finding(FindingInput {
            capture_id: http.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: http.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Cookie-authenticated `{method} {}` lacks anti-CSRF protection",
                http.normalized_route
            ),
            why: "Cookie-authenticated mutations accepting simple form/plain requests or cross-site fetches without an anti-CSRF header token are vulnerable to Cross-Site Request Forgery.".to_owned(),
            fix_direction: "Require an `X-CSRF-Token` header verified against the session, enforce `SameSite=Lax`/`Strict` cookies, and reject unexpected `Sec-Fetch-Site: cross-site` mutations.".to_owned(),
            evidence: json!({
                "request_id": http.id,
                "method": method,
                "content_type": content_type,
                "sec_fetch_site": sec_fetch_site,
                "http_status": http.status,
            }),
            first_seen_ts_ms: http.start_ts_ms,
            last_seen_ts_ms: http.end_ts_ms,
        })]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_mut(path: &str, headers: Vec<(&str, &str)>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "POST".to_owned(),
                path: path.to_owned(),
                normalized_route: path.to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 120,
                duration_ms: 20,
                request_headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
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
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn triggers_on_cookie_form_post_and_cross_site_fetch() {
        let form = mk_mut(
            "/api/profile",
            vec![
                ("Cookie", "sid=redacted"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
        );
        let findings = CookieMutationMissingCsrfRule.check(&form, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);

        let cross_site = mk_mut(
            "/api/transfer",
            vec![
                ("Cookie", "sid=redacted"),
                ("Content-Type", "application/json"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
        );
        assert_eq!(
            CookieMutationMissingCsrfRule
                .check(&cross_site, &VeinConfig::default())
                .len(),
            1
        );
    }

    #[test]
    fn allows_csrf_header_bearer_same_origin_json_and_auth_routes() {
        let with_csrf = mk_mut(
            "/api/profile",
            vec![
                ("Cookie", "sid=redacted"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("X-CSRF-Token", "tok-123"),
            ],
        );
        assert!(
            CookieMutationMissingCsrfRule
                .check(&with_csrf, &VeinConfig::default())
                .is_empty()
        );

        let with_bearer = mk_mut(
            "/api/profile",
            vec![
                ("Cookie", "sid=redacted"),
                ("Authorization", "Bearer abc"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
        );
        assert!(
            CookieMutationMissingCsrfRule
                .check(&with_bearer, &VeinConfig::default())
                .is_empty()
        );

        let same_origin_json = mk_mut(
            "/api/profile",
            vec![
                ("Cookie", "sid=redacted"),
                ("Content-Type", "application/json"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
        );
        assert!(
            CookieMutationMissingCsrfRule
                .check(&same_origin_json, &VeinConfig::default())
                .is_empty()
        );

        let login = mk_mut(
            "/api/login",
            vec![
                ("Cookie", "anon=1"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
        );
        assert!(
            CookieMutationMissingCsrfRule
                .check(&login, &VeinConfig::default())
                .is_empty()
        );
    }
}
