//! HTTP security & rate-limit header rules (`missing-rate-limit-auth`,
//! `missing-cache-control-sensitive`, `missing-security-headers`).

use super::RequestRule;
use super::common::{FindingInput, TrackedFinding, build_finding, is_2xx};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, HttpEvent, RuleClass};
use crate::view::RequestView;
use serde_json::{Value, json};

pub const MISSING_RATE_LIMIT_AUTH_RULE_ID: &str = "missing-rate-limit-auth";
pub const MISSING_CACHE_CONTROL_RULE_ID: &str = "missing-cache-control-sensitive";
pub const MISSING_SECURITY_HEADERS_RULE_ID: &str = "missing-security-headers";

const AUTH_SEGMENTS: [&str; 7] = [
    "login",
    "signin",
    "auth",
    "otp",
    "token",
    "reset-password",
    "forgot-password",
];
const HEALTH_SEGMENTS: [&str; 6] = ["health", "healthz", "ready", "live", "metrics", "ping"];

/// Detects sensitive auth routes lacking `RateLimit-*`, `X-RateLimit-*`, or `Retry-After` headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct MissingRateLimitAuthRule;

/// Detects `200` responses for authenticated/redacted responses lacking `Cache-Control: no-store`/`private`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MissingCacheControlSensitiveRule;

/// Detects `2xx` API responses lacking `X-Content-Type-Options: nosniff`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MissingSecurityHeadersRule;

impl MissingRateLimitAuthRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let http = &request.request;
        if http.method.eq_ignore_ascii_case("OPTIONS")
            || http.status == 404
            || !path_has_segment(&http.normalized_route, &http.path, &AUTH_SEGMENTS)
            || has_rate_limit_header(&http.response_headers)
        {
            return None;
        }
        Some(build_header_finding(
            http,
            MISSING_RATE_LIMIT_AUTH_RULE_ID,
            format!(
                "Missing rate-limit headers on auth route `{}` (HTTP {})",
                http.normalized_route, http.status
            ),
            "Authentication and token endpoints without rate-limiting expose credentials and OTPs to brute-force attacks (OWASP API4/API6).",
            "Apply rate-limiting middleware on auth endpoints and emit `RateLimit-*` / `X-RateLimit-*` headers.",
            json!({ "method": http.method, "http_status": http.status, "path": http.path, "has_rate_limit_header": false }),
        ))
    }
}

impl MissingCacheControlSensitiveRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let http = &request.request;
        if http.status != 200
            || http.response_headers.is_empty()
            || path_has_segment(&http.normalized_route, &http.path, &HEALTH_SEGMENTS)
        {
            return None;
        }
        let has_auth = has_non_empty_header(&http.request_headers, "authorization");
        let hits = http.response_meta.redaction_report.len();
        if (!has_auth && hits == 0) || has_sensitive_cache_control(&http.response_headers) {
            return None;
        }
        Some(build_header_finding(
            http,
            MISSING_CACHE_CONTROL_RULE_ID,
            format!(
                "Missing `Cache-Control: no-store`/`private` on sensitive 200 response `{}`",
                http.normalized_route
            ),
            "Sensitive or authenticated responses without `Cache-Control: no-store` or `private` can be cached by shared proxies or browsers (OWASP A02:2025).",
            "Set `Cache-Control: no-store` (or `private, no-cache`) on authenticated and sensitive API responses.",
            json!({ "http_status": http.status, "has_authorization_header": has_auth, "response_redaction_hits": hits, "has_no_store_or_private": false }),
        ))
    }
}

impl MissingSecurityHeadersRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let http = &request.request;
        if !is_2xx(http.status)
            || http.response_headers.is_empty()
            || path_has_segment(&http.normalized_route, &http.path, &HEALTH_SEGMENTS)
            || has_nosniff_header(&http.response_headers)
        {
            return None;
        }
        Some(build_header_finding(
            http,
            MISSING_SECURITY_HEADERS_RULE_ID,
            format!(
                "Missing `X-Content-Type-Options: nosniff` on `{}` (HTTP {})",
                http.normalized_route, http.status
            ),
            "Responses without `X-Content-Type-Options: nosniff` allow browsers to MIME-sniff content types (OWASP A02:2025).",
            "Set `X-Content-Type-Options: nosniff` on all API and application responses.",
            json!({ "http_status": http.status, "missing_header": "x-content-type-options", "expected": "nosniff" }),
        ))
    }
}

fn build_header_finding(
    http: &HttpEvent,
    rule_id: &'static str,
    summary: String,
    why: &str,
    fix_direction: &str,
    evidence: Value,
) -> TrackedFinding {
    let finding = build_finding(FindingInput {
        capture_id: http.capture_id.clone(),
        rule_id,
        class: RuleClass::High,
        route: http.normalized_route.clone(),
        sql_fingerprint: String::new(),
        attribution: Some(Attribution::Exact),
        summary,
        why: why.to_owned(),
        fix_direction: fix_direction.to_owned(),
        evidence,
        first_seen_ts_ms: http.start_ts_ms,
        last_seen_ts_ms: http.end_ts_ms,
    });
    TrackedFinding {
        source_key: format!("{rule_id}:r:{}", http.id),
        finding,
    }
}

fn path_has_segment(normalized_route: &str, raw_path: &str, targets: &[&str]) -> bool {
    [normalized_route, raw_path].into_iter().any(|path| {
        let clean = path.split_once('?').map_or(path, |(p, _)| p);
        clean
            .split('/')
            .filter(|s| !s.is_empty())
            .any(|seg| targets.iter().any(|t| seg.eq_ignore_ascii_case(t)))
    })
}

fn has_rate_limit_header(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, val)| {
        if val.trim().is_empty() {
            return false;
        }
        let lower = name.trim().to_ascii_lowercase();
        lower == "ratelimit"
            || lower.starts_with("ratelimit-")
            || lower.starts_with("x-ratelimit-")
            || lower == "retry-after"
    })
}

fn has_non_empty_header(headers: &[(String, String)], target: &str) -> bool {
    headers
        .iter()
        .any(|(name, val)| name.trim().eq_ignore_ascii_case(target) && !val.trim().is_empty())
}

fn has_sensitive_cache_control(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, val)| {
        name.trim().eq_ignore_ascii_case("cache-control")
            && val
                .split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .any(|dir| dir == "no-store" || dir == "private")
    })
}

fn has_nosniff_header(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, val)| {
        name.trim().eq_ignore_ascii_case("x-content-type-options")
            && val.trim().eq_ignore_ascii_case("nosniff")
    })
}

macro_rules! impl_header_rule {
    ($ty:ty, $id:expr) => {
        impl RequestRule for $ty {
            fn id(&self) -> &'static str {
                $id
            }
            fn class(&self) -> RuleClass {
                RuleClass::High
            }
            fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
                self.evaluate_request(request, config)
                    .map(|t| t.finding)
                    .into_iter()
                    .collect()
            }
        }
    };
}

impl_header_rule!(MissingRateLimitAuthRule, MISSING_RATE_LIMIT_AUTH_RULE_ID);
impl_header_rule!(
    MissingCacheControlSensitiveRule,
    MISSING_CACHE_CONTROL_RULE_ID
);
impl_header_rule!(MissingSecurityHeadersRule, MISSING_SECURITY_HEADERS_RULE_ID);

#[cfg(test)]
#[path = "http_security_headers_tests.rs"]
mod tests;
