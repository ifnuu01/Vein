use super::*;
use crate::event::{IngestMeta, RedactionPattern, RedactionReport, RedactionTarget};
use crate::view::RequestAggregates;
use std::collections::BTreeSet;

fn mk_req(
    path: &str,
    status: u16,
    req_h: Vec<(&str, &str)>,
    resp_h: Vec<(&str, &str)>,
) -> RequestView {
    RequestView {
        request: HttpEvent {
            id: "r1".to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: path.to_owned(),
            normalized_route: path.to_owned(),
            query_string: None,
            status,
            start_ts_ms: 100,
            end_ts_ms: 150,
            duration_ms: 50,
            request_headers: req_h
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            response_headers: resp_h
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
fn rate_limit_auth_flags_sensitive_routes_and_respects_headers() {
    let cfg = VeinConfig::default();
    for route in [
        "/login",
        "/signin",
        "/api/auth/token",
        "/otp",
        "/reset-password",
        "/forgot-password",
    ] {
        let rv = mk_req(
            route,
            200,
            vec![],
            vec![("content-type", "application/json")],
        );
        assert_eq!(
            MissingRateLimitAuthRule.check(&rv, &cfg).len(),
            1,
            "expected finding for {route}"
        );
    }
    let with_rl = mk_req(
        "/api/login",
        200,
        vec![],
        vec![("X-RateLimit-Remaining", "9")],
    );
    assert!(MissingRateLimitAuthRule.check(&with_rl, &cfg).is_empty());
    let with_retry = mk_req("/api/login", 429, vec![], vec![("Retry-After", "60")]);
    assert!(MissingRateLimitAuthRule.check(&with_retry, &cfg).is_empty());
    let non_auth = mk_req("/api/authors", 200, vec![], vec![]);
    assert!(MissingRateLimitAuthRule.check(&non_auth, &cfg).is_empty());
}

#[test]
fn cache_control_and_security_headers_enforce_directives_and_skip_healthchecks() {
    let cfg = VeinConfig::default();
    let sensitive = mk_req(
        "/api/me",
        200,
        vec![("Authorization", "[REDACTED]")],
        vec![("content-type", "application/json")],
    );
    assert_eq!(
        MissingCacheControlSensitiveRule
            .check(&sensitive, &cfg)
            .len(),
        1
    );
    assert_eq!(MissingSecurityHeadersRule.check(&sensitive, &cfg).len(), 1);

    let mut redacted = mk_req(
        "/api/profile",
        200,
        vec![],
        vec![("cache-control", "public")],
    );
    let mut rep = RedactionReport::new();
    rep.push(
        RedactionTarget::ResponseBody,
        "user.secret",
        RedactionPattern::SensitiveFieldName,
    );
    redacted.request.response_meta.redaction_report = rep;
    assert_eq!(
        MissingCacheControlSensitiveRule
            .check(&redacted, &cfg)
            .len(),
        1
    );

    let ok = mk_req(
        "/api/me",
        200,
        vec![("Authorization", "[REDACTED]")],
        vec![
            ("Cache-Control", "private, no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ],
    );
    assert!(MissingCacheControlSensitiveRule.check(&ok, &cfg).is_empty());
    assert!(MissingSecurityHeadersRule.check(&ok, &cfg).is_empty());

    for hc in [
        "/health", "/healthz", "/ready", "/live", "/metrics", "/ping",
    ] {
        let rv = mk_req(
            hc,
            200,
            vec![("Authorization", "[REDACTED]")],
            vec![("content-type", "text/plain")],
        );
        assert!(MissingCacheControlSensitiveRule.check(&rv, &cfg).is_empty());
        assert!(MissingSecurityHeadersRule.check(&rv, &cfg).is_empty());
    }
    let empty_hdrs = mk_req(
        "/api/me",
        200,
        vec![("Authorization", "[REDACTED]")],
        vec![],
    );
    assert!(
        MissingCacheControlSensitiveRule
            .check(&empty_hdrs, &cfg)
            .is_empty()
    );
    assert!(
        MissingSecurityHeadersRule
            .check(&empty_hdrs, &cfg)
            .is_empty()
    );
}

#[test]
fn rejects_non_nosniff_and_skips_non_2xx_and_unauthenticated_cache_control() {
    let cfg = VeinConfig::default();
    let bad_val = mk_req(
        "/api/items",
        201,
        vec![],
        vec![("X-Content-Type-Options", "invalid")],
    );
    assert_eq!(MissingSecurityHeadersRule.check(&bad_val, &cfg).len(), 1);

    let non_2xx = mk_req(
        "/api/items",
        404,
        vec![("Authorization", "[REDACTED]")],
        vec![("content-type", "application/json")],
    );
    assert!(MissingSecurityHeadersRule.check(&non_2xx, &cfg).is_empty());
    assert!(
        MissingCacheControlSensitiveRule
            .check(&non_2xx, &cfg)
            .is_empty()
    );

    let public_200 = mk_req(
        "/api/items",
        200,
        vec![],
        vec![("content-type", "application/json")],
    );
    assert!(
        MissingCacheControlSensitiveRule
            .check(&public_200, &cfg)
            .is_empty()
    );
}
