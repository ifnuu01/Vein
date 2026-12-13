//! `insecure-cookie-flags` (High): auth/session `Set-Cookie` headers missing `HttpOnly` or `SameSite`.

use super::RequestRule;
use super::common::{FindingInput, build_finding, header_values, split_identifier_words};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "insecure-cookie-flags";

/// Detects session/auth `Set-Cookie` headers missing `HttpOnly` or `SameSite` flags
/// without ever recording raw cookie values.
#[derive(Debug, Clone, Copy, Default)]
pub struct InsecureCookieRule;

impl RequestRule for InsecureCookieRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let mut issues = Vec::new();

        for raw in header_values(&request.request.response_headers, "set-cookie") {
            if raw.eq_ignore_ascii_case("[REDACTED]") {
                continue;
            }
            let Some((name_part, attrs_part)) = raw.split_once('=') else {
                continue;
            };
            let cookie_name = name_part.trim();
            if cookie_name.is_empty() || !is_auth_cookie_name(cookie_name) {
                continue;
            }

            let mut has_http_only = false;
            let mut has_same_site = false;

            // Skip index 0 (the raw cookie value before the first `;`) and never store it.
            for attr in attrs_part.split(';').skip(1) {
                let trimmed = attr.trim();
                if trimmed.eq_ignore_ascii_case("httponly") {
                    has_http_only = true;
                } else if let Some((k, v)) = trimmed.split_once('=')
                    && k.trim().eq_ignore_ascii_case("samesite")
                    && !v.trim().is_empty()
                {
                    has_same_site = true;
                }
            }

            let mut missing = Vec::new();
            if !has_http_only {
                missing.push("HttpOnly");
            }
            if !has_same_site {
                missing.push("SameSite");
            }
            if !missing.is_empty() {
                issues.push(json!({
                    "cookie_name": cookie_name,
                    "missing_flags": missing,
                }));
            }
        }

        if issues.is_empty() {
            return Vec::new();
        }

        let cookie_names: Vec<&str> = issues
            .iter()
            .filter_map(|item| item.get("cookie_name").and_then(serde_json::Value::as_str))
            .collect();

        let evidence = json!({
            "http_status": request.request.status,
            "cookies": issues,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Insecure session cookie flags on `{}` ({})",
                request.request.normalized_route,
                cookie_names.join(", ")
            ),
            why: "Auth/session cookies without HttpOnly or SameSite are exposed to XSS token theft or CSRF attacks.".to_owned(),
            fix_direction: "Set `HttpOnly`, `SameSite=Lax` (or `Strict`), and `Secure` in production on all session/auth cookies.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

fn is_auth_cookie_name(name: &str) -> bool {
    let words = split_identifier_words(name);
    words.iter().any(|w| {
        matches!(
            w.as_str(),
            "session"
                | "sessid"
                | "jsessionid"
                | "phpsessid"
                | "sid"
                | "token"
                | "auth"
                | "jwt"
                | "refresh"
        ) || w.contains("session")
            || w.contains("token")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(set_cookies: Vec<&str>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/login".to_owned(),
                normalized_route: "/api/login".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 130,
                duration_ms: 30,
                request_headers: Vec::new(),
                response_headers: set_cookies
                    .into_iter()
                    .map(|v| ("Set-Cookie".to_owned(), v.to_owned()))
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
    fn flags_missing_cookie_flags_and_never_leaks_value() {
        let cfg = VeinConfig::default();
        let tp = mk_req(vec!["connect.sid=super-secret-val-123; Path=/; Secure"]);
        let findings = InsecureCookieRule.check(&tp, &cfg);
        assert_eq!(findings.len(), 1);
        let serialized = serde_json::to_string(&findings[0]).unwrap();
        assert!(!serialized.contains("super-secret-val-123"));
    }

    #[test]
    fn ignores_hardened_non_auth_and_redacted_cookies() {
        let cfg = VeinConfig::default();

        let ok = mk_req(vec![
            "session_id=abc; Path=/; HttpOnly; SameSite=Lax; Secure",
        ]);
        assert!(InsecureCookieRule.check(&ok, &cfg).is_empty());

        let non_auth = mk_req(vec!["theme=dark; Path=/", "locale=id; Path=/"]);
        assert!(InsecureCookieRule.check(&non_auth, &cfg).is_empty());

        let redacted = mk_req(vec!["[REDACTED]"]);
        assert!(InsecureCookieRule.check(&redacted, &cfg).is_empty());
    }
}
