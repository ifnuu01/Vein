//! Redaction engine executed before any event reaches disk.
//!
//! All redaction functions are pure, replace values while preserving keys,
//! record only hit locations and pattern types in [`RedactionReport`], and never
//! leak raw secret values.
//!
//! Persistence types in `vein-store` accept only [`RedactedHttpEvent`] and
//! [`RedactedQueryEvent`], whose constructors are private to this module,
//! enforcing redaction-before-write at compile time.

use crate::event::{HttpEvent, QueryEvent, RedactionPattern, RedactionReport, RedactionTarget};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// Replacement token substituted for redacted values.
pub const REDACTED: &str = "[REDACTED]";

const SENSITIVE_EXACT_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
];

static JWT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}").ok()
});
static STRIPE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"sk_(?:live|test)_[A-Za-z0-9_]{6,}").ok());
static AWS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").ok());
static SLACK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"xox[bp]-[A-Za-z0-9-]+").ok());
static GITHUB_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"ghp_[A-Za-z0-9]{10,}").ok());

// Raw-text fallback regexes for invalid or truncated JSON bodies.
static RAW_JSON_QUOTED_KV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"\\]{1,128})"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)("|$)"#).ok());
static RAW_JSON_BARE_KV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"\\]{1,128})"\s*:\s*(-?\d+(?:\.\d+)?|true|false)"#).ok());

/// An [`HttpEvent`] that has passed through [`redact_http_event`].
///
/// The inner field is private to this module so no caller can construct a
/// `RedactedHttpEvent` without redacting headers, query strings, and bodies.
#[derive(Debug, Clone)]
pub struct RedactedHttpEvent {
    event: HttpEvent,
    report: RedactionReport,
}

impl RedactedHttpEvent {
    #[must_use]
    pub const fn event(&self) -> &HttpEvent {
        &self.event
    }

    #[must_use]
    pub const fn report(&self) -> &RedactionReport {
        &self.report
    }

    #[must_use]
    pub fn into_event(self) -> HttpEvent {
        self.event
    }
}

/// A [`QueryEvent`] that has passed through [`redact_query_event`].
#[derive(Debug, Clone)]
pub struct RedactedQueryEvent {
    event: QueryEvent,
    report: RedactionReport,
}

impl RedactedQueryEvent {
    #[must_use]
    pub const fn event(&self) -> &QueryEvent {
        &self.event
    }

    #[must_use]
    pub const fn report(&self) -> &RedactionReport {
        &self.report
    }

    #[must_use]
    pub fn into_event(self) -> QueryEvent {
        self.event
    }
}

/// Redacts sensitive HTTP headers (case-insensitive) while keeping header keys.
#[must_use]
pub fn headers(
    target: RedactionTarget,
    input: &[(String, String)],
) -> (Vec<(String, String)>, RedactionReport) {
    let mut report = RedactionReport::new();
    let mut out = Vec::with_capacity(input.len());

    for (name, value) in input {
        if is_sensitive_header_name(name) {
            report.push(target, name.clone(), RedactionPattern::SensitiveHeader);
            out.push((name.clone(), REDACTED.to_owned()));
        } else {
            let (scrubbed, patterns) = redact_secret_value_patterns(value);
            for pattern in patterns {
                report.push(target, name.clone(), pattern);
            }
            out.push((name.clone(), scrubbed));
        }
    }

    (out, report)
}

/// Redacts sensitive query string parameters while preserving parameter keys.
#[must_use]
pub fn query_string(input: &str) -> (String, RedactionReport) {
    let mut report = RedactionReport::new();
    if input.is_empty() {
        return (String::new(), report);
    }

    let mut parts = Vec::new();
    for pair in input.split('&') {
        if let Some((key, val)) = pair.split_once('=') {
            if is_sensitive_query_param(key) && !val.is_empty() {
                report.push(
                    RedactionTarget::QueryString,
                    key.to_owned(),
                    RedactionPattern::QueryParamToken,
                );
                parts.push(format!("{key}={REDACTED}"));
            } else {
                let (scrubbed, patterns) = redact_secret_value_patterns(val);
                for pattern in patterns {
                    report.push(RedactionTarget::QueryString, key.to_owned(), pattern);
                }
                parts.push(format!("{key}={scrubbed}"));
            }
        } else {
            let (scrubbed, patterns) = redact_secret_value_patterns(pair);
            for pattern in patterns {
                report.push(RedactionTarget::QueryString, "$query".to_owned(), pattern);
            }
            parts.push(scrubbed);
        }
    }

    (parts.join("&"), report)
}

/// Redacts sensitive JSON fields and secret value patterns, truncating to `max_bytes`.
///
/// Invalid or truncated JSON never fails; it is scrubbed as raw text so secrets
/// cannot slip through partial payloads.
#[must_use]
pub fn json_body(
    target: RedactionTarget,
    body: &str,
    max_bytes: usize,
) -> (String, RedactionReport) {
    let mut report = RedactionReport::new();
    if body.is_empty() {
        return (String::new(), report);
    }

    let redacted = if let Ok(mut parsed) = serde_json::from_str::<Value>(body) {
        redact_json_value(target, "", &mut parsed, &mut report);
        match serde_json::to_string(&parsed) {
            Ok(serialized) => serialized,
            Err(_) => redact_raw_text(target, body, &mut report),
        }
    } else {
        redact_raw_text(target, body, &mut report)
    };

    let bounded = truncate_utf8(&redacted, max_bytes);
    (bounded, report)
}

/// Redacts SQL bind parameters by replacing every parameter value with `[REDACTED]`.
#[must_use]
pub fn sql_params(params: &[String]) -> (Vec<String>, RedactionReport) {
    let mut report = RedactionReport::new();
    let mut out = Vec::with_capacity(params.len());

    for (idx, _param) in params.iter().enumerate() {
        report.push(
            RedactionTarget::SqlParams,
            format!("${}", idx + 1),
            RedactionPattern::SqlBindParam,
        );
        out.push(REDACTED.to_owned());
    }

    (out, report)
}

/// Redacts an [`HttpEvent`] completely and wraps it in [`RedactedHttpEvent`].
#[must_use]
pub fn redact_http_event(mut event: HttpEvent, max_body_bytes: usize) -> RedactedHttpEvent {
    let mut combined = RedactionReport::new();

    let (req_headers, req_hdr_report) =
        headers(RedactionTarget::RequestHeader, &event.request_headers);
    event.request_headers = req_headers;
    event
        .request_meta
        .redaction_report
        .merge(req_hdr_report.clone());
    combined.merge(req_hdr_report);

    let (resp_headers, resp_hdr_report) =
        headers(RedactionTarget::ResponseHeader, &event.response_headers);
    event.response_headers = resp_headers;
    event
        .response_meta
        .redaction_report
        .merge(resp_hdr_report.clone());
    combined.merge(resp_hdr_report);

    // Defensive: if a caller left a query string attached to `path`, redact it too.
    if let Some((clean_path, inline_query)) = event.path.split_once('?') {
        let (redacted_inline, q_report) = query_string(inline_query);
        event.path = format!("{clean_path}?{redacted_inline}");
        event.request_meta.redaction_report.merge(q_report.clone());
        combined.merge(q_report);
    }

    if let Some(qs) = event.query_string.as_deref() {
        let (redacted_qs, q_report) = query_string(qs);
        event.query_string = Some(redacted_qs);
        event.request_meta.redaction_report.merge(q_report.clone());
        combined.merge(q_report);
    }

    if let Some(req_body) = event.request_body.as_deref() {
        let (redacted_body, body_report) =
            json_body(RedactionTarget::RequestBody, req_body, max_body_bytes);
        event.request_body = Some(redacted_body);
        event
            .request_meta
            .redaction_report
            .merge(body_report.clone());
        combined.merge(body_report);
    }

    if let Some(resp_body) = event.response_body.as_deref() {
        let (redacted_body, body_report) =
            json_body(RedactionTarget::ResponseBody, resp_body, max_body_bytes);
        event.response_body = Some(redacted_body);
        event
            .response_meta
            .redaction_report
            .merge(body_report.clone());
        combined.merge(body_report);
    }

    RedactedHttpEvent {
        event,
        report: combined,
    }
}

/// Redacts a [`QueryEvent`] and wraps it in [`RedactedQueryEvent`].
#[must_use]
pub fn redact_query_event(mut event: QueryEvent) -> RedactedQueryEvent {
    let mut combined = RedactionReport::new();

    let (redacted_params, params_report) = sql_params(&event.params_redacted);
    event.params_redacted = redacted_params;
    event.meta.redaction_report.merge(params_report.clone());
    combined.merge(params_report);

    if let Some(err_msg) = event.error_message.as_deref() {
        let (scrubbed, patterns) = redact_secret_value_patterns(err_msg);
        if !patterns.is_empty() {
            for pattern in patterns {
                combined.push(RedactionTarget::SqlError, "error_message", pattern);
                event.meta.redaction_report.push(
                    RedactionTarget::SqlError,
                    "error_message",
                    pattern,
                );
            }
            event.error_message = Some(scrubbed);
        }
    }

    RedactedQueryEvent {
        event,
        report: combined,
    }
}

/// Redacts userinfo passwords and sensitive query parameters in upstream URLs
/// (`postgres://`, `postgresql://`, `http://`, `https://`, etc.).
///
/// Preserves username, host, port, path, and non-sensitive query parameters,
/// while leaving userinfo without a password (`postgres://user@host/db`) intact.
#[must_use]
pub fn redact_url_credentials(raw: &str) -> String {
    let (without_frag, maybe_frag) = match raw.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (raw, None),
    };
    let (base, maybe_qs) = match without_frag.split_once('?') {
        Some((b, q)) => (b, Some(query_string(q).0)),
        None => (without_frag, None),
    };

    let redacted_base = if let Some((scheme, rest)) = base.split_once("://") {
        let (authority, path_suffix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if let Some((userinfo, host_part)) = authority.rsplit_once('@')
            && let Some((user, _pass)) = userinfo.split_once(':')
        {
            format!("{scheme}://{user}:{REDACTED}@{host_part}{path_suffix}")
        } else {
            base.to_owned()
        }
    } else {
        base.to_owned()
    };

    let with_qs = match maybe_qs {
        Some(qs) => format!("{redacted_base}?{qs}"),
        None => redacted_base,
    };
    match maybe_frag {
        Some(frag) => format!("{with_qs}#{frag}"),
        None => with_qs,
    }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if SENSITIVE_EXACT_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    lower.contains("token") || lower.contains("secret")
}

fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower == "apikey"
        || lower == "api_key"
        || lower == "api-key"
        || lower == "auth"
        || lower == "jwt"
        || lower == "password"
}

/// Checks if a JSON object key matches sensitive field name rules:
/// `password|passwordHash|secret|token|apiKey|privateKey|ssn|card`
/// (case-insensitive and normalized across `_`, `-`, and camelCase boundaries).
#[must_use]
pub fn is_sensitive_field_name(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if normalized.contains("password")
        || normalized.contains("secret")
        || normalized.contains("apikey")
        || normalized.contains("privatekey")
    {
        return true;
    }

    let words = split_identifier_words(key);
    for (idx, word) in words.iter().enumerate() {
        if matches!(word.as_str(), "token" | "ssn" | "card") {
            return true;
        }
        if word == "api" && words.get(idx + 1).is_some_and(|next| next == "key") {
            return true;
        }
        if word == "private" && words.get(idx + 1).is_some_and(|next| next == "key") {
            return true;
        }
    }

    false
}

/// Splits an identifier into lowercase words across `_`, `-`, `.`, and camelCase boundaries.
fn split_identifier_words(ident: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_is_lower_or_digit = false;

    for ch in ident.chars() {
        if ch == '_' || ch == '-' || ch == '.' || ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_is_lower_or_digit = false;
            continue;
        }

        if ch.is_ascii_uppercase() && prev_is_lower_or_digit && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }

        current.push(ch.to_ascii_lowercase());
        prev_is_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }

    if !current.is_empty() {
        words.push(current);
    }

    words
}

fn redact_json_value(
    target: RedactionTarget,
    path: &str,
    value: &mut Value,
    report: &mut RedactionReport,
) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };

                if is_sensitive_field_name(k) {
                    if !v.is_null() {
                        *v = Value::String(REDACTED.to_owned());
                        report.push(target, child_path, RedactionPattern::SensitiveFieldName);
                    }
                } else {
                    redact_json_value(target, &child_path, v, report);
                }
            }
        }
        Value::Array(items) => {
            let elem_path = if path.is_empty() {
                "[]".to_owned()
            } else {
                format!("{path}[]")
            };
            for item in items.iter_mut() {
                redact_json_value(target, &elem_path, item, report);
            }
        }
        Value::String(s) => {
            let (scrubbed, patterns) = redact_secret_value_patterns(s);
            if !patterns.is_empty() {
                *s = scrubbed;
                let loc = if path.is_empty() { "$root" } else { path };
                for pattern in patterns {
                    report.push(target, loc, pattern);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn redact_raw_text(target: RedactionTarget, raw: &str, report: &mut RedactionReport) -> String {
    let mut text = raw.to_owned();

    if let Some(re) = RAW_JSON_QUOTED_KV_RE.as_ref() {
        let mut hits = Vec::new();
        let replaced = re.replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            let closing_quote = caps.get(3).map_or("", |m| m.as_str());
            if is_sensitive_field_name(key) {
                hits.push(key.to_owned());
                format!(r#""{key}": "{REDACTED}{closing_quote}"#)
            } else {
                caps.get(0).map_or("", |m| m.as_str()).to_owned()
            }
        });
        text = replaced.into_owned();
        for key in hits {
            report.push(target, key, RedactionPattern::SensitiveFieldName);
        }
    }

    if let Some(re) = RAW_JSON_BARE_KV_RE.as_ref() {
        let mut hits = Vec::new();
        let replaced = re.replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            if is_sensitive_field_name(key) {
                hits.push(key.to_owned());
                format!(r#""{key}": "{REDACTED}""#)
            } else {
                caps.get(0).map_or("", |m| m.as_str()).to_owned()
            }
        });
        text = replaced.into_owned();
        for key in hits {
            report.push(target, key, RedactionPattern::SensitiveFieldName);
        }
    }

    let (scrubbed, patterns) = redact_secret_value_patterns(&text);
    for pattern in patterns {
        report.push(target, "$raw", pattern);
    }

    scrubbed
}

fn redact_secret_value_patterns(input: &str) -> (String, Vec<RedactionPattern>) {
    let rules: [(&LazyLock<Option<Regex>>, RedactionPattern); 5] = [
        (&JWT_RE, RedactionPattern::Jwt),
        (&STRIPE_RE, RedactionPattern::StripeKey),
        (&AWS_RE, RedactionPattern::AwsAccessKey),
        (&SLACK_RE, RedactionPattern::SlackToken),
        (&GITHUB_RE, RedactionPattern::GithubToken),
    ];

    let mut current = input.to_owned();
    let mut matched = Vec::new();

    for (lazy_re, pattern) in rules {
        if let Some(re) = lazy_re.as_ref()
            && re.is_match(&current)
        {
            matched.push(pattern);
            current = re.replace_all(&current, REDACTED).into_owned();
        }
    }

    (current, matched)
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::IngestMeta;

    #[test]
    fn all_redaction_regexes_compile() {
        assert!(JWT_RE.is_some());
        assert!(STRIPE_RE.is_some());
        assert!(AWS_RE.is_some());
        assert!(SLACK_RE.is_some());
        assert!(GITHUB_RE.is_some());
        assert!(RAW_JSON_QUOTED_KV_RE.is_some());
        assert!(RAW_JSON_BARE_KV_RE.is_some());
    }

    #[test]
    fn redacts_sensitive_headers_case_insensitively_and_keeps_keys() {
        let input = vec![
            (
                "authorization".to_owned(),
                "Bearer top-secret-val".to_owned(),
            ),
            ("COOKIE".to_owned(), "sid=abc123".to_owned()),
            ("Set-Cookie".to_owned(), "sid=xyz789; HttpOnly".to_owned()),
            (
                "Proxy-Authorization".to_owned(),
                "Basic dXNlcjpwYXNz".to_owned(),
            ),
            ("x-api-key".to_owned(), "my-api-key-val".to_owned()),
            ("X-Custom-Token".to_owned(), "tok-999".to_owned()),
            ("X-Webhook-Secret".to_owned(), "whsec-111".to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
            ("Accept".to_owned(), "*/*".to_owned()),
        ];

        let (out, report) = headers(RedactionTarget::RequestHeader, &input);
        assert_eq!(out[0], ("authorization".to_owned(), REDACTED.to_owned()));
        assert_eq!(out[1], ("COOKIE".to_owned(), REDACTED.to_owned()));
        assert_eq!(out[2], ("Set-Cookie".to_owned(), REDACTED.to_owned()));
        assert_eq!(
            out[3],
            ("Proxy-Authorization".to_owned(), REDACTED.to_owned())
        );
        assert_eq!(out[4], ("x-api-key".to_owned(), REDACTED.to_owned()));
        assert_eq!(out[5], ("X-Custom-Token".to_owned(), REDACTED.to_owned()));
        assert_eq!(out[6], ("X-Webhook-Secret".to_owned(), REDACTED.to_owned()));
        assert_eq!(
            out[7],
            ("Content-Type".to_owned(), "application/json".to_owned())
        );
        assert_eq!(out[8], ("Accept".to_owned(), "*/*".to_owned()));

        assert_eq!(report.len(), 7);
        let serialized_report = serde_json::to_string(&report).unwrap();
        assert!(!serialized_report.contains("top-secret-val"));
        assert!(!serialized_report.contains("abc123"));
        assert!(!serialized_report.contains("whsec-111"));
    }

    #[test]
    fn redacts_json_sensitive_field_names_positive_and_negative() {
        let body = r#"{
            "user": {
                "password": "p1",
                "passwordHash": "p2",
                "password_hash": "p3",
                "clientSecret": "s1",
                "access_token": "t1",
                "apiKey": "k1",
                "private_key": "pk1",
                "ssn": "123-45-6789",
                "creditCard": "4111-1111",
                "discard": "keep-discard",
                "wildcard": "keep-wildcard",
                "postcard": "keep-postcard",
                "name": "Alice"
            },
            "items": [{"token": "item-tok", "title": "Widget"}]
        }"#;

        let (out, report) = json_body(RedactionTarget::ResponseBody, body, 64 * 1024);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["user"]["password"], REDACTED);
        assert_eq!(v["user"]["passwordHash"], REDACTED);
        assert_eq!(v["user"]["password_hash"], REDACTED);
        assert_eq!(v["user"]["clientSecret"], REDACTED);
        assert_eq!(v["user"]["access_token"], REDACTED);
        assert_eq!(v["user"]["apiKey"], REDACTED);
        assert_eq!(v["user"]["private_key"], REDACTED);
        assert_eq!(v["user"]["ssn"], REDACTED);
        assert_eq!(v["user"]["creditCard"], REDACTED);
        assert_eq!(v["items"][0]["token"], REDACTED);

        // Negative cases: non-sensitive fields preserved
        assert_eq!(v["user"]["discard"], "keep-discard");
        assert_eq!(v["user"]["wildcard"], "keep-wildcard");
        assert_eq!(v["user"]["postcard"], "keep-postcard");
        assert_eq!(v["user"]["name"], "Alice");
        assert_eq!(v["items"][0]["title"], "Widget");

        assert_eq!(report.len(), 10);
        assert!(report.hits.iter().any(|h| h.location == "user.password"));
        assert!(report.hits.iter().any(|h| h.location == "items[].token"));
        let report_json = serde_json::to_string(&report).unwrap();
        for leaked in [
            "p1",
            "p2",
            "p3",
            "s1",
            "t1",
            "k1",
            "pk1",
            "123-45-6789",
            "4111-1111",
            "item-tok",
        ] {
            assert!(!report_json.contains(leaked), "report leaked {leaked}");
        }
    }

    #[test]
    fn redacts_value_patterns_positive_and_negative() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let stripe_live = "sk_live_51H7abcDEF123456";
        let stripe_test = "sk_test_99Xyz987654";
        let aws = "AKIAIOSFODNN7EXAMPLE";
        let slack_bot = "xoxb-1234567890-abcdef";
        let slack_user = "xoxp-9876543210-fedcba";
        let github = "ghp_1234567890abcdef1234567890";

        let body = serde_json::json!({
            "a": jwt,
            "b": stripe_live,
            "c": stripe_test,
            "d": aws,
            "e": slack_bot,
            "f": slack_user,
            "g": github,
            "safe_note": "hello world AKIA123 short sk_other_123 xoxc-12345 gho_12345"
        })
        .to_string();

        let (out, report) = json_body(RedactionTarget::ResponseBody, &body, 64 * 1024);
        for secret in [
            jwt,
            stripe_live,
            stripe_test,
            aws,
            slack_bot,
            slack_user,
            github,
        ] {
            assert!(!out.contains(secret), "output still contained secret");
        }
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["safe_note"],
            "hello world AKIA123 short sk_other_123 xoxc-12345 gho_12345"
        );
        assert!(
            report
                .hits
                .iter()
                .any(|h| h.pattern == RedactionPattern::Jwt)
        );
        assert!(
            report
                .hits
                .iter()
                .any(|h| h.pattern == RedactionPattern::StripeKey)
        );
        assert!(
            report
                .hits
                .iter()
                .any(|h| h.pattern == RedactionPattern::AwsAccessKey)
        );
        assert!(
            report
                .hits
                .iter()
                .any(|h| h.pattern == RedactionPattern::SlackToken)
        );
        assert!(
            report
                .hits
                .iter()
                .any(|h| h.pattern == RedactionPattern::GithubToken)
        );
    }

    #[test]
    fn redacts_invalid_or_truncated_json_without_failing() {
        let truncated =
            r#"{"user":"alice","password":"super-secret-value","note":"AKIAIOSFODNN7EXAMPLE","cut"#;
        let (out, report) = json_body(RedactionTarget::RequestBody, truncated, 64 * 1024);
        assert!(!out.contains("super-secret-value"));
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(out.contains("\"password\""));
        assert!(out.contains(REDACTED));
        assert!(report.len() >= 2);
    }

    #[test]
    fn redacts_sql_params_and_query_string() {
        let (params, p_report) =
            sql_params(&["alice@example.com".to_owned(), "hunter2".to_owned()]);
        assert_eq!(params, vec![REDACTED.to_owned(), REDACTED.to_owned()]);
        assert_eq!(p_report.len(), 2);

        let (qs, q_report) = query_string("page=1&access_token=tok_secret&q=hello");
        assert_eq!(qs, "page=1&access_token=[REDACTED]&q=hello");
        assert_eq!(q_report.len(), 1);
        assert_eq!(q_report.hits[0].location, "access_token");
    }

    #[test]
    fn redact_http_event_scrubs_all_surfaces() {
        let event = HttpEvent {
            id: "req-1".to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: "/api/login".to_owned(),
            normalized_route: "/api/login".to_owned(),
            query_string: Some("token=secret_qs_tok".to_owned()),
            status: 200,
            start_ts_ms: 1000,
            end_ts_ms: 1050,
            duration_ms: 50,
            request_headers: vec![("Authorization".to_owned(), "Bearer secret_hdr".to_owned())],
            response_headers: vec![("Set-Cookie".to_owned(), "sid=secret_cookie".to_owned())],
            request_body: Some(r#"{"password":"secret_req_pw"}"#.to_owned()),
            response_body: Some(r#"{"token":"secret_resp_tok"}"#.to_owned()),
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        };

        let redacted = redact_http_event(event, 64 * 1024);
        let serialized = serde_json::to_string(redacted.event()).unwrap();
        for s in [
            "secret_qs_tok",
            "secret_hdr",
            "secret_cookie",
            "secret_req_pw",
            "secret_resp_tok",
        ] {
            assert!(!serialized.contains(s), "event still contained {s}");
        }
        assert_eq!(redacted.report().len(), 5);
    }

    #[test]
    fn redact_url_credentials_scrubs_passwords_and_tokens_across_schemes() {
        assert_eq!(
            redact_url_credentials("postgres://user:secret@localhost:5432/db"),
            "postgres://user:[REDACTED]@localhost:5432/db"
        );
        assert_eq!(
            redact_url_credentials(
                "postgresql://admin:p%40ss%3Aw%2Frd@db.internal:5432/app?sslmode=require"
            ),
            "postgresql://admin:[REDACTED]@db.internal:5432/app?sslmode=require"
        );
        assert_eq!(
            redact_url_credentials("postgres://user@ep-xxx.neon.tech:5432/db"),
            "postgres://user@ep-xxx.neon.tech:5432/db"
        );
        assert_eq!(
            redact_url_credentials("http://svc:topsecret@127.0.0.1:3000/api?token=abc&ok=1"),
            "http://svc:[REDACTED]@127.0.0.1:3000/api?token=[REDACTED]&ok=1"
        );
        assert_eq!(
            redact_url_credentials("https://example.com:8443/@alice?secret=shh"),
            "https://example.com:8443/@alice?secret=[REDACTED]"
        );
    }
}
