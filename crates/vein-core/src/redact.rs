//! Redaction engine executed before any event reaches disk.
//!
//! All redaction functions are pure, replace values while preserving keys,
//! record only hit locations and pattern types in [`RedactionReport`], and never
//! leak raw secret values.
//!
//! Persistence types in `vein-store` accept only [`RedactedHttpEvent`] and
//! [`RedactedQueryEvent`], whose constructors are private to this module,
//! enforcing redaction-before-write at compile time.

mod patterns;
#[cfg(test)]
mod tests;

use crate::event::{
    FeOrigin, HttpEvent, QueryEvent, RedactionPattern, RedactionReport, RedactionTarget,
};
use patterns::{
    is_sensitive_header_name, is_sensitive_query_param, redact_fe_text, redact_json_value,
    redact_raw_text, redact_secret_value_patterns, split_identifier_words, truncate_chars,
    truncate_utf8,
};
use serde_json::Value;

/// Replacement token substituted for redacted values.
pub const REDACTED: &str = "[REDACTED]";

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

/// Maximum number of Unicode scalar values retained for `FeOrigin::element` and `dom_effect`.
const FE_ORIGIN_FIELD_MAX_CHARS: usize = 40;

/// Redacts a [`FeOrigin`] before it can be persisted to SQLite.
///
/// - Reuses [`redact_url_credentials`] and strips query strings/fragments from `page`.
/// - Masks email-like substrings (`[email]`), 8+ consecutive digit sequences (`[digits]`),
///   and secret value patterns across text fields.
/// - Truncates `element` and `dom_effect` cleanly to 40 chars on UTF-8 char boundaries.
#[must_use]
pub fn redact_fe_origin(mut origin: FeOrigin) -> FeOrigin {
    let scrubbed_url = redact_url_credentials(&origin.page);
    let stripped_url = scrubbed_url
        .split_once('?')
        .map_or(scrubbed_url.as_str(), |(base, _)| base);
    let stripped_url = stripped_url
        .split_once('#')
        .map_or(stripped_url, |(base, _)| base);
    origin.page = redact_fe_text(stripped_url);
    origin.action = redact_fe_text(&origin.action);
    origin.element = truncate_chars(&redact_fe_text(&origin.element), FE_ORIGIN_FIELD_MAX_CHARS);
    origin.component = origin.component.as_deref().map(redact_fe_text);
    origin.call_site = origin.call_site.as_deref().map(redact_fe_text);
    origin.dom_effect = origin
        .dom_effect
        .as_deref()
        .map(|v| truncate_chars(&redact_fe_text(v), FE_ORIGIN_FIELD_MAX_CHARS));
    origin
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

/// Scrubs recognized credential/token/email/digit secret patterns from arbitrary display text.
#[must_use]
pub fn scrub_secret_patterns(raw: &str) -> String {
    redact_secret_value_patterns(raw).0
}
