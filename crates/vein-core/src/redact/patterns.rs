//! Regex patterns, sensitive-key matchers, and JSON/raw-text scrubbing helpers.

use super::REDACTED;
use crate::event::{RedactionPattern, RedactionReport, RedactionTarget};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

const SENSITIVE_EXACT_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
];

pub(super) static JWT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}").ok()
});
pub(super) static STRIPE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"sk_(?:live|test)_[A-Za-z0-9_]{6,}").ok());
pub(super) static AWS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").ok());
pub(super) static SLACK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"xox[bp]-[A-Za-z0-9-]+").ok());
pub(super) static GITHUB_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"ghp_[A-Za-z0-9]{10,}").ok());
pub(super) static EMAIL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]+").ok());
pub(super) static LONG_DIGITS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[0-9]{8,}").ok());

// Raw-text fallback regexes for invalid or truncated JSON bodies.
pub(super) static RAW_JSON_QUOTED_KV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"\\]{1,128})"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)("|$)"#).ok());
pub(super) static RAW_JSON_BARE_KV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"\\]{1,128})"\s*:\s*(-?\d+(?:\.\d+)?|true|false)"#).ok());

pub(super) fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if SENSITIVE_EXACT_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    lower.contains("token") || lower.contains("secret")
}

pub(super) fn is_sensitive_query_param(name: &str) -> bool {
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

/// Splits an identifier into lowercase words across `_`, `-`, `.`, and camelCase boundaries.
pub(super) fn split_identifier_words(ident: &str) -> Vec<String> {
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

pub(super) fn redact_json_value(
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

                if super::is_sensitive_field_name(k) {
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

pub(super) fn redact_raw_text(
    target: RedactionTarget,
    raw: &str,
    report: &mut RedactionReport,
) -> String {
    let mut text = raw.to_owned();

    if let Some(re) = RAW_JSON_QUOTED_KV_RE.as_ref() {
        let mut hits = Vec::new();
        let replaced = re.replace_all(&text, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).map_or("", |m| m.as_str());
            let closing_quote = caps.get(3).map_or("", |m| m.as_str());
            if super::is_sensitive_field_name(key) {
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
            if super::is_sensitive_field_name(key) {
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

pub(super) fn redact_secret_value_patterns(input: &str) -> (String, Vec<RedactionPattern>) {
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

pub(super) fn redact_fe_text(input: &str) -> String {
    let (mut current, _) = redact_secret_value_patterns(input);
    if let Some(re) = EMAIL_RE.as_ref() {
        current = re.replace_all(&current, "[email]").into_owned();
    }
    if let Some(re) = LONG_DIGITS_RE.as_ref() {
        current = re.replace_all(&current, "[digits]").into_owned();
    }
    current
}

pub(super) fn truncate_chars(input: &str, max_chars: usize) -> String {
    match input.char_indices().nth(max_chars) {
        Some((idx, _)) => input[..idx].to_owned(),
        None => input.to_owned(),
    }
}

pub(super) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}
