//! Shared helpers for deterministic rule evaluation, table filtering,
//! route pattern matching, and finding deduplication.

use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass, format_endpoint};
use crate::sql::{SqlFacts, StatementKind, extract_sql_facts};
use crate::view::{RequestView, classify_query_rows};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fmt::Write as _;

/// Result of a rule evaluation paired with a per-event source key for
/// incremental settlement deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFinding {
    pub finding: Finding,
    pub source_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TxControlKind {
    Begin,
    Commit,
    Rollback,
    None,
}

#[must_use]
pub(super) fn deterministic_finding_id(
    capture_id: Option<&str>,
    rule_id: &str,
    route: &str,
    sql_fingerprint: &str,
) -> String {
    let mut hasher = Sha256::new();
    let cap = capture_id.unwrap_or("");
    for part in [cap, rule_id, route, sql_fingerprint] {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(24);
    for byte in &digest[..12] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[must_use]
pub(super) fn normalize_table_name(table: &str) -> String {
    let cleaned = table.trim().trim_matches('"').to_ascii_lowercase();
    cleaned
        .strip_prefix("public.")
        .map_or(cleaned.clone(), ToOwned::to_owned)
}

#[must_use]
pub(super) fn is_table_ignored(table: &str, config: &VeinConfig) -> bool {
    let norm = normalize_table_name(table);
    config
        .ignore_tables
        .iter()
        .any(|ignored| normalize_table_name(ignored) == norm)
}

#[must_use]
pub(super) fn all_tables_ignored(tables: &[String], config: &VeinConfig) -> bool {
    !tables.is_empty() && tables.iter().all(|t| is_table_ignored(t, config))
}

#[must_use]
pub(super) fn non_ignored_write_tables(
    facts: Option<&SqlFacts>,
    config: &VeinConfig,
) -> Vec<String> {
    let Some(facts) = facts else {
        return Vec::new();
    };
    facts
        .write_tables
        .iter()
        .filter(|t| !is_table_ignored(t, config))
        .cloned()
        .collect()
}

#[must_use]
pub(super) fn is_non_ignored_write_query(
    query: &QueryEvent,
    facts: Option<&SqlFacts>,
    config: &VeinConfig,
) -> bool {
    if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
        return false;
    }
    if let Some(f) = facts {
        let is_write_kind = matches!(
            f.kind,
            StatementKind::Insert
                | StatementKind::Update
                | StatementKind::Delete
                | StatementKind::Ddl
        );
        if !is_write_kind {
            return false;
        }
        if all_tables_ignored(&f.write_tables, config) || all_tables_ignored(&f.tables, config) {
            return false;
        }
        return true;
    }
    let (_, rows_written) = classify_query_rows(query);
    rows_written > 0
}

/// Returns cached AST facts from `query.meta.sql_facts` when available,
/// falling back to `extract_sql_facts(&query.sql_normalized)` only when `None`.
///
/// Queries marked `parse_failed = true` always return `None` without guessing.
#[must_use]
pub(super) fn resolve_query_facts(query: &QueryEvent) -> Option<Cow<'_, SqlFacts>> {
    if query.parse_failed {
        return None;
    }
    if let Some(facts) = query.meta.sql_facts.as_ref() {
        return Some(Cow::Borrowed(facts));
    }
    extract_sql_facts(&query.sql_normalized).map(Cow::Owned)
}

#[must_use]
pub(super) fn is_tx_control_sql(sql_normalized: &str) -> TxControlKind {
    let first = sql_normalized
        .trim_start()
        .split([' ', '\t', '\n', '\r', ';', '('])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    match first.as_str() {
        "begin" | "start" => TxControlKind::Begin,
        "commit" | "end" => TxControlKind::Commit,
        "rollback" | "abort" => TxControlKind::Rollback,
        _ => TxControlKind::None,
    }
}

#[must_use]
pub(super) fn normalize_field_name(name: &str) -> String {
    name.chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[must_use]
pub(super) fn strip_action_route(route: &str) -> &str {
    let Some(rest) = route.strip_prefix("POST ") else {
        return route;
    };
    rest.strip_suffix(" [action]").unwrap_or(route)
}

#[must_use]
pub(super) fn route_matches_pattern(pattern: &str, normalized_route: &str, raw_path: &str) -> bool {
    let clean_pat = strip_query_and_fragment(pattern.trim());
    if clean_pat.is_empty() {
        return false;
    }
    let pat_segs = split_segments(clean_pat);
    let norm_clean = strip_query_and_fragment(strip_action_route(normalized_route));
    let raw_clean = strip_query_and_fragment(raw_path);

    segments_match(&pat_segs, &split_segments(norm_clean))
        || segments_match(&pat_segs, &split_segments(raw_clean))
}

#[must_use]
pub(super) fn allow_entry_matches(
    entry: &str,
    method: &str,
    normalized_route: &str,
    raw_path: &str,
) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }

    if let Some((maybe_method, rest)) = trimmed.split_once(char::is_whitespace) {
        let rest_trimmed = rest.trim();
        if !rest_trimmed.is_empty() && is_http_method_token(maybe_method) {
            return method.eq_ignore_ascii_case(maybe_method)
                && route_matches_pattern(rest_trimmed, normalized_route, raw_path);
        }
    }

    route_matches_pattern(trimmed, normalized_route, raw_path)
}

fn is_http_method_token(token: &str) -> bool {
    matches!(
        token.to_ascii_uppercase().as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    )
}

fn strip_query_and_fragment(path: &str) -> &str {
    let without_query = path.split_once('?').map_or(path, |(p, _)| p);
    without_query
        .split_once('#')
        .map_or(without_query, |(p, _)| p)
}

fn split_segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

fn segments_match(pattern: &[&str], input: &[&str]) -> bool {
    let Some((&first_pat, rest_pat)) = pattern.split_first() else {
        return input.is_empty();
    };

    if first_pat == "**" {
        if rest_pat.is_empty() {
            return true;
        }
        for idx in 0..=input.len() {
            if segments_match(rest_pat, &input[idx..]) {
                return true;
            }
        }
        return false;
    }

    let Some((&first_in, rest_in)) = input.split_first() else {
        return false;
    };

    let single_matches = first_pat == "*"
        || (first_pat.starts_with(':') && first_pat.len() > 1)
        || first_pat == first_in;
    if !single_matches {
        return false;
    }

    segments_match(rest_pat, rest_in)
}

#[must_use]
pub(super) const fn is_2xx(status: u16) -> bool {
    status >= 200 && status <= 299
}

#[must_use]
pub(super) const fn is_4xx_or_5xx(status: u16) -> bool {
    status >= 400 && status <= 599
}

#[must_use]
pub(super) const fn is_5xx(status: u16) -> bool {
    status >= 500 && status <= 599
}

pub(super) const ADMIN_ROUTE_SEGMENTS: [&str; 5] =
    ["admin", "internal", "ops", "debug", "backoffice"];

#[must_use]
pub(super) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find_map(|(k, v)| {
        k.eq_ignore_ascii_case(name)
            .then(|| v.trim())
            .filter(|t| !t.is_empty())
    })
}

#[must_use]
pub(super) fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .filter(|t| !t.is_empty())
        .collect()
}

#[must_use]
pub(super) fn has_non_empty_header(headers: &[(String, String)], name: &str) -> bool {
    header_value(headers, name).is_some()
}

#[must_use]
pub(super) fn has_any_route_segment(
    normalized_route: &str,
    raw_path: &str,
    targets: &[&str],
) -> bool {
    let norm_clean = strip_query_and_fragment(strip_action_route(normalized_route));
    let raw_clean = strip_query_and_fragment(raw_path);
    split_segments(norm_clean)
        .into_iter()
        .chain(split_segments(raw_clean))
        .any(|seg| {
            targets
                .iter()
                .any(|target| seg.eq_ignore_ascii_case(target))
        })
}

#[must_use]
pub(super) fn is_admin_route(normalized_route: &str, raw_path: &str) -> bool {
    has_any_route_segment(normalized_route, raw_path, &ADMIN_ROUTE_SEGMENTS)
}

#[must_use]
pub(super) fn json_key_path_matches_any(path: &str, normalized_targets: &[&str]) -> bool {
    path.split('.').any(|seg| {
        let trimmed = seg.trim_end_matches("[]");
        if trimmed.is_empty() {
            return false;
        }
        let norm = normalize_field_name(trimmed);
        normalized_targets.iter().any(|t| *t == norm)
    })
}

#[must_use]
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

#[must_use]
pub(super) fn is_non_ignored_read_query(
    query: &QueryEvent,
    facts: Option<&SqlFacts>,
    config: &VeinConfig,
) -> bool {
    if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
        return false;
    }
    if let Some(f) = facts {
        return f.kind == StatementKind::Select && !all_tables_ignored(&f.tables, config);
    }
    let (rows_read, _) = classify_query_rows(query);
    rows_read > 0
}

#[must_use]
pub(super) fn sorted_effective_queries(req: &RequestView) -> Vec<&QueryEvent> {
    let mut queries = req.effective_queries();
    queries.sort_by(|a, b| {
        (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
            b.start_ts_ms,
            b.end_ts_ms,
            b.id.as_str(),
        ))
    });
    queries
}

pub(super) struct FindingInput {
    pub capture_id: Option<String>,
    pub rule_id: &'static str,
    pub class: RuleClass,
    pub route: String,
    pub sql_fingerprint: String,
    pub attribution: Option<Attribution>,
    pub summary: String,
    pub why: String,
    pub fix_direction: String,
    pub evidence: Value,
    pub first_seen_ts_ms: i64,
    pub last_seen_ts_ms: i64,
}

#[must_use]
pub(super) fn build_finding(mut input: FindingInput) -> Finding {
    if input.attribution == Some(Attribution::Ambiguous) && !input.summary.contains("ambiguous") {
        input.summary.push_str(" [attribution: ambiguous]");
    }

    if input.attribution == Some(Attribution::Ambiguous)
        && let Some(obj) = input.evidence.as_object_mut()
    {
        obj.entry("attribution".to_owned())
            .or_insert_with(|| json!("ambiguous"));
    }

    let id = deterministic_finding_id(
        input.capture_id.as_deref(),
        input.rule_id,
        &input.route,
        &input.sql_fingerprint,
    );

    Finding {
        id,
        capture_id: input.capture_id,
        rule_id: input.rule_id.to_owned(),
        class: input.class,
        method: String::new(),
        route: input.route,
        sql_fingerprint: input.sql_fingerprint,
        attribution: input.attribution,
        summary: input.summary,
        why: input.why,
        fix_direction: input.fix_direction,
        evidence: input.evidence,
        occurrences: 1,
        first_seen_ts_ms: input.first_seen_ts_ms,
        last_seen_ts_ms: input.last_seen_ts_ms,
    }
}

pub(super) fn stamp_finding_method(finding: &mut Finding, method: &str) {
    finding.method = method.trim().to_ascii_uppercase();
    let endpoint = format_endpoint(&finding.method, &finding.route);
    finding.id = deterministic_finding_id(
        finding.capture_id.as_deref(),
        &finding.rule_id,
        &endpoint,
        &finding.sql_fingerprint,
    );
}

#[must_use]
pub(super) fn query_evidence_object(
    query: &QueryEvent,
    route: &str,
    rows: Option<u64>,
) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert(
        "sql_normalized".to_owned(),
        Value::String(query.sql_normalized.clone()),
    );
    map.insert(
        "tx_state".to_owned(),
        Value::String(query.tx_state.as_str().to_owned()),
    );
    map.insert(
        "attribution".to_owned(),
        Value::String(query.attribution.as_str().to_owned()),
    );
    map.insert(
        "connection_id".to_owned(),
        Value::String(query.connection_id.clone()),
    );
    map.insert("query_id".to_owned(), Value::String(query.id.clone()));
    if let Some(r) = rows {
        map.insert("rows".to_owned(), json!(r));
    }
    if query.attribution == Attribution::Ambiguous {
        map.insert(
            "candidates".to_owned(),
            json!([
                {
                    "request_id": query.request_id,
                    "normalized_route": route,
                }
            ]),
        );
    }
    map
}
