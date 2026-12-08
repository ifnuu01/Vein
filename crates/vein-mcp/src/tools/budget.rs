//! 4 KB response-cap fitting, redaction helpers, and SQL pattern grouping.

use crate::{McpBackendError, StoredRequestDetail};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use vein_core::compare::{CompareOutput, FindingDiffItem, RouteComparison};
use vein_core::event::{Attribution, Finding, QueryEvent, RedactionTarget, RuleClass};
use vein_core::redact::{
    REDACTED, headers as redact_headers, json_body as redact_json_body,
    query_string as redact_query_string,
};
use vein_core::view::{RequestAggregates, TwinMetadata};

/// Maximum escaped JSON string size for tool `text` so the full JSON-RPC envelope stays <= 4096 B.
pub const MAX_ESCAPED_TEXT_BYTES: usize = 3_880;
const MAX_FINDING_STR_BYTES: usize = 220;
const MAX_SQL_PATTERN_BYTES: usize = 220;

#[derive(Debug, Clone, Serialize)]
pub(super) struct CompactFinding {
    pub id: String,
    pub rule_id: String,
    pub class: RuleClass,
    pub route: String,
    pub sql_fingerprint: String,
    pub attribution: Option<Attribution>,
    pub occurrences: u64,
    pub summary: String,
    pub why: String,
    pub fix_direction: String,
    pub evidence: Value,
}

#[derive(Debug, Clone, Serialize)]
struct SqlPatternGroup {
    sql_fingerprint: String,
    sql_normalized: String,
    count: u64,
    total_ms: u64,
    max_ms: u64,
    rows_read: u64,
    rows_written: u64,
    tx_states: Vec<String>,
    attribution: Attribution,
    has_errors: bool,
}

#[derive(Debug, Clone, Serialize)]
struct CompactRequestDetail {
    id: String,
    capture_id: Option<String>,
    method: String,
    path: String,
    normalized_route: String,
    query_string: Option<String>,
    status: u16,
    duration_ms: u64,
    aggregates: RequestAggregates,
    twin: Option<TwinMetadata>,
    request_headers: Vec<(String, String)>,
    response_headers: Vec<(String, String)>,
    headers_truncated: bool,
    request_body_preview: Option<String>,
    response_body_preview: Option<String>,
    sql_patterns: Vec<SqlPatternGroup>,
    sql_patterns_truncated: bool,
}

pub(super) fn compact_finding(f: &Finding) -> CompactFinding {
    let compact_evidence = build_compact_evidence(&f.evidence);
    CompactFinding {
        id: f.id.clone(),
        rule_id: f.rule_id.clone(),
        class: f.class,
        route: scrub_text(&f.route, 140),
        sql_fingerprint: truncate_utf8(&f.sql_fingerprint, 64),
        attribution: f.attribution,
        occurrences: f.occurrences,
        summary: scrub_text(&f.summary, MAX_FINDING_STR_BYTES),
        why: scrub_text(&f.why, MAX_FINDING_STR_BYTES),
        fix_direction: scrub_text(&f.fix_direction, MAX_FINDING_STR_BYTES),
        evidence: compact_evidence,
    }
}

fn build_compact_evidence(ev: &Value) -> Value {
    let Some(obj) = ev.as_object() else {
        return Value::Null;
    };
    let mut out = serde_json::Map::new();
    if let Some(sql) = obj.get("sql_normalized").and_then(Value::as_str) {
        out.insert(
            "sql_normalized".to_owned(),
            Value::String(scrub_text(sql, MAX_SQL_PATTERN_BYTES)),
        );
    }
    if let Some(rows) = obj.get("rows") {
        out.insert("rows".to_owned(), rows.clone());
    }
    if let Some(tx) = obj.get("tx_state") {
        out.insert("tx_state".to_owned(), tx.clone());
    }
    if let Some(attr) = obj.get("attribution") {
        out.insert("attribution".to_owned(), attr.clone());
    }
    if let Some(cands) = obj.get("candidates").and_then(Value::as_array) {
        let compact_cands: Vec<Value> = cands
            .iter()
            .take(4)
            .map(|c| {
                json!({
                    "route": c.get("normalized_route").and_then(Value::as_str).unwrap_or(""),
                    "share_bps": c.get("share_bps").and_then(Value::as_u64).unwrap_or(0),
                })
            })
            .collect();
        out.insert("candidates".to_owned(), Value::Array(compact_cands));
    }
    if let Some(hits) = obj.get("hits").and_then(Value::as_array) {
        let compact_hits: Vec<Value> = hits
            .iter()
            .take(5)
            .map(|h| {
                json!({
                    "target": h.get("target"),
                    "location": h.get("location"),
                    "pattern": h.get("pattern"),
                })
            })
            .collect();
        out.insert("redaction_hits".to_owned(), Value::Array(compact_hits));
    }
    Value::Object(out)
}

pub(super) fn fit_request_detail(detail: &StoredRequestDetail) -> Result<String, McpBackendError> {
    let req = &detail.request;
    let (req_headers_all, _) = redact_headers(RedactionTarget::RequestHeader, &req.request_headers);
    let (resp_headers_all, _) =
        redact_headers(RedactionTarget::ResponseHeader, &req.response_headers);
    let redacted_qs = req
        .query_string
        .as_deref()
        .map(|q| redact_query_string(q).0);
    let patterns_all = group_sql_patterns(&detail.queries);

    for preview_cap in [512_usize, 256, 128, 0] {
        for hdr_cap in [16_usize, 8, 4] {
            if let Some(fitted) = try_fit_request_with_caps(
                detail,
                &req_headers_all,
                &resp_headers_all,
                redacted_qs.as_deref(),
                &patterns_all,
                preview_cap,
                hdr_cap,
            ) {
                return Ok(fitted);
            }
        }
    }

    Err(McpBackendError::Internal(
        "request detail exceeded MCP 4 KB cap".to_owned(),
    ))
}

fn try_fit_request_with_caps(
    detail: &StoredRequestDetail,
    req_headers_all: &[(String, String)],
    resp_headers_all: &[(String, String)],
    redacted_qs: Option<&str>,
    patterns_all: &[SqlPatternGroup],
    preview_cap: usize,
    hdr_cap: usize,
) -> Option<String> {
    let req = &detail.request;
    let mut pattern_cap = patterns_all.len();
    loop {
        let req_hdrs = cap_headers(req_headers_all, hdr_cap);
        let resp_hdrs = cap_headers(resp_headers_all, hdr_cap);
        let headers_truncated =
            req_hdrs.len() < req_headers_all.len() || resp_hdrs.len() < resp_headers_all.len();
        let patterns: Vec<SqlPatternGroup> =
            patterns_all.iter().take(pattern_cap).cloned().collect();
        let sql_patterns_truncated = patterns.len() < patterns_all.len();

        let req_preview = req
            .request_body
            .as_deref()
            .filter(|_| preview_cap > 0)
            .map(|b| redact_json_body(RedactionTarget::RequestBody, b, preview_cap).0);
        let resp_preview = req
            .response_body
            .as_deref()
            .filter(|_| preview_cap > 0)
            .map(|b| redact_json_body(RedactionTarget::ResponseBody, b, preview_cap).0);

        let candidate = CompactRequestDetail {
            id: req.id.clone(),
            capture_id: req.capture_id.clone(),
            method: req.method.clone(),
            path: scrub_path(&req.path),
            normalized_route: req.normalized_route.clone(),
            query_string: redacted_qs.map(|q| truncate_utf8(q, 180)),
            status: req.status,
            duration_ms: req.duration_ms,
            aggregates: detail.aggregates,
            twin: detail.twin.clone(),
            request_headers: req_hdrs,
            response_headers: resp_hdrs,
            headers_truncated,
            request_body_preview: req_preview,
            response_body_preview: resp_preview,
            sql_patterns: patterns,
            sql_patterns_truncated,
        };

        if let Ok(text) = serialize_fitting(&candidate) {
            return Some(text);
        }
        if pattern_cap == 0 {
            return None;
        }
        pattern_cap = pattern_cap.saturating_sub(1);
    }
}

fn cap_headers(headers: &[(String, String)], max_count: usize) -> Vec<(String, String)> {
    headers
        .iter()
        .take(max_count)
        .map(|(k, v)| (truncate_utf8(k, 64), truncate_utf8(v, 140)))
        .collect()
}

fn group_sql_patterns(queries: &[QueryEvent]) -> Vec<SqlPatternGroup> {
    struct Acc {
        sql_normalized: String,
        count: u64,
        total_ms: u64,
        max_ms: u64,
        rows_read: u64,
        rows_written: u64,
        tx_states: Vec<String>,
        attribution: Attribution,
        has_errors: bool,
    }

    let mut groups: BTreeMap<&str, Acc> = BTreeMap::new();
    for q in queries {
        let (read, written) = vein_core::view::classify_query_rows(q);
        let entry = groups
            .entry(q.sql_fingerprint.as_str())
            .or_insert_with(|| Acc {
                sql_normalized: scrub_text(&q.sql_normalized, MAX_SQL_PATTERN_BYTES),
                count: 0,
                total_ms: 0,
                max_ms: 0,
                rows_read: 0,
                rows_written: 0,
                tx_states: Vec::new(),
                attribution: q.attribution,
                has_errors: false,
            });
        entry.count = entry.count.saturating_add(1);
        entry.total_ms = entry.total_ms.saturating_add(q.duration_ms);
        entry.max_ms = entry.max_ms.max(q.duration_ms);
        entry.rows_read = entry.rows_read.saturating_add(read);
        entry.rows_written = entry.rows_written.saturating_add(written);
        let tx = q.tx_state.as_str().to_owned();
        if !entry.tx_states.contains(&tx) {
            entry.tx_states.push(tx);
        }
        if q.error_message.is_some() {
            entry.has_errors = true;
        }
    }

    let mut out: Vec<SqlPatternGroup> = groups
        .into_iter()
        .map(|(fp, acc)| SqlPatternGroup {
            sql_fingerprint: truncate_utf8(fp, 64),
            sql_normalized: acc.sql_normalized,
            count: acc.count,
            total_ms: acc.total_ms,
            max_ms: acc.max_ms,
            rows_read: acc.rows_read,
            rows_written: acc.rows_written,
            tx_states: acc.tx_states,
            attribution: acc.attribution,
            has_errors: acc.has_errors,
        })
        .collect();

    out.sort_by(|a, b| {
        (b.count, b.total_ms, a.sql_fingerprint.as_str()).cmp(&(
            a.count,
            a.total_ms,
            b.sql_fingerprint.as_str(),
        ))
    });
    out
}

pub(super) fn fit_compare_page(
    diff: &CompareOutput,
    offset: usize,
) -> Result<String, McpBackendError> {
    if offset > diff.routes.len() {
        return Err(McpBackendError::InvalidInput(
            "cursor offset out of bounds".to_owned(),
        ));
    }

    let compact_routes: Vec<RouteComparison> = diff
        .routes
        .iter()
        .skip(offset)
        .map(compact_route_comparison)
        .collect();
    let compact_resolved: Vec<FindingDiffItem> = diff
        .findings_resolved
        .iter()
        .take(8)
        .map(compact_diff_item)
        .collect();
    let compact_new: Vec<FindingDiffItem> = diff
        .findings_new
        .iter()
        .take(8)
        .map(compact_diff_item)
        .collect();
    let only_before: Vec<String> = diff
        .only_in_before
        .iter()
        .take(10)
        .map(|r| truncate_utf8(r, 100))
        .collect();
    let only_after: Vec<String> = diff
        .only_in_after
        .iter()
        .take(10)
        .map(|r| truncate_utf8(r, 100))
        .collect();

    if compact_routes.is_empty() {
        let payload = build_compare_page_json(
            diff,
            &[],
            None,
            &only_before,
            &only_after,
            &compact_resolved,
            &compact_new,
        );
        return serialize_fitting(&payload);
    }

    for fcap in [8_usize, 4, 2, 0] {
        let res_slice = &compact_resolved[..fcap.min(compact_resolved.len())];
        let new_slice = &compact_new[..fcap.min(compact_new.len())];
        let (packed_routes, _) = pack_items_within_budget(&compact_routes, |slice| {
            let next_cursor = (offset + slice.len() < diff.routes.len())
                .then(|| format!("off:{}", offset + slice.len()));
            build_compare_page_json(
                diff,
                slice,
                next_cursor,
                &only_before,
                &only_after,
                res_slice,
                new_slice,
            )
        })?;

        if !packed_routes.is_empty() {
            let next_cursor = (offset + packed_routes.len() < diff.routes.len())
                .then(|| format!("off:{}", offset + packed_routes.len()));
            let payload = build_compare_page_json(
                diff,
                &packed_routes,
                next_cursor,
                &only_before,
                &only_after,
                res_slice,
                new_slice,
            );
            return serialize_fitting(&payload);
        }
    }

    Err(McpBackendError::Internal(
        "compare_captures page exceeded MCP 4 KB cap".to_owned(),
    ))
}

fn build_compare_page_json(
    diff: &CompareOutput,
    routes: &[RouteComparison],
    next_cursor: Option<String>,
    only_before: &[String],
    only_after: &[String],
    resolved: &[FindingDiffItem],
    introduced: &[FindingDiffItem],
) -> Value {
    json!({
        "status": diff.status,
        "message": diff.message,
        "before": diff.before,
        "after": diff.after,
        "totals": diff.totals,
        "only_in_before": only_before,
        "only_in_after": only_after,
        "findings_resolved": resolved,
        "findings_new": introduced,
        "returned_routes": routes.len(),
        "total_routes": diff.routes.len(),
        "next_cursor": next_cursor,
        "routes": routes,
    })
}

fn compact_route_comparison(rc: &RouteComparison) -> RouteComparison {
    let mut copy = rc.clone();
    copy.route = scrub_text(&copy.route, 120);
    copy.findings_resolved = copy
        .findings_resolved
        .into_iter()
        .take(4)
        .map(|item| compact_diff_item(&item))
        .collect();
    copy.findings_new = copy
        .findings_new
        .into_iter()
        .take(4)
        .map(|item| compact_diff_item(&item))
        .collect();
    copy
}

fn compact_diff_item(item: &FindingDiffItem) -> FindingDiffItem {
    FindingDiffItem {
        rule_id: item.rule_id.clone(),
        class: item.class,
        route: scrub_text(&item.route, 100),
        sql_fingerprint: truncate_utf8(&item.sql_fingerprint, 48),
        summary: scrub_text(&item.summary, 140),
        occurrences: item.occurrences,
    }
}

pub(super) fn pack_items_within_budget<T: Clone, F>(
    items: &[T],
    build: F,
) -> Result<(Vec<T>, bool), McpBackendError>
where
    F: Fn(&[T]) -> Value,
{
    if items.is_empty() {
        return Ok((Vec::new(), false));
    }

    let mut chosen = Vec::new();
    for item in items {
        chosen.push(item.clone());
        let candidate = build(&chosen);
        if !value_fits_budget(&candidate)? {
            chosen.pop();
            return Ok((chosen, true));
        }
    }
    Ok((chosen, false))
}

fn value_fits_budget(val: &Value) -> Result<bool, McpBackendError> {
    let text = serde_json::to_string(val).map_err(|e| McpBackendError::Internal(e.to_string()))?;
    let escaped =
        serde_json::to_string(&text).map_err(|e| McpBackendError::Internal(e.to_string()))?;
    Ok(escaped.len() <= MAX_ESCAPED_TEXT_BYTES)
}

pub(super) fn serialize_fitting<T: Serialize>(value: &T) -> Result<String, McpBackendError> {
    let text =
        serde_json::to_string(value).map_err(|e| McpBackendError::Internal(e.to_string()))?;
    let escaped =
        serde_json::to_string(&text).map_err(|e| McpBackendError::Internal(e.to_string()))?;
    if escaped.len() > MAX_ESCAPED_TEXT_BYTES {
        return Err(McpBackendError::Internal(format!(
            "MCP response exceeded 4 KB budget ({} escaped bytes)",
            escaped.len()
        )));
    }
    Ok(text)
}

pub(super) fn scrub_text(input: &str, max_bytes: usize) -> String {
    let (scrubbed, _) = redact_json_body(RedactionTarget::ResponseBody, input, max_bytes);
    scrubbed
}

fn scrub_path(path: &str) -> String {
    if let Some((base, qs)) = path.split_once('?') {
        let (redacted_qs, _) = redact_query_string(qs);
        truncate_utf8(&format!("{base}?{redacted_qs}"), 200)
    } else {
        truncate_utf8(path, 200)
    }
}

/// Redacts userinfo passwords and sensitive query params in upstream URLs (e.g. Postgres DSNs).
#[must_use]
pub fn redact_url_credentials(raw: &str) -> String {
    let (base, maybe_qs) = match raw.split_once('?') {
        Some((b, q)) => (b, Some(redact_query_string(q).0)),
        None => (raw, None),
    };

    let redacted_base = if let Some((scheme, rest)) = base.split_once("://") {
        if let Some((userinfo, host_part)) = rest.split_once('@') {
            if let Some((user, _pass)) = userinfo.split_once(':') {
                format!("{scheme}://{user}:{REDACTED}@{host_part}")
            } else {
                base.to_owned()
            }
        } else {
            base.to_owned()
        }
    } else {
        base.to_owned()
    };

    match maybe_qs {
        Some(qs) => format!("{redacted_base}?{qs}"),
        None => redacted_base,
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
