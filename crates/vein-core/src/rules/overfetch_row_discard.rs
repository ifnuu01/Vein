//! `overfetch-row-discard` (Performance): non-aggregate SELECT reads >= 500 DB rows while HTTP body is < 8 KB.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_2xx, is_non_ignored_read_query, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, RuleClass};
use crate::view::{RequestView, classify_query_rows};
use serde_json::json;

pub const RULE_ID: &str = "overfetch-row-discard";

/// Minimum rows read from DB before flagging as overfetch when HTTP output is tiny.
pub const OVERFETCH_MIN_ROWS: u64 = 500;

/// Maximum HTTP response payload bytes treated as filtered/discarded client output (8 KB).
pub const OVERFETCH_MAX_HTTP_BYTES: u64 = 8_192;

/// Detects queries fetching >= 500 rows whose results are mostly discarded in application memory.
#[derive(Debug, Clone, Copy, Default)]
pub struct OverfetchRowDiscardRule;

impl RequestRule for OverfetchRowDiscardRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        let body_bytes = http.response_meta.body_bytes;
        if !is_2xx(http.status) || body_bytes == 0 || body_bytes >= OVERFETCH_MAX_HTTP_BYTES {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for q in sorted_effective_queries(request) {
            let facts = resolve_query_facts(q);
            if !is_non_ignored_read_query(q, facts.as_deref(), config) {
                continue;
            }
            if is_pure_aggregate_select(&q.sql_normalized) {
                continue;
            }
            let (rows_read, _) = classify_query_rows(q);
            if rows_read < OVERFETCH_MIN_ROWS {
                continue;
            }

            let mut evidence = query_evidence_object(q, &http.normalized_route, Some(rows_read));
            evidence.insert("rows_read".to_owned(), json!(rows_read));
            evidence.insert("http_response_bytes".to_owned(), json!(body_bytes));
            evidence.insert("min_rows_threshold".to_owned(), json!(OVERFETCH_MIN_ROWS));

            findings.push(build_finding(FindingInput {
                capture_id: http.capture_id.clone(),
                rule_id: RULE_ID,
                class: RuleClass::Performance,
                route: http.normalized_route.clone(),
                sql_fingerprint: q.sql_fingerprint.clone(),
                attribution: Some(q.attribution),
                summary: format!(
                    "Overfetch & row discard on `{}` ({rows_read} DB rows read -> {body_bytes} B HTTP body)",
                    http.normalized_route
                ),
                why: "The database transferred hundreds of rows into application memory only for a tiny filtered subset to be returned over HTTP.".to_owned(),
                fix_direction: "Push filtering, aggregation, and `LIMIT` into SQL (`WHERE` / `COUNT` / `LIMIT`) instead of filtering rows in JS/Python/Go.".to_owned(),
                evidence: serde_json::Value::Object(evidence),
                first_seen_ts_ms: q.start_ts_ms,
                last_seen_ts_ms: q.end_ts_ms,
            }));
        }

        findings
    }
}

fn is_pure_aggregate_select(sql_normalized: &str) -> bool {
    let lower = sql_normalized.trim().to_ascii_lowercase();
    let Some(after_select) = lower.strip_prefix("select ") else {
        return false;
    };
    let projection = after_select
        .split_once(" from ")
        .map_or(after_select, |(proj, _)| proj)
        .trim();
    if projection.is_empty() {
        return false;
    }

    split_top_level_commas(projection).into_iter().all(|item| {
        let trimmed = item.trim();
        trimmed.starts_with("count(")
            || trimmed.starts_with("sum(")
            || trimmed.starts_with("avg(")
            || trimmed.starts_with("min(")
            || trimmed.starts_with("max(")
            || trimmed.starts_with("exists(")
    })
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req_with_query(status: u16, body_bytes: u64, sql: &str, tag: &str) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "GET".to_owned(),
                path: "/api/orders/summary".to_owned(),
                normalized_route: "/api/orders/summary".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 180,
                duration_ms: 80,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta {
                    body_bytes,
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: vec![QueryEvent {
                id: "q1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                connection_id: "c1".to_owned(),
                request_id: Some("r1".to_owned()),
                attribution: Attribution::Exact,
                sql_normalized: sql.to_owned(),
                sql_fingerprint: "fp1".to_owned(),
                param_count: 0,
                param_types: None,
                params_redacted: Vec::new(),
                command_tag: Some(tag.to_owned()),
                rows_affected: None,
                tx_state: TxState::Idle,
                error_message: None,
                parse_failed: false,
                start_ts_ms: 110,
                end_ts_ms: 150,
                duration_ms: 40,
                traceparent: None,
                meta: IngestMeta::default(),
            }],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn triggers_when_many_rows_read_but_tiny_http_response() {
        let rv = mk_req_with_query(
            200,
            512,
            "SELECT id, status, total FROM orders",
            "SELECT 1200",
        );
        let findings = OverfetchRowDiscardRule.check(&rv, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::Performance);
    }

    #[test]
    fn does_not_trigger_for_large_body_low_rows_aggregate_or_204() {
        let large = mk_req_with_query(200, 65_536, "SELECT id, total FROM orders", "SELECT 1200");
        assert!(
            OverfetchRowDiscardRule
                .check(&large, &VeinConfig::default())
                .is_empty()
        );

        let small_rows = mk_req_with_query(200, 512, "SELECT id FROM orders LIMIT 50", "SELECT 50");
        assert!(
            OverfetchRowDiscardRule
                .check(&small_rows, &VeinConfig::default())
                .is_empty()
        );

        let agg = mk_req_with_query(200, 64, "SELECT COUNT(*) FROM orders", "SELECT 1200");
        assert!(
            OverfetchRowDiscardRule
                .check(&agg, &VeinConfig::default())
                .is_empty()
        );

        let empty_204 = mk_req_with_query(204, 0, "SELECT id FROM orders", "SELECT 1200");
        assert!(
            OverfetchRowDiscardRule
                .check(&empty_204, &VeinConfig::default())
                .is_empty()
        );
    }
}
