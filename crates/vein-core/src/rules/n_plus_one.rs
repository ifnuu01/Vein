//! `n-plus-one` (Performance): identical SQL fingerprint >= 5x in a burst across connections.

use super::WindowRule;
use super::common::{
    FindingInput, TrackedFinding, TxControlKind, all_tables_ignored, build_finding,
    is_tx_control_sql,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::WindowView;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const RULE_ID: &str = "n-plus-one";

/// Minimum repeated executions of the same SQL pattern to trigger `n-plus-one`.
pub const N_PLUS_ONE_MIN_COUNT: usize = 5;

/// Maximum inter-query gap (ms) inside a cross-connection burst.
pub const N_PLUS_ONE_BURST_GAP_MS: i64 = 100;

/// Detects N+1 query bursts (>= 5 identical SQL fingerprints in one request or a tight burst across connections).
#[derive(Debug, Clone, Copy, Default)]
pub struct NPlusOneRule;

impl NPlusOneRule {
    pub(super) fn evaluate_window(
        &self,
        window: &WindowView,
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let route_by_req: HashMap<&str, &str> = window
            .requests
            .iter()
            .map(|rv| (rv.request.id.as_str(), rv.request.normalized_route.as_str()))
            .collect();

        let effective = window.effective_queries();
        let mut findings = Vec::new();
        let mut consumed_query_ids: BTreeSet<String> = BTreeSet::new();

        // 1. Per-request N+1 (using effective queries, so StrictMode twin duplicates are excluded).
        let mut by_req_fp: BTreeMap<(&str, &str), Vec<&QueryEvent>> = BTreeMap::new();
        for q in &effective {
            if is_skipped_query(q, config) {
                continue;
            }
            if let Some(req_id) = q.request_id.as_deref() {
                by_req_fp
                    .entry((req_id, q.sql_fingerprint.as_str()))
                    .or_default()
                    .push(q);
            }
        }

        for ((req_id, _fp), mut group) in by_req_fp {
            if group.len() < N_PLUS_ONE_MIN_COUNT {
                continue;
            }
            sort_queries(&mut group);
            let route = route_by_req
                .get(req_id)
                .copied()
                .unwrap_or(Attribution::Ambiguous.as_str());
            for q in &group {
                consumed_query_ids.insert(q.id.clone());
            }
            if let Some(tf) = build_burst_finding(&group, route) {
                findings.push(tf);
            }
        }

        // 2. Cross-request / background bursts across connections for remaining effective queries.
        let mut by_fp: BTreeMap<&str, Vec<&QueryEvent>> = BTreeMap::new();
        for q in effective {
            if consumed_query_ids.contains(&q.id) || is_skipped_query(q, config) {
                continue;
            }
            by_fp.entry(q.sql_fingerprint.as_str()).or_default().push(q);
        }

        for mut group in by_fp.into_values() {
            if group.len() < N_PLUS_ONE_MIN_COUNT {
                continue;
            }
            sort_queries(&mut group);
            collect_cross_connection_bursts(&group, &route_by_req, &mut findings);
        }

        findings
    }
}

fn is_skipped_query(q: &QueryEvent, config: &VeinConfig) -> bool {
    if is_tx_control_sql(&q.sql_normalized) != TxControlKind::None {
        return true;
    }
    if !q.parse_failed
        && let Some(facts) = extract_sql_facts(&q.sql_normalized)
        && all_tables_ignored(&facts.tables, config)
    {
        return true;
    }
    false
}

fn sort_queries(queries: &mut [&QueryEvent]) {
    queries.sort_by(|a, b| {
        (a.start_ts_ms, a.end_ts_ms, a.id.as_str()).cmp(&(
            b.start_ts_ms,
            b.end_ts_ms,
            b.id.as_str(),
        ))
    });
}

fn collect_cross_connection_bursts(
    sorted: &[&QueryEvent],
    route_by_req: &HashMap<&str, &str>,
    out: &mut Vec<TrackedFinding>,
) {
    let mut start = 0_usize;
    while start < sorted.len() {
        let mut max_end = sorted[start].end_ts_ms.max(sorted[start].start_ts_ms);
        let mut end = start + 1;
        while end < sorted.len() {
            let next = sorted[end];
            if next.start_ts_ms.saturating_sub(max_end) > N_PLUS_ONE_BURST_GAP_MS {
                break;
            }
            max_end = max_end.max(next.end_ts_ms.max(next.start_ts_ms));
            end += 1;
        }

        let slice = &sorted[start..end];
        if slice.len() >= N_PLUS_ONE_MIN_COUNT {
            let route = slice
                .iter()
                .find_map(|q| {
                    q.request_id
                        .as_deref()
                        .and_then(|rid| route_by_req.get(rid).copied())
                })
                .unwrap_or(Attribution::Background.as_str());
            if let Some(tf) = build_burst_finding(slice, route) {
                out.push(tf);
            }
        }
        start = end;
    }
}

fn build_burst_finding(burst: &[&QueryEvent], route: &str) -> Option<TrackedFinding> {
    let first = burst.first().copied()?;
    let last = burst.last().copied().unwrap_or(first);
    let burst_end = burst
        .iter()
        .map(|q| q.end_ts_ms.max(q.start_ts_ms))
        .max()
        .unwrap_or(last.end_ts_ms);
    let total_db_ms: u64 = burst.iter().map(|q| q.duration_ms).sum();
    let connections: BTreeSet<&str> = burst.iter().map(|q| q.connection_id.as_str()).collect();
    let conn_vec: Vec<&str> = connections.into_iter().collect();

    let is_insert = (!first.parse_failed)
        .then(|| extract_sql_facts(&first.sql_normalized))
        .flatten()
        .is_some_and(|f| f.kind == StatementKind::Insert)
        || first
            .sql_normalized
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("insert");

    let (summary, why, fix_direction) = if is_insert {
        (
            format!(
                "Row-by-row INSERT burst ({}x in {} ms) on `{route}`",
                burst.len(),
                burst_end.saturating_sub(first.start_ts_ms)
            ),
            "Repeated row-by-row INSERTs (such as a batch import loop) add round-trip latency compared to batched writes.".to_owned(),
            "Consider batching rows into a multi-row INSERT, UNNEST array parameter, or COPY if this is an import.".to_owned(),
        )
    } else {
        (
            format!(
                "N+1 query burst ({}x in {} ms across {} connection(s)) on `{route}`",
                burst.len(),
                burst_end.saturating_sub(first.start_ts_ms),
                conn_vec.len()
            ),
            "Executing the same SQL pattern repeatedly in a burst multiplies database round-trip latency.".to_owned(),
            "Batch lookups with `WHERE id = ANY($1)`, JOINs, or a DataLoader instead of querying inside a loop.".to_owned(),
        )
    };

    let evidence = json!({
        "sql_normalized": first.sql_normalized,
        "burst_count": burst.len(),
        "burst_span_ms": burst_end.saturating_sub(first.start_ts_ms),
        "total_db_ms": total_db_ms,
        "connections": conn_vec,
        "tx_state": last.tx_state.as_str(),
        "query_id": first.id,
        "is_row_by_row_insert": is_insert,
    });

    let finding = build_finding(FindingInput {
        capture_id: first.capture_id.clone(),
        rule_id: RULE_ID,
        class: RuleClass::Performance,
        route: route.to_owned(),
        sql_fingerprint: first.sql_fingerprint.clone(),
        attribution: Some(first.attribution),
        summary,
        why,
        fix_direction,
        evidence,
        first_seen_ts_ms: first.start_ts_ms,
        last_seen_ts_ms: burst_end,
    });

    Some(TrackedFinding {
        source_key: format!("{RULE_ID}:{route}:{}:{}", first.sql_fingerprint, first.id),
        finding,
    })
}

impl WindowRule for NPlusOneRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_window(window, config)
            .into_iter()
            .map(|t| t.finding)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::{CorrelationConfig, correlate};
    use crate::event::{HttpEvent, IngestMeta, TxState};

    fn mk_http(id: &str, start: i64, end: i64) -> HttpEvent {
        HttpEvent {
            id: id.to_owned(),
            capture_id: None,
            method: "GET".to_owned(),
            path: "/api/feed".to_owned(),
            normalized_route: "/api/feed".to_owned(),
            query_string: None,
            status: 200,
            start_ts_ms: start,
            end_ts_ms: end,
            duration_ms: u64::try_from(end - start).unwrap_or(0),
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        }
    }

    fn mk_q(id: &str, conn: &str, sql: &str, fp: &str, start: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: conn.to_owned(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: fp.to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: vec!["[REDACTED]".to_owned()],
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: start,
            end_ts_ms: start + 4,
            duration_ms: 4,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_five_or_more_queries_across_connections_and_suggests_batching_for_inserts() {
        let cfg = VeinConfig::default();
        let req = mk_http("r1", 1_000, 1_200);
        let queries: Vec<QueryEvent> = (0..5)
            .map(|i| {
                mk_q(
                    &format!("q{i}"),
                    if i % 2 == 0 { "c1" } else { "c2" },
                    "SELECT * FROM users WHERE id = $1",
                    "fp-user",
                    1_010 + i64::from(i) * 10,
                )
            })
            .collect();
        let out = correlate(&[req], &queries, &[], &CorrelationConfig::default());
        let findings = NPlusOneRule.check(&out.window, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["burst_count"], json!(5));

        // Row-by-row INSERT import suggests batching rather than claiming a bug.
        let req_imp = mk_http("r2", 2_000, 2_200);
        let ins_queries: Vec<QueryEvent> = (0..5)
            .map(|i| {
                mk_q(
                    &format!("qi{i}"),
                    "c1",
                    "INSERT INTO items (sku) VALUES ($1)",
                    "fp-ins-item",
                    2_010 + i64::from(i) * 10,
                )
            })
            .collect();
        let out_imp = correlate(&[req_imp], &ins_queries, &[], &CorrelationConfig::default());
        let imp_findings = NPlusOneRule.check(&out_imp.window, &cfg);
        assert_eq!(imp_findings.len(), 1);
        assert!(imp_findings[0].fix_direction.contains("batch"));
    }

    #[test]
    fn strict_mode_twins_with_3_queries_each_are_deduplicated_below_threshold() {
        let cfg = VeinConfig::default();
        let r1 = mk_http("r1", 1_000, 1_080);
        let r2 = mk_http("r2", 1_100, 1_180);
        let mut queries = Vec::new();
        for i in 0..3 {
            queries.push(mk_q(
                &format!("qa{i}"),
                "c1",
                "SELECT * FROM users WHERE id = $1",
                "fp-user",
                1_010 + i64::from(i) * 10,
            ));
            queries.push(mk_q(
                &format!("qb{i}"),
                "c2",
                "SELECT * FROM users WHERE id = $1",
                "fp-user",
                1_110 + i64::from(i) * 10,
            ));
        }

        // StrictMode merges r1 & r2 (delta 100 ms < 200 ms), deduplicating the 3 secondary queries.
        // Remaining effective count is 3 (< 5), so n-plus-one must NOT fire.
        let out = correlate(&[r1, r2], &queries, &[], &CorrelationConfig::default());
        assert!(NPlusOneRule.check(&out.window, &cfg).is_empty());
    }
}
