//! `select-for-update-contention` (High, WindowRule): >= 2 parallel/close `SELECT ... FOR UPDATE`
//! queries targeting the same non-ignored table.

use super::WindowRule;
use super::common::{
    FindingInput, TrackedFinding, build_finding, is_table_ignored, normalize_table_name,
    resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, QueryEvent, RuleClass};
use crate::view::WindowView;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};

pub const RULE_ID: &str = "select-for-update-contention";

/// Maximum gap (ms) between row-locking `FOR UPDATE` queries on the same table to treat as contention.
pub const FOR_UPDATE_CONTENTION_WINDOW_MS: i64 = 1_000;

struct LockQueryEntry<'a> {
    query: &'a QueryEvent,
    route: &'a str,
}

/// Detects >= 2 overlapping or closely spaced `SELECT ... FOR UPDATE` queries on the same table.
#[derive(Debug, Clone, Copy, Default)]
pub struct ForUpdateContentionRule;

impl ForUpdateContentionRule {
    pub(super) fn evaluate_window(
        &self,
        window: &WindowView,
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let mut seen_qids: HashSet<&str> = HashSet::new();
        let mut by_table: BTreeMap<String, Vec<LockQueryEntry<'_>>> = BTreeMap::new();

        for rv in &window.requests {
            for query in sorted_effective_queries(rv) {
                if seen_qids.insert(query.id.as_str()) {
                    collect_for_update_entry(
                        query,
                        rv.request.normalized_route.as_str(),
                        config,
                        &mut by_table,
                    );
                }
            }
        }
        for query in window.background_queries() {
            if seen_qids.insert(query.id.as_str()) {
                collect_for_update_entry(
                    query,
                    Attribution::Background.as_str(),
                    config,
                    &mut by_table,
                );
            }
        }

        let mut out = Vec::new();
        for (table, mut entries) in by_table {
            if entries.len() < 2 {
                continue;
            }
            entries.sort_by(|a, b| {
                (a.query.start_ts_ms, a.query.end_ts_ms, a.query.id.as_str()).cmp(&(
                    b.query.start_ts_ms,
                    b.query.end_ts_ms,
                    b.query.id.as_str(),
                ))
            });
            collect_contention_clusters(&table, &entries, &mut out);
        }
        out
    }
}

fn collect_for_update_entry<'a>(
    query: &'a QueryEvent,
    route: &'a str,
    config: &VeinConfig,
    by_table: &mut BTreeMap<String, Vec<LockQueryEntry<'a>>>,
) {
    let Some(facts) = resolve_query_facts(query) else {
        return;
    };
    if !facts.has_for_update {
        return;
    }
    let mut seen_tables: HashSet<String> = HashSet::new();
    for raw_table in &facts.tables {
        if is_table_ignored(raw_table, config) {
            continue;
        }
        let norm = normalize_table_name(raw_table);
        if seen_tables.insert(norm.clone()) {
            by_table
                .entry(norm)
                .or_default()
                .push(LockQueryEntry { query, route });
        }
    }
}

fn collect_contention_clusters(
    table: &str,
    entries: &[LockQueryEntry<'_>],
    out: &mut Vec<TrackedFinding>,
) {
    let mut start = 0_usize;
    while start < entries.len() {
        let mut cluster_max_end = entries[start].query.end_ts_ms;
        let mut end = start + 1;
        while end < entries.len()
            && entries[end].query.start_ts_ms
                <= cluster_max_end.saturating_add(FOR_UPDATE_CONTENTION_WINDOW_MS)
        {
            cluster_max_end = cluster_max_end.max(entries[end].query.end_ts_ms);
            end += 1;
        }

        let cluster = &entries[start..end];
        if cluster.len() >= 2 {
            out.push(build_contention_finding(table, cluster, cluster_max_end));
        }
        start = end;
    }
}

fn build_contention_finding(
    table: &str,
    cluster: &[LockQueryEntry<'_>],
    last_end_ms: i64,
) -> TrackedFinding {
    let first = &cluster[0];
    let query_ids: Vec<&str> = cluster.iter().map(|e| e.query.id.as_str()).collect();
    let conn_ids: Vec<&str> = cluster
        .iter()
        .map(|e| e.query.connection_id.as_str())
        .collect();
    let span_ms = last_end_ms.saturating_sub(first.query.start_ts_ms);

    let evidence = json!({
        "table": table,
        "count": cluster.len(),
        "span_ms": span_ms,
        "query_ids": query_ids,
        "connection_ids": conn_ids,
        "sql_normalized": first.query.sql_normalized,
    });

    let finding = build_finding(FindingInput {
        capture_id: first.query.capture_id.clone(),
        rule_id: RULE_ID,
        class: RuleClass::High,
        route: first.route.to_owned(),
        sql_fingerprint: first.query.sql_fingerprint.clone(),
        attribution: Some(first.query.attribution),
        summary: format!(
            "SELECT ... FOR UPDATE contention on `{table}` ({} concurrent/close locks in {span_ms} ms)",
            cluster.len()
        ),
        why: "Multiple concurrent or closely spaced SELECT ... FOR UPDATE queries on the same table serialize transactions, stall connection pools, and risk deadlocks.".to_owned(),
        fix_direction: "Use optimistic concurrency control (version/updated_at CAS), narrow lock scope, or `SKIP LOCKED` / advisory locks where appropriate.".to_owned(),
        evidence,
        first_seen_ts_ms: first.query.start_ts_ms,
        last_seen_ts_ms: last_end_ms,
    });

    TrackedFinding {
        source_key: format!("{RULE_ID}:{table}:{}", first.query.id),
        finding,
    }
}

impl WindowRule for ForUpdateContentionRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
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
    use crate::event::{HttpEvent, IngestMeta, TxState};
    use crate::sql::extract_sql_facts;
    use crate::view::{RequestAggregates, RequestView};
    use std::collections::BTreeSet;

    fn mk_rv(
        req_id: &str,
        conn_id: &str,
        q_id: &str,
        sql: &str,
        start: i64,
        end: i64,
    ) -> RequestView {
        let q = QueryEvent {
            id: q_id.to_owned(),
            capture_id: None,
            connection_id: conn_id.to_owned(),
            request_id: Some(req_id.to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: "fp-for-update".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::InTransaction,
            error_message: None,
            parse_failed: false,
            start_ts_ms: start,
            end_ts_ms: end,
            duration_ms: u64::try_from(end - start).unwrap_or(0),
            traceparent: None,
            meta: IngestMeta {
                sql_facts: extract_sql_facts(sql),
                ..IngestMeta::default()
            },
        };
        RequestView {
            request: HttpEvent {
                id: req_id.to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/wallets/transfer".to_owned(),
                normalized_route: "/api/wallets/transfer".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: start - 5,
                end_ts_ms: end + 5,
                duration_ms: u64::try_from(end - start + 10).unwrap_or(0),
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: vec![q],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_concurrent_for_update_queries_on_same_table() {
        let cfg = VeinConfig::default();
        let window = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 2_000,
            requests: vec![
                mk_rv(
                    "r1",
                    "c1",
                    "q1",
                    "SELECT id, balance FROM wallets WHERE id = $1 FOR UPDATE",
                    1_000,
                    1_120,
                ),
                mk_rv(
                    "r2",
                    "c2",
                    "q2",
                    "SELECT id, balance FROM public.wallets WHERE id = $1 FOR NO KEY UPDATE",
                    1_050,
                    1_200,
                ),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = ForUpdateContentionRule.check(&window, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].evidence["table"], json!("wallets"));
        assert_eq!(findings[0].evidence["count"], json!(2));
    }

    #[test]
    fn skips_for_share_single_query_and_distant_queries() {
        let cfg = VeinConfig::default();
        let window = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 10_000,
            requests: vec![
                mk_rv(
                    "r1",
                    "c1",
                    "q1",
                    "SELECT id FROM wallets WHERE id = $1 FOR UPDATE",
                    1_000,
                    1_020,
                ),
                mk_rv(
                    "r2",
                    "c2",
                    "q2",
                    "SELECT id FROM wallets WHERE id = $1 FOR UPDATE",
                    5_000,
                    5_020,
                ),
                mk_rv(
                    "r3",
                    "c3",
                    "q3",
                    "SELECT id FROM orders WHERE id = $1 FOR SHARE",
                    1_005,
                    1_025,
                ),
                mk_rv(
                    "r4",
                    "c4",
                    "q4",
                    "SELECT id FROM orders WHERE id = $1 FOR SHARE",
                    1_010,
                    1_030,
                ),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(ForUpdateContentionRule.check(&window, &cfg).is_empty());
    }
}
