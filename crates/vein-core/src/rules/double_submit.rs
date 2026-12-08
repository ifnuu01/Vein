//! `double-submit` (High): two identical INSERTs (table + fingerprint + `params_hmac`) from two requests < 2 s apart.

use super::WindowRule;
use super::common::{FindingInput, TrackedFinding, build_finding, non_ignored_write_tables};
use crate::config::VeinConfig;
use crate::event::{Finding, QueryEvent, RuleClass};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::WindowView;
use serde_json::json;
use std::collections::BTreeMap;

pub const RULE_ID: &str = "double-submit";

/// Maximum gap (ms) between two identical `INSERT` queries from distinct requests.
pub const DOUBLE_SUBMIT_WINDOW_MS: i64 = 2_000;

/// Detects duplicate `INSERT` mutations across two distinct HTTP requests within 2 seconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct DoubleSubmitRule;

struct InsertCandidate<'a> {
    query: &'a QueryEvent,
    request_id: &'a str,
    route: &'a str,
    table: String,
    params_hmac: &'a str,
}

impl DoubleSubmitRule {
    pub(super) fn evaluate_window(
        &self,
        window: &WindowView,
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let mut by_key: BTreeMap<(String, &str, &str), Vec<InsertCandidate<'_>>> = BTreeMap::new();

        for rv in &window.requests {
            for query in &rv.queries {
                if query.error_message.is_some() || query.parse_failed {
                    continue;
                }
                let Some(hmac) = query.meta.params_hmac.as_deref() else {
                    continue;
                };
                let Some(facts) = extract_sql_facts(&query.sql_normalized) else {
                    continue;
                };
                if facts.kind != StatementKind::Insert {
                    continue;
                }
                let tables = non_ignored_write_tables(Some(&facts), config);
                let Some(table) = tables.first().cloned() else {
                    continue;
                };

                let key = (table.clone(), query.sql_fingerprint.as_str(), hmac);
                by_key.entry(key).or_default().push(InsertCandidate {
                    query,
                    request_id: rv.request.id.as_str(),
                    route: rv.request.normalized_route.as_str(),
                    table,
                    params_hmac: hmac,
                });
            }
        }

        let mut findings = Vec::new();
        for mut group in by_key.into_values() {
            group.sort_by(|a, b| {
                (a.query.start_ts_ms, a.query.id.as_str())
                    .cmp(&(b.query.start_ts_ms, b.query.id.as_str()))
            });
            collect_group_double_submits(&group, &mut findings);
        }
        findings
    }
}

fn collect_group_double_submits(group: &[InsertCandidate<'_>], out: &mut Vec<TrackedFinding>) {
    let mut prev_distinct: Option<&InsertCandidate<'_>> = None;
    for curr in group {
        let Some(prev) = prev_distinct else {
            prev_distinct = Some(curr);
            continue;
        };

        if curr.request_id == prev.request_id {
            continue;
        }

        let delta_ms = curr
            .query
            .start_ts_ms
            .saturating_sub(prev.query.start_ts_ms);
        if delta_ms < DOUBLE_SUBMIT_WINDOW_MS {
            let evidence = json!({
                "table": curr.table,
                "sql_normalized": curr.query.sql_normalized,
                "params_hmac_matched": true,
                "params_hmac": curr.params_hmac,
                "delta_ms": delta_ms,
                "request_ids": [prev.request_id, curr.request_id],
                "query_ids": [prev.query.id, curr.query.id],
                "tx_state": curr.query.tx_state.as_str(),
            });

            let finding = build_finding(FindingInput {
                capture_id: curr.query.capture_id.clone(),
                rule_id: RULE_ID,
                class: RuleClass::High,
                route: curr.route.to_owned(),
                sql_fingerprint: curr.query.sql_fingerprint.clone(),
                attribution: Some(curr.query.attribution),
                summary: format!(
                    "Double submit on `{}`: duplicate INSERT into `{}` within {delta_ms} ms",
                    curr.route, curr.table
                ),
                why: "Two distinct requests submitted identical INSERT parameters within 2 s, risking duplicate rows.".to_owned(),
                fix_direction: "Disable the submit button while pending and enforce an idempotency key or unique constraint.".to_owned(),
                evidence,
                first_seen_ts_ms: prev.query.start_ts_ms,
                last_seen_ts_ms: curr.query.end_ts_ms,
            });

            out.push(TrackedFinding {
                source_key: format!("{RULE_ID}:q:{}", curr.query.id),
                finding,
            });
        }
        prev_distinct = Some(curr);
    }
}

impl WindowRule for DoubleSubmitRule {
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
    use crate::event::{Attribution, HttpEvent, IngestMeta, TxState};
    use crate::view::{RequestAggregates, RequestView};
    use std::collections::BTreeSet;

    fn mk_rv(req_id: &str, start_ts: i64, q_id: &str, hmac: Option<&str>) -> RequestView {
        let q = QueryEvent {
            id: q_id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some(req_id.to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: "INSERT INTO orders (customer_id, total) VALUES ($1, $2)".to_owned(),
            sql_fingerprint: "fp-insert-orders".to_owned(),
            param_count: 2,
            param_types: None,
            params_redacted: vec!["[REDACTED]".to_owned(); 2],
            command_tag: Some("INSERT 0 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: start_ts + 5,
            end_ts_ms: start_ts + 15,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta {
                params_hmac: hmac.map(ToOwned::to_owned),
                ..IngestMeta::default()
            },
        };
        RequestView {
            request: HttpEvent {
                id: req_id.to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 201,
                start_ts_ms: start_ts,
                end_ts_ms: start_ts + 25,
                duration_ms: 25,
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
    fn flags_identical_inserts_across_two_requests_under_2s() {
        let cfg = VeinConfig::default();
        let window = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 2_000,
            requests: vec![
                mk_rv("r1", 1_000, "q1", Some("hmac-abc")),
                mk_rv("r2", 1_400, "q2", Some("hmac-abc")),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let findings = DoubleSubmitRule.check(&window, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "double-submit");
        assert_eq!(findings[0].evidence["delta_ms"], json!(400));
    }

    #[test]
    fn skips_different_params_and_requests_over_2s_apart() {
        let cfg = VeinConfig::default();
        let diff_params = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 2_000,
            requests: vec![
                mk_rv("r1", 1_000, "q1", Some("hmac-abc")),
                mk_rv("r2", 1_200, "q2", Some("hmac-xyz")),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(DoubleSubmitRule.check(&diff_params, &cfg).is_empty());

        let over_2s = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 4_000,
            requests: vec![
                mk_rv("r1", 1_000, "q1", Some("hmac-abc")),
                mk_rv("r2", 3_100, "q2", Some("hmac-abc")),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(DoubleSubmitRule.check(&over_2s, &cfg).is_empty());
    }
}
