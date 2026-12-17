//! `lost-update-missing-lock` (High): mutating request reads a table without `FOR UPDATE` then updates it without optimistic lock or atomic arithmetic.

use super::RequestRule;
use super::common::{
    FindingInput, TxControlKind, build_finding, is_table_ignored, is_tx_control_sql,
    non_ignored_write_tables, normalize_table_name, query_evidence_object, resolve_query_facts,
    sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, RuleClass};
use crate::sql::{SqlFacts, StatementKind};
use crate::view::RequestView;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub const RULE_ID: &str = "lost-update-missing-lock";

const OPTIMISTIC_LOCK_COLUMNS: [&str; 6] = [
    "version",
    "lock_version",
    "updated_at",
    "etag",
    "revision",
    "rev",
];

/// Detects read-modify-write patterns lacking `FOR UPDATE`, optimistic locking, or atomic SQL increments.
#[derive(Debug, Clone, Copy, Default)]
pub struct LostUpdateMissingLockRule;

impl RequestRule for LostUpdateMissingLockRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let method = request.request.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            return Vec::new();
        }

        // Tracks table -> whether an earlier SELECT in this request used FOR UPDATE.
        let mut read_lock_state: BTreeMap<String, bool> = BTreeMap::new();
        let mut flagged_tables: BTreeSet<String> = BTreeSet::new();
        let mut findings = Vec::new();

        for q in sorted_effective_queries(request) {
            if is_tx_control_sql(&q.sql_normalized) != TxControlKind::None {
                continue;
            }
            let Some(facts) = resolve_query_facts(q) else {
                continue;
            };

            match facts.kind {
                StatementKind::Select => {
                    for tbl in &facts.tables {
                        if is_table_ignored(tbl, config) {
                            continue;
                        }
                        let norm = normalize_table_name(tbl);
                        let entry = read_lock_state.entry(norm).or_insert(false);
                        if facts.has_for_update {
                            *entry = true;
                        }
                    }
                }
                StatementKind::Update => {
                    if has_optimistic_lock_where(&facts)
                        || has_atomic_set_arithmetic(&q.sql_normalized)
                    {
                        continue;
                    }
                    let target_tables = non_ignored_write_tables(Some(&facts), config);
                    for tbl in target_tables {
                        let norm = normalize_table_name(&tbl);
                        if read_lock_state.get(&norm) == Some(&false)
                            && flagged_tables.insert(norm.clone())
                        {
                            let mut evidence = query_evidence_object(
                                q,
                                &request.request.normalized_route,
                                q.rows_affected,
                            );
                            evidence.insert("table".to_owned(), json!(norm));

                            findings.push(build_finding(FindingInput {
                                capture_id: request.request.capture_id.clone(),
                                rule_id: RULE_ID,
                                class: RuleClass::High,
                                route: request.request.normalized_route.clone(),
                                sql_fingerprint: q.sql_fingerprint.clone(),
                                attribution: Some(q.attribution),
                                summary: format!(
                                    "Potential lost update on `{norm}` (`{}`): read-then-update without lock",
                                    request.request.normalized_route
                                ),
                                why: "Reading state with a plain SELECT and overwriting it with an unconditional UPDATE allows concurrent requests to clobber each other.".to_owned(),
                                fix_direction: "Use `SELECT ... FOR UPDATE`, atomic `SET col = col - $1`, or optimistic concurrency (`WHERE id = $1 AND version = $2`).".to_owned(),
                                evidence: serde_json::Value::Object(evidence),
                                first_seen_ts_ms: q.start_ts_ms,
                                last_seen_ts_ms: q.end_ts_ms,
                            }));
                        }
                    }
                }
                _ => {}
            }
        }

        findings
    }
}

fn has_optimistic_lock_where(facts: &SqlFacts) -> bool {
    facts.where_columns.iter().any(|col| {
        OPTIMISTIC_LOCK_COLUMNS
            .iter()
            .any(|opt| col.eq_ignore_ascii_case(opt))
    })
}

fn has_atomic_set_arithmetic(sql_normalized: &str) -> bool {
    let lower = sql_normalized.to_ascii_lowercase();
    let Some((_, after_set)) = lower.split_once(" set ") else {
        return false;
    };
    let before_where = after_set
        .split_once(" where ")
        .map_or(after_set, |(s, _)| s);
    let set_clause = before_where
        .split_once(" returning ")
        .map_or(before_where, |(s, _)| s);

    set_clause.split(',').any(|assignment| {
        let Some((lhs, rhs)) = assignment.split_once('=') else {
            return false;
        };
        let col = lhs
            .trim()
            .trim_matches('"')
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim();
        if col.is_empty() {
            return false;
        }
        let rhs_clean: String = rhs
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '"')
            .collect();
        rhs_clean.starts_with(&format!("{col}+"))
            || rhs_clean.starts_with(&format!("{col}-"))
            || rhs_clean.starts_with(&format!("{col}*"))
            || rhs_clean.contains(&format!(".{col}+"))
            || rhs_clean.contains(&format!(".{col}-"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_q(id: &str, sql: &str, ts: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: Some("cap-1".to_owned()),
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("UPDATE 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::InTransaction,
            error_message: None,
            parse_failed: false,
            start_ts_ms: ts,
            end_ts_ms: ts + 5,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    fn mk_req(queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "POST".to_owned(),
                path: "/api/wallets/withdraw".to_owned(),
                normalized_route: "/api/wallets/withdraw".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 200,
                duration_ms: 100,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn triggers_on_unlocked_select_then_absolute_update() {
        let rv = mk_req(vec![
            mk_q("q1", "SELECT balance FROM wallets WHERE id = $1", 110),
            mk_q("q2", "UPDATE wallets SET balance = $1 WHERE id = $2", 120),
        ]);
        let findings = LostUpdateMissingLockRule.check(&rv, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);
    }

    #[test]
    fn does_not_trigger_with_for_update_optimistic_lock_or_atomic_math() {
        let locked = mk_req(vec![
            mk_q(
                "q1",
                "SELECT balance FROM wallets WHERE id = $1 FOR UPDATE",
                110,
            ),
            mk_q("q2", "UPDATE wallets SET balance = $1 WHERE id = $2", 120),
        ]);
        assert!(
            LostUpdateMissingLockRule
                .check(&locked, &VeinConfig::default())
                .is_empty()
        );

        let optimistic = mk_req(vec![
            mk_q(
                "q1",
                "SELECT balance, version FROM wallets WHERE id = $1",
                110,
            ),
            mk_q(
                "q2",
                "UPDATE wallets SET balance = $1, version = $2 WHERE id = $3 AND version = $4",
                120,
            ),
        ]);
        assert!(
            LostUpdateMissingLockRule
                .check(&optimistic, &VeinConfig::default())
                .is_empty()
        );

        let atomic = mk_req(vec![
            mk_q("q1", "SELECT balance FROM wallets WHERE id = $1", 110),
            mk_q(
                "q2",
                "UPDATE wallets SET balance = balance - $1 WHERE id = $2",
                120,
            ),
        ]);
        assert!(
            LostUpdateMissingLockRule
                .check(&atomic, &VeinConfig::default())
                .is_empty()
        );

        let different_table = mk_req(vec![
            mk_q("q1", "SELECT id FROM users WHERE id = $1", 110),
            mk_q(
                "q2",
                "UPDATE wallets SET balance = $1 WHERE user_id = $2",
                120,
            ),
        ]);
        assert!(
            LostUpdateMissingLockRule
                .check(&different_table, &VeinConfig::default())
                .is_empty()
        );
    }
}
