//! `write-without-tx` (High): writes to >= 2 non-ignored tables in one request while `TxState::Idle`.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, TxControlKind, build_finding, is_tx_control_sql,
    non_ignored_write_tables, normalize_table_name, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass, TxState};
use crate::sql::{StatementKind, extract_sql_facts};
use crate::view::RequestView;
use serde_json::json;
use std::collections::BTreeSet;

pub const RULE_ID: &str = "write-without-tx";

/// Detects requests writing to 2 or more non-ignored tables outside an explicit transaction (`I`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WriteWithoutTxRule;

impl WriteWithoutTxRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let mut distinct_tables: BTreeSet<String> = BTreeSet::new();
        let mut display_tables: Vec<String> = Vec::new();
        let mut write_sqls: Vec<String> = Vec::new();
        let mut first_attr: Option<Attribution> = None;
        let mut first_ts = request.request.start_ts_ms;
        let mut last_ts = request.request.end_ts_ms;

        for query in sorted_effective_queries(request) {
            if query.tx_state != TxState::Idle || query.error_message.is_some() {
                continue;
            }
            if is_tx_control_sql(&query.sql_normalized) != TxControlKind::None {
                continue;
            }
            if query.parse_failed {
                continue;
            }
            let Some(facts) = extract_sql_facts(&query.sql_normalized) else {
                continue;
            };
            if !matches!(
                facts.kind,
                StatementKind::Insert | StatementKind::Update | StatementKind::Delete
            ) {
                continue;
            }

            let written = non_ignored_write_tables(Some(&facts), config);
            if written.is_empty() {
                continue;
            }

            if first_attr.is_none() {
                first_attr = Some(query.attribution);
                first_ts = query.start_ts_ms;
            }
            last_ts = last_ts.max(query.end_ts_ms);
            write_sqls.push(query.sql_normalized.clone());

            for tbl in written {
                let norm = normalize_table_name(&tbl);
                if distinct_tables.insert(norm) {
                    display_tables.push(tbl);
                }
            }
        }

        if distinct_tables.len() < 2 {
            return None;
        }

        let evidence = json!({
            "tables": display_tables,
            "tx_state": TxState::Idle.as_str(),
            "queries": write_sqls,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: first_attr,
            summary: format!(
                "Write without transaction on `{}`: wrote {} tables ({}) in autocommit mode",
                request.request.normalized_route,
                display_tables.len(),
                display_tables.join(", ")
            ),
            why: "Multiple tables were modified in autocommit mode, so a partial failure leaves inconsistent state.".to_owned(),
            fix_direction: "Wrap related multi-table writes inside a single BEGIN/COMMIT transaction.".to_owned(),
            evidence,
            first_seen_ts_ms: first_ts,
            last_seen_ts_ms: last_ts,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:r:{}", request.request.id),
            finding,
        })
    }
}

impl RequestRule for WriteWithoutTxRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_request(request, config)
            .map(|t| t.finding)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, QueryEvent};
    use crate::view::RequestAggregates;

    fn mk_req(queries: Vec<QueryEvent>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status: 201,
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

    fn mk_q(id: &str, sql: &str, tx: TxState, ts: i64) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: format!("fp-{id}"),
            param_count: 0,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("INSERT 0 1".to_owned()),
            rows_affected: Some(1),
            tx_state: tx,
            error_message: None,
            parse_failed: false,
            start_ts_ms: ts,
            end_ts_ms: ts + 5,
            duration_ms: 5,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_two_table_autocommit_writes() {
        let cfg = VeinConfig::default();
        let req = mk_req(vec![
            mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::Idle,
                110,
            ),
            mk_q(
                "q2",
                "INSERT INTO order_items (order_id) VALUES ($1)",
                TxState::Idle,
                120,
            ),
        ]);
        let findings = WriteWithoutTxRule.check(&req, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "write-without-tx");
        assert_eq!(findings[0].class, RuleClass::High);
    }

    #[test]
    fn allows_transactional_writes_and_ignores_session_table() {
        let cfg = VeinConfig::default();

        // Inside explicit transaction
        let tx_req = mk_req(vec![
            mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::InTransaction,
                110,
            ),
            mk_q(
                "q2",
                "INSERT INTO order_items (order_id) VALUES ($1)",
                TxState::InTransaction,
                120,
            ),
        ]);
        assert!(WriteWithoutTxRule.check(&tx_req, &cfg).is_empty());

        // Single business table + connect-pg-simple `session` table
        let session_req = mk_req(vec![
            mk_q(
                "q1",
                "INSERT INTO orders (id) VALUES ($1)",
                TxState::Idle,
                110,
            ),
            mk_q(
                "q2",
                "INSERT INTO session (sid, sess, expire) VALUES ($1, $2, $3)",
                TxState::Idle,
                120,
            ),
        ]);
        assert!(WriteWithoutTxRule.check(&session_req, &cfg).is_empty());
    }
}
