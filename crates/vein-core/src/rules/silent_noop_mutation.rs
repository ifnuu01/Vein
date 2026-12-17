//! `silent-noop-mutation` (High): PUT/PATCH/DELETE returns 200/204 while UPDATE/DELETE affected 0 rows.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_non_ignored_write_query, query_evidence_object,
    resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, QueryEvent, RuleClass};
use crate::sql::StatementKind;
use crate::view::{RequestView, classify_query_rows};
use serde_json::json;

pub const RULE_ID: &str = "silent-noop-mutation";

/// Detects PUT/PATCH/DELETE endpoints returning 200/204 when all executed UPDATE/DELETE queries matched 0 rows.
#[derive(Debug, Clone, Copy, Default)]
pub struct SilentNoopMutationRule;

impl RequestRule for SilentNoopMutationRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        let method = http.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "PUT" | "PATCH" | "DELETE")
            || !matches!(http.status, 200 | 204)
        {
            return Vec::new();
        }

        let mut target_mutations: Vec<&QueryEvent> = Vec::new();
        let mut saw_positive_write = false;

        for q in sorted_effective_queries(request) {
            if q.error_message.is_some() {
                continue;
            }
            let facts = resolve_query_facts(q);
            if !is_non_ignored_write_query(q, facts.as_deref(), config) {
                continue;
            }

            let sql_lower = q.sql_normalized.to_ascii_lowercase();
            let is_update_or_delete = match facts.as_deref().map(|f| f.kind) {
                Some(StatementKind::Update | StatementKind::Delete) => true,
                Some(StatementKind::Insert) => {
                    let (_, written) = classify_query_rows(q);
                    if written > 0 {
                        saw_positive_write = true;
                    }
                    false
                }
                _ => false,
            };

            if !is_update_or_delete || sql_lower.contains("on conflict") {
                continue;
            }

            let (_, rows_written) = classify_query_rows(q);
            if rows_written > 0 || q.rows_affected.is_none() {
                saw_positive_write = true;
                continue;
            }
            if q.rows_affected == Some(0) {
                target_mutations.push(q);
            }
        }

        if saw_positive_write || target_mutations.is_empty() {
            return Vec::new();
        }

        let first = target_mutations[0];
        let mut evidence = query_evidence_object(first, &http.normalized_route, Some(0));
        evidence.insert("http_status".to_owned(), json!(http.status));
        evidence.insert(
            "noop_query_ids".to_owned(),
            json!(
                target_mutations
                    .iter()
                    .map(|q| q.id.as_str())
                    .collect::<Vec<_>>()
            ),
        );

        vec![build_finding(FindingInput {
            capture_id: http.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: http.normalized_route.clone(),
            sql_fingerprint: first.sql_fingerprint.clone(),
            attribution: Some(first.attribution),
            summary: format!(
                "Silent no-op mutation on `{method} {}`: DB modified 0 rows but returned HTTP {}",
                http.normalized_route, http.status
            ),
            why: "Returning HTTP 200/204 when an UPDATE or DELETE affected 0 rows silently hides missing records, stale IDs, or broken WHERE predicates.".to_owned(),
            fix_direction: "Assert `rowCount > 0` (or use `.returning(...)`) and return HTTP 404/409 when no target row matched.".to_owned(),
            evidence: serde_json::Value::Object(evidence),
            first_seen_ts_ms: first.start_ts_ms,
            last_seen_ts_ms: first.end_ts_ms,
        })]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(
        method: &str,
        status: u16,
        sql: &str,
        rows_affected: Option<u64>,
        tag: Option<&str>,
    ) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: method.to_owned(),
                path: "/api/orders/999".to_owned(),
                normalized_route: "/api/orders/:id".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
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
                param_count: 1,
                param_types: None,
                params_redacted: Vec::new(),
                command_tag: tag.map(ToOwned::to_owned),
                rows_affected,
                tx_state: TxState::Idle,
                error_message: None,
                parse_failed: false,
                start_ts_ms: 110,
                end_ts_ms: 130,
                duration_ms: 20,
                traceparent: None,
                meta: IngestMeta::default(),
            }],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn triggers_on_patch_200_with_zero_rows_affected() {
        let rv = mk_req(
            "PATCH",
            200,
            "UPDATE orders SET status = $1 WHERE id = $2",
            Some(0),
            Some("UPDATE 0"),
        );
        let findings = SilentNoopMutationRule.check(&rv, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);
    }

    #[test]
    fn does_not_trigger_on_404_post_positive_rows_or_unknown_rows() {
        let not_found = mk_req(
            "PATCH",
            404,
            "UPDATE orders SET status = $1 WHERE id = $2",
            Some(0),
            Some("UPDATE 0"),
        );
        assert!(
            SilentNoopMutationRule
                .check(&not_found, &VeinConfig::default())
                .is_empty()
        );

        let updated = mk_req(
            "PATCH",
            200,
            "UPDATE orders SET status = $1 WHERE id = $2",
            Some(1),
            Some("UPDATE 1"),
        );
        assert!(
            SilentNoopMutationRule
                .check(&updated, &VeinConfig::default())
                .is_empty()
        );

        let post = mk_req(
            "POST",
            200,
            "UPDATE orders SET status = $1 WHERE id = $2",
            Some(0),
            Some("UPDATE 0"),
        );
        assert!(
            SilentNoopMutationRule
                .check(&post, &VeinConfig::default())
                .is_empty()
        );

        let unknown = mk_req(
            "DELETE",
            204,
            "DELETE FROM orders WHERE id = $1",
            None,
            None,
        );
        assert!(
            SilentNoopMutationRule
                .check(&unknown, &VeinConfig::default())
                .is_empty()
        );
    }
}
