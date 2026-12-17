//! `db-constraint-unhandled-500` (High): HTTP 5xx triggered by an unhandled DB constraint or input syntax error.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_5xx, query_evidence_object, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "db-constraint-unhandled-500";

const CONSTRAINT_MARKERS: [&str; 13] = [
    "duplicate key",
    "unique constraint",
    "foreign key constraint",
    "not-null constraint",
    "null value in column",
    "check constraint",
    "invalid input syntax",
    "value too long",
    "23505",
    "23503",
    "23502",
    "23514",
    "22p02",
];

/// Detects HTTP 5xx responses caused by unhandled DB constraint/validation errors (`23505`, `23503`, `22P02`, etc.).
#[derive(Debug, Clone, Copy, Default)]
pub struct DbConstraintUnhandled500Rule;

impl RequestRule for DbConstraintUnhandled500Rule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        let http = &request.request;
        if !is_5xx(http.status) {
            return Vec::new();
        }

        for q in sorted_effective_queries(request) {
            let Some(err_msg) = q.error_message.as_deref() else {
                continue;
            };
            let lower = err_msg.to_ascii_lowercase();
            let Some(matched_marker) = CONSTRAINT_MARKERS
                .iter()
                .copied()
                .find(|marker| lower.contains(marker))
            else {
                continue;
            };

            let mut evidence = query_evidence_object(q, &http.normalized_route, q.rows_affected);
            evidence.insert("http_status".to_owned(), json!(http.status));
            evidence.insert(
                "matched_constraint_marker".to_owned(),
                json!(matched_marker),
            );

            return vec![build_finding(FindingInput {
                capture_id: http.capture_id.clone(),
                rule_id: RULE_ID,
                class: RuleClass::High,
                route: http.normalized_route.clone(),
                sql_fingerprint: q.sql_fingerprint.clone(),
                attribution: Some(q.attribution),
                summary: format!(
                    "Unhandled DB constraint (`{matched_marker}`) leaked as HTTP {} on `{}`",
                    http.status, http.normalized_route
                ),
                why: "Database constraint or type-cast errors (duplicate keys, FK violations, invalid UUIDs) fell through as HTTP 5xx instead of explicit 400/409/422 client errors.".to_owned(),
                fix_direction: "Validate inputs earlier and map DB SQLSTATEs (`23505` -> 409, `23503`/`22P02` -> 400/422) cleanly.".to_owned(),
                evidence: serde_json::Value::Object(evidence),
                first_seen_ts_ms: q.start_ts_ms,
                last_seen_ts_ms: q.end_ts_ms,
            })];
        }

        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, err: Option<&str>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "POST".to_owned(),
                path: "/api/users".to_owned(),
                normalized_route: "/api/users".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 140,
                duration_ms: 40,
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
                sql_normalized: "INSERT INTO users (email) VALUES ($1)".to_owned(),
                sql_fingerprint: "fp1".to_owned(),
                param_count: 1,
                param_types: None,
                params_redacted: Vec::new(),
                command_tag: None,
                rows_affected: None,
                tx_state: TxState::Failed,
                error_message: err.map(ToOwned::to_owned),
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
    fn triggers_on_500_with_constraint_or_syntax_error() {
        let dup = mk_req(
            500,
            Some("duplicate key value violates unique constraint \"users_email_key\""),
        );
        let findings = DbConstraintUnhandled500Rule.check(&dup, &VeinConfig::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].class, RuleClass::High);

        let uuid_err = mk_req(
            500,
            Some("ERROR: invalid input syntax for type uuid (22P02)"),
        );
        assert_eq!(
            DbConstraintUnhandled500Rule
                .check(&uuid_err, &VeinConfig::default())
                .len(),
            1
        );
    }

    #[test]
    fn does_not_trigger_on_handled_4xx_or_non_constraint_500() {
        let handled = mk_req(409, Some("duplicate key value violates unique constraint"));
        assert!(
            DbConstraintUnhandled500Rule
                .check(&handled, &VeinConfig::default())
                .is_empty()
        );

        let infra = mk_req(500, Some("connection reset by peer"));
        assert!(
            DbConstraintUnhandled500Rule
                .check(&infra, &VeinConfig::default())
                .is_empty()
        );
    }
}
