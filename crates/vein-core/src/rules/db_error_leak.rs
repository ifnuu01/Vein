//! `db-error-leak-in-response` (High): DB error paired with 4xx/5xx response exposing internal stack/SQL/PG keys.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_4xx_or_5xx, json_key_path_matches_any, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "db-error-leak-in-response";

const LEAK_KEYS: [&str; 8] = [
    "stack",
    "stacktrace",
    "trace",
    "sql",
    "pgcode",
    "constraint",
    "detail",
    "pgerror",
];

/// Detects 4xx/5xx responses carrying database/debug metadata keys after a SQL query error.
#[derive(Debug, Clone, Copy, Default)]
pub struct DbErrorLeakRule;

impl RequestRule for DbErrorLeakRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, _config: &VeinConfig) -> Vec<Finding> {
        if !is_4xx_or_5xx(request.request.status) {
            return Vec::new();
        }

        let err_queries: Vec<&str> = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| q.error_message.is_some())
            .map(|q| q.id.as_str())
            .collect();
        if err_queries.is_empty() {
            return Vec::new();
        }

        let leaked_keys: Vec<&str> = request
            .request
            .response_meta
            .json_key_paths
            .iter()
            .filter(|p| json_key_path_matches_any(p, &LEAK_KEYS))
            .map(String::as_str)
            .collect();
        if leaked_keys.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "http_status": request.request.status,
            "leaked_keys": leaked_keys,
            "error_query_ids": err_queries,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Database error details leaked on `{}` (HTTP {}): keys [{}]",
                request.request.normalized_route,
                request.request.status,
                leaked_keys.join(", ")
            ),
            why: "Returning internal SQL statements, Postgres error codes, constraints, or stack traces in HTTP error responses exposes schema and implementation internals.".to_owned(),
            fix_direction: "Log full DB error details server-side and return a sanitized error code and generic message to clients.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, QueryEvent, TxState};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(status: u16, resp_keys: Vec<&str>, has_db_err: bool) -> RequestView {
        let mut q = QueryEvent {
            id: "q1".to_owned(),
            capture_id: None,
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
            error_message: if has_db_err {
                Some("duplicate key value violates unique constraint".to_owned())
            } else {
                None
            },
            parse_failed: false,
            start_ts_ms: 105,
            end_ts_ms: 115,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        };
        if !has_db_err {
            q.tx_state = TxState::Idle;
        }
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "POST".to_owned(),
                path: "/api/users".to_owned(),
                normalized_route: "/api/users".to_owned(),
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
                response_meta: IngestMeta {
                    json_key_paths: resp_keys.into_iter().map(ToOwned::to_owned).collect(),
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: vec![q],
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_db_error_leak_on_4xx_5xx() {
        let cfg = VeinConfig::default();
        let tp = mk_req(500, vec!["error.pg_code", "error.detail", "stack"], true);
        assert_eq!(DbErrorLeakRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn skips_sanitized_errors_or_200_or_missing_db_error() {
        let cfg = VeinConfig::default();

        let clean_error = mk_req(422, vec!["message", "code"], true);
        assert!(DbErrorLeakRule.check(&clean_error, &cfg).is_empty());

        let no_db_err = mk_req(500, vec!["trace"], false);
        assert!(DbErrorLeakRule.check(&no_db_err, &cfg).is_empty());

        let status_200 = mk_req(200, vec!["detail"], true);
        assert!(DbErrorLeakRule.check(&status_200, &cfg).is_empty());
    }
}
