//! `mass-assignment-candidate` (Critical): `POST`/`PUT`/`PATCH` on a non-admin route carrying privileged JSON keys and executing a non-ignored write query.

use super::RequestRule;
use super::common::{
    FindingInput, build_finding, is_admin_route, is_non_ignored_write_query,
    json_key_path_matches_any, resolve_query_facts, sorted_effective_queries,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "mass-assignment-candidate";

const PRIVILEGED_KEYS: [&str; 15] = [
    "role",
    "roles",
    "isadmin",
    "admin",
    "permissions",
    "verified",
    "isverified",
    "tier",
    "plan",
    "balance",
    "credit",
    "credits",
    "tenantid",
    "orgid",
    "organizationid",
];

/// Detects potential mass assignment when non-admin `POST`/`PUT`/`PATCH` requests accept
/// privileged JSON keys and execute non-ignored DB writes.
#[derive(Debug, Clone, Copy, Default)]
pub struct MassAssignmentRule;

impl RequestRule for MassAssignmentRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let method = request.request.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            return Vec::new();
        }
        if is_admin_route(&request.request.normalized_route, &request.request.path) {
            return Vec::new();
        }

        let matched_keys: Vec<&str> = request
            .request
            .request_meta
            .json_key_paths
            .iter()
            .filter(|p| json_key_path_matches_any(p, &PRIVILEGED_KEYS))
            .map(String::as_str)
            .collect();
        if matched_keys.is_empty() {
            return Vec::new();
        }

        let write_queries: Vec<(&str, &str)> = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| {
                let facts = resolve_query_facts(q);
                is_non_ignored_write_query(q, facts.as_deref(), config)
            })
            .map(|q| (q.id.as_str(), q.sql_normalized.as_str()))
            .collect();
        if write_queries.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "method": method,
            "path": request.request.path,
            "privileged_keys": matched_keys,
            "write_query_ids": write_queries.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Mass assignment candidate on `{} {}`: privileged keys ({}) persisted to DB",
                method,
                request.request.normalized_route,
                matched_keys.join(", ")
            ),
            why: "Accepting privileged fields like role, permissions, or tenant_id on a non-admin write endpoint risks privilege escalation.".to_owned(),
            fix_direction: "Bind request payloads through an explicit allowlisted DTO/schema instead of passing raw request JSON directly to ORM writes.".to_owned(),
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

    fn mk_req(
        method: &str,
        path: &str,
        key_paths: Vec<&str>,
        queries: Vec<QueryEvent>,
    ) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: method.to_owned(),
                path: path.to_owned(),
                normalized_route: path.to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta {
                    json_key_paths: key_paths.into_iter().map(ToOwned::to_owned).collect(),
                    ..IngestMeta::default()
                },
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries,
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    fn mk_write(id: &str, sql: &str) -> QueryEvent {
        QueryEvent {
            id: id.to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: Some("r1".to_owned()),
            attribution: Attribution::Exact,
            sql_normalized: sql.to_owned(),
            sql_fingerprint: "fp1".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("UPDATE 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 110,
            end_ts_ms: 120,
            duration_ms: 10,
            traceparent: None,
            meta: IngestMeta::default(),
        }
    }

    #[test]
    fn flags_nested_privileged_keys_on_non_admin_write() {
        let cfg = VeinConfig::default();
        let tp = mk_req(
            "PATCH",
            "/api/profile",
            vec!["data.user.is_admin", "items[].role"],
            vec![mk_write("q1", "UPDATE users SET role = $1 WHERE id = $2")],
        );
        assert_eq!(MassAssignmentRule.check(&tp, &cfg).len(), 1);
    }

    #[test]
    fn respects_admin_route_get_method_and_ignored_tables() {
        let cfg = VeinConfig::default();

        let admin_route = mk_req(
            "PATCH",
            "/admin/users/42",
            vec!["role"],
            vec![mk_write("q2", "UPDATE users SET role = $1 WHERE id = $2")],
        );
        assert!(MassAssignmentRule.check(&admin_route, &cfg).is_empty());

        let get_req = mk_req(
            "GET",
            "/api/profile",
            vec!["is_admin"],
            vec![mk_write("q3", "UPDATE users SET role = $1 WHERE id = $2")],
        );
        assert!(MassAssignmentRule.check(&get_req, &cfg).is_empty());

        let ignored_write = mk_req(
            "POST",
            "/api/login",
            vec!["role"],
            vec![mk_write(
                "q4",
                "UPDATE sessions SET data = $1 WHERE id = $2",
            )],
        );
        assert!(MassAssignmentRule.check(&ignored_write, &cfg).is_empty());

        let safe_keys = mk_req(
            "POST",
            "/api/profile",
            vec!["display_name", "avatar_url"],
            vec![mk_write("q5", "UPDATE users SET name = $1 WHERE id = $2")],
        );
        assert!(MassAssignmentRule.check(&safe_keys, &cfg).is_empty());
    }
}
