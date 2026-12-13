//! `unauthenticated-admin-route` (Critical): `GET`/`HEAD` (2xx) to admin/ops routes without `Authorization` or `Cookie`.

use super::RequestRule;
use super::common::{
    FindingInput, allow_entry_matches, build_finding, has_non_empty_header, is_2xx, is_admin_route,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "unauthenticated-admin-route";

/// Detects `2xx` `GET`/`HEAD` access to admin/internal/ops/debug/backoffice routes lacking
/// `Authorization` or `Cookie`, unless explicitly allowed in `allow.unauthenticated_admin`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnauthenticatedAdminRule;

impl RequestRule for UnauthenticatedAdminRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        let method = request.request.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD") || !is_2xx(request.request.status) {
            return Vec::new();
        }
        if !is_admin_route(&request.request.normalized_route, &request.request.path) {
            return Vec::new();
        }

        let has_auth = has_non_empty_header(&request.request.request_headers, "authorization")
            || has_non_empty_header(&request.request.request_headers, "cookie");
        if has_auth {
            return Vec::new();
        }

        let is_allowed = config.allow.unauthenticated_admin.iter().any(|entry| {
            allow_entry_matches(
                entry,
                &request.request.method,
                &request.request.normalized_route,
                &request.request.path,
            )
        });
        if is_allowed {
            return Vec::new();
        }

        let evidence = json!({
            "method": method,
            "http_status": request.request.status,
            "path": request.request.path,
            "has_authorization": false,
            "has_cookie": false,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Unauthenticated admin route `{} {}` returned HTTP {}",
                method, request.request.normalized_route, request.request.status
            ),
            why: "An administrative or internal diagnostic endpoint succeeded without Authorization or Cookie credentials (Broken Function Level Authorization).".to_owned(),
            fix_direction: "Enforce authentication and role/admin authorization middleware on admin/ops/debug routes, or allowlist public health checks in `allow.unauthenticated_admin`.".to_owned(),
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
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(method: &str, path: &str, status: u16, headers: Vec<(&str, &str)>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: method.to_owned(),
                path: path.to_owned(),
                normalized_route: path.to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_get_head_admin_2xx_without_auth() {
        let cfg = VeinConfig::default();
        let tp_get = mk_req("GET", "/admin/users", 200, vec![]);
        assert_eq!(UnauthenticatedAdminRule.check(&tp_get, &cfg).len(), 1);

        let tp_head = mk_req("HEAD", "/ops/metrics", 204, vec![]);
        assert_eq!(UnauthenticatedAdminRule.check(&tp_head, &cfg).len(), 1);
    }

    #[test]
    fn ignores_post_authenticated_401_and_allowlisted_admin_routes() {
        let mut cfg = VeinConfig::default();
        cfg.allow.unauthenticated_admin = vec!["GET /internal/health".to_owned()];

        let post_login = mk_req("POST", "/admin/login", 200, vec![]);
        assert!(UnauthenticatedAdminRule.check(&post_login, &cfg).is_empty());

        let with_auth = mk_req(
            "GET",
            "/backoffice/audit",
            200,
            vec![("Authorization", "[REDACTED]")],
        );
        assert!(UnauthenticatedAdminRule.check(&with_auth, &cfg).is_empty());

        let allowed = mk_req("GET", "/internal/health", 200, vec![]);
        assert!(UnauthenticatedAdminRule.check(&allowed, &cfg).is_empty());

        let unauthorized = mk_req("GET", "/debug/vars", 401, vec![]);
        assert!(
            UnauthenticatedAdminRule
                .check(&unauthorized, &cfg)
                .is_empty()
        );
    }
}
