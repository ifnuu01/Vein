//! `unauthenticated-mutation` (High): `POST`/`PUT`/`PATCH`/`DELETE` returning 2xx without Authorization/Cookie, unless `allow`ed.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, allow_entry_matches, build_finding, has_any_route_segment, is_2xx,
};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "unauthenticated-mutation";

const PUBLIC_AUTH_SEGMENTS: [&str; 16] = [
    "login",
    "signin",
    "sign-in",
    "register",
    "signup",
    "sign-up",
    "logout",
    "signout",
    "forgot-password",
    "reset-password",
    "oauth",
    "callback",
    "token",
    "refresh",
    "verify-email",
    "magic-link",
];

/// Detects `2xx` HTTP mutations (`POST`/`PUT`/`PATCH`/`DELETE`) lacking `Authorization` or `Cookie`,
/// unless explicitly listed in `allow.unauthenticated_mutation`.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnauthenticatedMutationRule;

impl UnauthenticatedMutationRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if !is_mutation_method(&request.request.method) || !is_2xx(request.request.status) {
            return None;
        }
        if is_public_auth_route(&request.request.normalized_route, &request.request.path) {
            return None;
        }

        let has_auth_header = request.request.request_headers.iter().any(|(name, val)| {
            (name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie"))
                && !val.trim().is_empty()
        });
        if has_auth_header {
            return None;
        }

        let is_allowed = config.allow.unauthenticated_mutation.iter().any(|entry| {
            allow_entry_matches(
                entry,
                &request.request.method,
                &request.request.normalized_route,
                &request.request.path,
            )
        });
        if is_allowed {
            return None;
        }

        let evidence = json!({
            "method": request.request.method,
            "http_status": request.request.status,
            "path": request.request.path,
            "has_authorization": false,
            "has_cookie": false,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Unauthenticated {} {} returned HTTP {} without Authorization or Cookie",
                request.request.method, request.request.normalized_route, request.request.status
            ),
            why: "A state-changing endpoint succeeded with 2xx without an Authorization or Cookie header.".to_owned(),
            fix_direction: "Require authentication middleware on the route, or allowlist intentionally public routes under `allow.unauthenticated_mutation`.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:r:{}", request.request.id),
            finding,
        })
    }
}

fn is_mutation_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

fn is_public_auth_route(normalized_route: &str, raw_path: &str) -> bool {
    has_any_route_segment(normalized_route, raw_path, &PUBLIC_AUTH_SEGMENTS)
}

impl RequestRule for UnauthenticatedMutationRule {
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
    fn flags_unauthenticated_post_and_respects_allow_and_headers() {
        let mut cfg = VeinConfig::default();
        cfg.allow.unauthenticated_mutation = vec![
            "POST /api/login".to_owned(),
            "POST /api/webhooks/**".to_owned(),
        ];

        let unauth = mk_req("POST", "/api/orders", 201, vec![]);
        assert_eq!(UnauthenticatedMutationRule.check(&unauth, &cfg).len(), 1);

        let login = mk_req("POST", "/api/login", 200, vec![]);
        assert!(UnauthenticatedMutationRule.check(&login, &cfg).is_empty());

        let webhook = mk_req("POST", "/api/webhooks/stripe/events", 200, vec![]);
        assert!(UnauthenticatedMutationRule.check(&webhook, &cfg).is_empty());

        let with_auth = mk_req(
            "DELETE",
            "/api/orders/1",
            204,
            vec![("authorization", "[REDACTED]")],
        );
        assert!(
            UnauthenticatedMutationRule
                .check(&with_auth, &cfg)
                .is_empty()
        );

        let rejected_401 = mk_req("POST", "/api/orders", 401, vec![]);
        assert!(
            UnauthenticatedMutationRule
                .check(&rejected_401, &cfg)
                .is_empty()
        );
    }

    #[test]
    fn skips_public_auth_endpoints_such_as_login_and_signup() {
        let cfg = VeinConfig::default();

        for route in [
            "/api/auth/login",
            "/api/signup",
            "/oauth/callback",
            "/api/token/refresh",
        ] {
            let req = mk_req("POST", route, 200, vec![]);
            assert!(
                UnauthenticatedMutationRule.check(&req, &cfg).is_empty(),
                "expected {route} not to trigger unauthenticated-mutation"
            );
        }

        let cart_del = mk_req("DELETE", "/api/cart", 204, vec![]);
        assert_eq!(UnauthenticatedMutationRule.check(&cart_del, &cfg).len(), 1);
    }
}
