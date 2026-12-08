//! `client-field-leak` (Critical): client-facing response exposes `forbidden_fields` at any JSON depth.

use super::RequestRule;
use super::common::{
    FindingInput, TrackedFinding, build_finding, normalize_field_name, route_matches_pattern,
};
use crate::config::{FieldMatchMode, VeinConfig};
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "client-field-leak";

/// Detects forbidden internal fields in `client_facing` route responses using `json_key_paths`
/// (storing only key paths, never values).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientFieldLeakRule;

impl ClientFieldLeakRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        if config.client_facing.routes.is_empty()
            || config.client_facing.forbidden_fields.is_empty()
        {
            return None;
        }

        let is_client_route = config.client_facing.routes.iter().any(|pattern| {
            route_matches_pattern(
                pattern,
                &request.request.normalized_route,
                &request.request.path,
            )
        });
        if !is_client_route {
            return None;
        }

        let leaked_paths = find_leaked_paths(
            &request.request.response_meta.json_key_paths,
            &config.client_facing.forbidden_fields,
            config.client_facing.match_mode,
        );
        if leaked_paths.is_empty() {
            return None;
        }

        let evidence = json!({
            "leaked_paths": leaked_paths,
            "match_mode": match config.client_facing.match_mode {
                FieldMatchMode::Normalized => "normalized",
                FieldMatchMode::Exact => "exact",
            },
            "http_status": request.request.status,
            "scan_truncated": request.request.response_meta.scan_truncated,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Critical,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Client-facing field leak on `{}`: exposed {}",
                request.request.normalized_route,
                leaked_paths.join(", ")
            ),
            why: "Internal or margin-sensitive fields were serialized into a client-facing JSON response.".to_owned(),
            fix_direction: "Project explicit public DTO fields in the query/serializer and strip forbidden fields.".to_owned(),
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

fn find_leaked_paths(
    json_key_paths: &[String],
    forbidden_fields: &[String],
    mode: FieldMatchMode,
) -> Vec<String> {
    let pre_normalized: Vec<(bool, String)> = forbidden_fields
        .iter()
        .map(|f| {
            let has_dot = f.contains('.');
            let norm = match mode {
                FieldMatchMode::Exact => f.clone(),
                FieldMatchMode::Normalized => normalize_field_name(f),
            };
            (has_dot, norm)
        })
        .collect();

    let mut leaked = Vec::new();
    for path in json_key_paths {
        if path_matches_any_forbidden(path, &pre_normalized, mode) {
            leaked.push(path.clone());
        }
    }
    leaked
}

fn path_matches_any_forbidden(
    path: &str,
    forbidden_fields: &[(bool, String)],
    mode: FieldMatchMode,
) -> bool {
    for (has_dot, forbidden) in forbidden_fields {
        if *has_dot && field_eq(path, forbidden, mode) {
            return true;
        }

        for raw_seg in path.split('.') {
            let seg = raw_seg.trim_end_matches("[]");
            if !seg.is_empty() && field_eq(seg, forbidden, mode) {
                return true;
            }
        }
    }
    false
}

fn field_eq(candidate: &str, target: &str, mode: FieldMatchMode) -> bool {
    match mode {
        FieldMatchMode::Exact => candidate == target,
        FieldMatchMode::Normalized => candidate
            .chars()
            .filter(|&c| c != '_' && c != '-')
            .map(|c| c.to_ascii_lowercase())
            .eq(target.chars()),
    }
}

impl RequestRule for ClientFieldLeakRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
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
    use crate::config::ClientFacingConfig;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(path: &str, key_paths: Vec<&str>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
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
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta {
                    json_key_paths: key_paths.into_iter().map(ToOwned::to_owned).collect(),
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn detects_nested_and_normalized_leaks_and_respects_exact_mode() {
        let mut cfg = VeinConfig {
            client_facing: ClientFacingConfig {
                routes: vec!["/api/portal/**".to_owned()],
                forbidden_fields: vec!["vendorCost".to_owned(), "margin".to_owned()],
                match_mode: FieldMatchMode::Normalized,
            },
            ..VeinConfig::default()
        };

        let req = mk_req(
            "/api/portal/orders/1",
            vec!["id", "items[].vendor_cost", "meta.Vendor-Cost"],
        );
        let findings = ClientFieldLeakRule.check(&req, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].evidence["leaked_paths"],
            json!(["items[].vendor_cost", "meta.Vendor-Cost"])
        );

        // With exact mode, `vendor_cost` does NOT match `vendorCost`, only exact `vendorCost` matches.
        cfg.client_facing.match_mode = FieldMatchMode::Exact;
        assert!(ClientFieldLeakRule.check(&req, &cfg).is_empty());

        let exact_req = mk_req("/api/portal/orders/1", vec!["items[].vendorCost"]);
        assert_eq!(ClientFieldLeakRule.check(&exact_req, &cfg).len(), 1);
    }

    #[test]
    fn skips_non_client_facing_routes_and_clean_responses() {
        let cfg = VeinConfig {
            client_facing: ClientFacingConfig {
                routes: vec!["/api/portal/**".to_owned()],
                forbidden_fields: vec!["vendorCost".to_owned()],
                match_mode: FieldMatchMode::Normalized,
            },
            ..VeinConfig::default()
        };

        let admin_req = mk_req("/api/admin/orders", vec!["items[].vendorCost"]);
        assert!(ClientFieldLeakRule.check(&admin_req, &cfg).is_empty());

        let clean_portal = mk_req("/api/portal/orders", vec!["id", "items[].publicPrice"]);
        assert!(ClientFieldLeakRule.check(&clean_portal, &cfg).is_empty());
    }
}
