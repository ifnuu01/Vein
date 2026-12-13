//! Incremental settlement evaluation (`evaluate_tracked`) preserving exact v0.1 source keys
//! while running all Tier-1 rules via `check_tracked`.

use super::common::{TrackedFinding, sorted_effective_queries};
use super::{
    RequestRule, WindowRule, app_overhead, client_field_leak, double_submit, duplicate_fetch,
    is_rule_enabled, mass_write, n_plus_one, payload_bloat, runtime_ddl, sensitive_leak,
    side_effect_then_fail, slow_db, swallowed_error, tenant_filter_missing, tx_left_open,
    unauthenticated_mutation, unbounded_select, write_without_tx,
};
use crate::config::VeinConfig;
use crate::event::Attribution;
use crate::view::{RequestView, WindowView};

const LEGACY_REQUEST_RULE_IDS: [&str; 13] = [
    mass_write::RULE_ID,
    side_effect_then_fail::RULE_ID,
    swallowed_error::RULE_ID,
    client_field_leak::RULE_ID,
    write_without_tx::RULE_ID,
    tenant_filter_missing::RULE_ID,
    runtime_ddl::RULE_ID,
    unauthenticated_mutation::RULE_ID,
    sensitive_leak::RULE_ID,
    slow_db::RULE_ID,
    app_overhead::RULE_ID,
    unbounded_select::RULE_ID,
    payload_bloat::RULE_ID,
];

const LEGACY_WINDOW_RULE_IDS: [&str; 9] = [
    mass_write::RULE_ID,
    tenant_filter_missing::RULE_ID,
    double_submit::RULE_ID,
    tx_left_open::RULE_ID,
    runtime_ddl::RULE_ID,
    n_plus_one::RULE_ID,
    duplicate_fetch::RULE_ID,
    slow_db::RULE_ID,
    unbounded_select::RULE_ID,
];

pub(super) fn evaluate_tracked_request(
    req: &RequestView,
    request_rules: &[Box<dyn RequestRule>],
    config: &VeinConfig,
    out: &mut Vec<TrackedFinding>,
) {
    let route = &req.request.normalized_route;
    let queries = sorted_effective_queries(req);

    if is_rule_enabled(mass_write::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = mass_write::MassWriteRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(side_effect_then_fail::RULE_ID, config)
        && let Some(tf) =
            side_effect_then_fail::SideEffectThenFailRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(swallowed_error::RULE_ID, config)
        && let Some(tf) = swallowed_error::SwallowedErrorRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(client_field_leak::RULE_ID, config)
        && let Some(tf) = client_field_leak::ClientFieldLeakRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(write_without_tx::RULE_ID, config)
        && let Some(tf) = write_without_tx::WriteWithoutTxRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(tenant_filter_missing::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) =
                tenant_filter_missing::TenantFilterMissingRule.evaluate_query(q, route, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(runtime_ddl::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = runtime_ddl::RuntimeDdlRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(unauthenticated_mutation::RULE_ID, config)
        && let Some(tf) =
            unauthenticated_mutation::UnauthenticatedMutationRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(sensitive_leak::RULE_ID, config)
        && let Some(tf) = sensitive_leak::SensitiveLeakRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(slow_db::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = slow_db::SlowDbRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(app_overhead::RULE_ID, config)
        && let Some(tf) = app_overhead::AppOverheadRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(unbounded_select::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = unbounded_select::UnboundedSelectRule.evaluate_query(q, route, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(payload_bloat::RULE_ID, config)
        && let Some(tf) = payload_bloat::PayloadBloatRule.evaluate_request(req, config)
    {
        out.push(tf);
    }

    for rule in request_rules {
        let id = rule.id();
        if !LEGACY_REQUEST_RULE_IDS.contains(&id) && is_rule_enabled(id, config) {
            out.extend(rule.check_tracked(req, config));
        }
    }
}

pub(super) fn evaluate_tracked_window(
    window: &WindowView,
    window_rules: &[Box<dyn WindowRule>],
    config: &VeinConfig,
    out: &mut Vec<TrackedFinding>,
) {
    let bg_queries = window.background_queries();
    let bg_route = Attribution::Background.as_str();

    if is_rule_enabled(mass_write::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) = mass_write::MassWriteRule.evaluate_query(q, bg_route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(tenant_filter_missing::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) =
                tenant_filter_missing::TenantFilterMissingRule.evaluate_query(q, bg_route, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(double_submit::RULE_ID, config) {
        out.extend(double_submit::DoubleSubmitRule.evaluate_window(window, config));
    }
    if is_rule_enabled(tx_left_open::RULE_ID, config) {
        out.extend(tx_left_open::TxLeftOpenRule.evaluate_window(window, config));
    }
    if is_rule_enabled(runtime_ddl::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) = runtime_ddl::RuntimeDdlRule.evaluate_query(q, bg_route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(n_plus_one::RULE_ID, config) {
        out.extend(n_plus_one::NPlusOneRule.evaluate_window(window, config));
    }
    if is_rule_enabled(duplicate_fetch::RULE_ID, config) {
        out.extend(duplicate_fetch::DuplicateFetchRule.evaluate_window(window, config));
    }
    if is_rule_enabled(slow_db::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) = slow_db::SlowDbRule.evaluate_query(q, bg_route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(unbounded_select::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) =
                unbounded_select::UnboundedSelectRule.evaluate_query(q, bg_route, config)
            {
                out.push(tf);
            }
        }
    }

    for rule in window_rules {
        let id = rule.id();
        if !LEGACY_WINDOW_RULE_IDS.contains(&id) && is_rule_enabled(id, config) {
            out.extend(rule.check_tracked(window, config));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::VeinConfig;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::rules::{RuleEngine, is_rule_enabled};
    use crate::view::{RequestAggregates, RequestView, WindowView};
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn is_rule_enabled_enforces_disable_over_strict_enable_and_packs() {
        let mut cfg = VeinConfig::default();
        assert!(!is_rule_enabled("missing-idempotency-key", &cfg));
        assert!(is_rule_enabled("oversized-request-body", &cfg));

        cfg.rules.enable = vec!["missing-idempotency-key".to_owned()];
        assert!(is_rule_enabled("missing-idempotency-key", &cfg));

        cfg.rules.disable = vec!["missing-idempotency-key".to_owned()];
        cfg.rules.strict = true;
        cfg.rules.packs = vec!["all".to_owned()];
        assert!(!is_rule_enabled("missing-idempotency-key", &cfg));

        let mut pack_cfg = VeinConfig::default();
        pack_cfg.rules.packs = vec!["integrity".to_owned()];
        assert!(is_rule_enabled("missing-idempotency-key", &pack_cfg));
    }

    #[test]
    fn evaluate_tracked_fires_tier1_rules_with_method_and_source_key() {
        let cfg = VeinConfig::default();
        let rv = RequestView {
            request: HttpEvent {
                id: "req-ov".to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: "POST".to_owned(),
                path: "/api/import".to_owned(),
                normalized_route: "/api/import".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 200,
                duration_ms: 100,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta {
                    body_bytes: 2_000_000,
                    ..IngestMeta::default()
                },
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        };
        let win = WindowView {
            window_start_ms: 0,
            window_end_ms: 500,
            requests: vec![rv],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };

        let tracked = RuleEngine::new().evaluate_tracked(&win, &cfg);
        let item = tracked
            .iter()
            .find(|t| t.finding.rule_id == "oversized-request-body")
            .expect("expected oversized-request-body via evaluate_tracked");
        assert_eq!(item.finding.method, "POST");
        assert!(
            item.source_key
                .starts_with("oversized-request-body:req-ov:")
        );
    }

    #[test]
    fn stamps_distinct_method_and_id_for_get_and_post_on_same_path() {
        let mk = |id: &str, method: &str, status: u16| RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: Some("cap-1".to_owned()),
                method: method.to_owned(),
                path: "/api/orders".to_owned(),
                normalized_route: "/api/orders".to_owned(),
                query_string: None,
                status,
                start_ts_ms: 100,
                end_ts_ms: 250,
                duration_ms: 150,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: Some(r#"{"vendor_cost":99}"#.to_owned()),
                request_meta: IngestMeta {
                    json_key_paths: Vec::new(),
                    ..IngestMeta::default()
                },
                response_meta: IngestMeta {
                    json_key_paths: vec!["vendor_cost".to_owned()],
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: Default::default(),
            aggregates: RequestAggregates {
                http_total_ms: 150,
                db_total_ms: 0,
                query_count: 0,
                rows_read: 0,
                rows_written: 0,
                final_tx_state: crate::event::TxState::Idle,
            },
        };

        let window = WindowView {
            window_start_ms: 0,
            window_end_ms: 1_000,
            requests: vec![mk("r1", "GET", 200), mk("r2", "POST", 201)],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: Default::default(),
            attribution_details: Default::default(),
        };

        let mut cfg = VeinConfig::default();
        cfg.client_facing.routes = vec!["/api/orders".to_owned()];
        cfg.client_facing.forbidden_fields = vec!["vendor_cost".to_owned()];

        let findings = RuleEngine::new().evaluate(&window, &cfg);
        let leaks: Vec<&crate::event::Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "client-field-leak")
            .collect();
        assert_eq!(leaks.len(), 2);
        assert_ne!(leaks[0].id, leaks[1].id);
        let endpoints: Vec<String> = leaks.iter().map(|f| f.endpoint()).collect();
        assert!(endpoints.contains(&"GET /api/orders".to_owned()));
        assert!(endpoints.contains(&"POST /api/orders".to_owned()));
    }
}
