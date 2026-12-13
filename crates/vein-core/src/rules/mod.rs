//! Deterministic runtime rule engine (Critical -> High -> Performance) and `vein.yml` contract.
//!
//! All rules in this module are pure, sub-millisecond, and strictly free of OS-specific APIs.

pub mod app_overhead;
pub mod client_field_leak;
mod common;
mod dedup;
pub mod deep_offset;
pub mod double_submit;
pub mod duplicate_fetch;
pub mod for_update_contention;
pub mod http_security_headers;
pub mod leading_wildcard_like;
pub mod mass_write;
pub mod n_plus_one;
pub mod payload_bloat;
pub mod runtime_ddl;
pub mod select_star;
pub mod sensitive_leak;
pub mod side_effect_then_fail;
pub mod slow_db;
pub mod swallowed_error;
pub mod tenant_filter_missing;
pub mod tx_left_open;
pub mod unauthenticated_mutation;
pub mod unbounded_select;
pub mod unindexed_jsonb;
pub mod unparameterized_sql;
pub mod write_without_tx;

pub use common::TrackedFinding;

use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, WindowView};
use common::{sorted_effective_queries, stamp_finding_method};
use dedup::{deduplicate_findings, enrich_ambiguous_finding};

/// All known rule IDs ordered Critical -> High -> Performance.
pub const KNOWN_RULE_IDS: [&str; 26] = [
    mass_write::RULE_ID,
    side_effect_then_fail::RULE_ID,
    swallowed_error::RULE_ID,
    client_field_leak::RULE_ID,
    write_without_tx::RULE_ID,
    tenant_filter_missing::RULE_ID,
    double_submit::RULE_ID,
    tx_left_open::RULE_ID,
    runtime_ddl::RULE_ID,
    unauthenticated_mutation::RULE_ID,
    sensitive_leak::RULE_ID,
    for_update_contention::RULE_ID,
    unparameterized_sql::RULE_ID,
    http_security_headers::MISSING_RATE_LIMIT_AUTH_RULE_ID,
    http_security_headers::MISSING_CACHE_CONTROL_RULE_ID,
    http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID,
    n_plus_one::RULE_ID,
    duplicate_fetch::RULE_ID,
    slow_db::RULE_ID,
    app_overhead::RULE_ID,
    unbounded_select::RULE_ID,
    payload_bloat::RULE_ID,
    select_star::RULE_ID,
    deep_offset::RULE_ID,
    leading_wildcard_like::RULE_ID,
    unindexed_jsonb::RULE_ID,
];

/// Returns `true` if `rule_id` is a valid registered rule identifier.
#[must_use]
pub fn is_known_rule_id(rule_id: &str) -> bool {
    KNOWN_RULE_IDS.contains(&rule_id)
}

/// Rules with strict posture (`default_enabled: false` in Wave 2 metadata) that are off by default
/// so existing request fixtures without security headers or with `SELECT *` do not fail unexpectedly.
#[must_use]
pub fn is_strict_posture_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        select_star::RULE_ID
            | http_security_headers::MISSING_CACHE_CONTROL_RULE_ID
            | http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID
    )
}

/// Returns `true` when `rule_id` is enabled by default and not listed in `config.rules.disable`.
#[must_use]
pub fn is_rule_enabled(rule_id: &str, config: &VeinConfig) -> bool {
    !is_strict_posture_rule(rule_id)
        && !config
            .rules
            .disable
            .iter()
            .any(|disabled| disabled == rule_id)
}

/// Pure rule evaluated against a single settled HTTP request and its attributed queries.
pub trait RequestRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn class(&self) -> RuleClass;
    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding>;
}

/// Pure rule evaluated across a settled time window (requests, background queries, connection states).
pub trait WindowRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn class(&self) -> RuleClass;
    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding>;
}

/// Registry and deterministic evaluator for all v0.1 `RequestRule` and `WindowRule` checks.
pub struct RuleEngine {
    request_rules: Vec<Box<dyn RequestRule>>,
    window_rules: Vec<Box<dyn WindowRule>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    /// Builds a [`RuleEngine`] with all v0.1 Critical, High, and Performance rules registered.
    #[must_use]
    pub fn new() -> Self {
        let request_rules: Vec<Box<dyn RequestRule>> = vec![
            Box::new(mass_write::MassWriteRule),
            Box::new(side_effect_then_fail::SideEffectThenFailRule),
            Box::new(swallowed_error::SwallowedErrorRule),
            Box::new(client_field_leak::ClientFieldLeakRule),
            Box::new(write_without_tx::WriteWithoutTxRule),
            Box::new(tenant_filter_missing::TenantFilterMissingRule),
            Box::new(runtime_ddl::RuntimeDdlRule),
            Box::new(unauthenticated_mutation::UnauthenticatedMutationRule),
            Box::new(sensitive_leak::SensitiveLeakRule),
            Box::new(unparameterized_sql::UnparameterizedSqlRule),
            Box::new(http_security_headers::MissingRateLimitAuthRule),
            Box::new(http_security_headers::MissingCacheControlSensitiveRule),
            Box::new(http_security_headers::MissingSecurityHeadersRule),
            Box::new(slow_db::SlowDbRule),
            Box::new(app_overhead::AppOverheadRule),
            Box::new(unbounded_select::UnboundedSelectRule),
            Box::new(payload_bloat::PayloadBloatRule),
            Box::new(select_star::SelectStarRule),
            Box::new(deep_offset::DeepOffsetRule),
            Box::new(leading_wildcard_like::LeadingWildcardLikeRule),
            Box::new(unindexed_jsonb::UnindexedJsonbRule),
        ];

        let window_rules: Vec<Box<dyn WindowRule>> = vec![
            Box::new(mass_write::MassWriteRule),
            Box::new(tenant_filter_missing::TenantFilterMissingRule),
            Box::new(double_submit::DoubleSubmitRule),
            Box::new(tx_left_open::TxLeftOpenRule),
            Box::new(runtime_ddl::RuntimeDdlRule),
            Box::new(for_update_contention::ForUpdateContentionRule),
            Box::new(n_plus_one::NPlusOneRule),
            Box::new(duplicate_fetch::DuplicateFetchRule),
            Box::new(slow_db::SlowDbRule),
            Box::new(unbounded_select::UnboundedSelectRule),
            Box::new(select_star::SelectStarRule),
            Box::new(deep_offset::DeepOffsetRule),
            Box::new(leading_wildcard_like::LeadingWildcardLikeRule),
            Box::new(unindexed_jsonb::UnindexedJsonbRule),
        ];

        Self {
            request_rules,
            window_rules,
        }
    }

    /// Returns the registered request-scoped rules.
    #[must_use]
    pub fn request_rules(&self) -> &[Box<dyn RequestRule>] {
        &self.request_rules
    }

    /// Returns the registered window-scoped rules.
    #[must_use]
    pub fn window_rules(&self) -> &[Box<dyn WindowRule>] {
        &self.window_rules
    }

    /// Evaluates all enabled rules over `window`, enriches ambiguous attributions with ranked
    /// candidate routes, deduplicates by `(capture_id, rule_id, route, sql_fingerprint)`, and
    /// sorts Critical -> High -> Performance.
    #[must_use]
    pub fn evaluate(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        let mut raw = Vec::new();

        for req in &window.requests {
            for rule in &self.request_rules {
                if is_rule_enabled(rule.id(), config) {
                    let mut findings = rule.check(req, config);
                    for f in &mut findings {
                        stamp_finding_method(f, &req.request.method);
                    }
                    raw.extend(findings);
                }
            }
        }

        for rule in &self.window_rules {
            if is_rule_enabled(rule.id(), config) {
                let mut findings = rule.check(window, config);
                for f in &mut findings {
                    if let Some(method) = resolve_window_finding_method(f, window) {
                        stamp_finding_method(f, method);
                    }
                }
                raw.extend(findings);
            }
        }

        for finding in &mut raw {
            enrich_ambiguous_finding(finding, window);
        }

        deduplicate_findings(raw)
    }

    /// Evaluates all enabled rules and returns individual [`TrackedFinding`] entries with stable
    /// source keys so the settlement loop can avoid double-counting across lookback ticks.
    #[must_use]
    pub fn evaluate_tracked(
        &self,
        window: &WindowView,
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let mut tracked = Vec::new();

        for req in &window.requests {
            let start_idx = tracked.len();
            evaluate_tracked_request(req, config, &mut tracked);
            for item in &mut tracked[start_idx..] {
                stamp_finding_method(&mut item.finding, &req.request.method);
            }
        }

        let win_start_idx = tracked.len();
        evaluate_tracked_window(window, config, &mut tracked);
        for item in &mut tracked[win_start_idx..] {
            if let Some(method) = resolve_window_finding_method(&item.finding, window) {
                stamp_finding_method(&mut item.finding, method);
            }
        }

        for item in &mut tracked {
            enrich_ambiguous_finding(&mut item.finding, window);
        }

        tracked
    }

    /// Deduplicates and orders a batch of findings by `(capture_id, rule_id, route, sql_fingerprint)`
    /// and Critical -> High -> Performance severity.
    #[must_use]
    pub fn deduplicate(findings: Vec<Finding>) -> Vec<Finding> {
        deduplicate_findings(findings)
    }
}

fn evaluate_tracked_request(req: &RequestView, config: &VeinConfig, out: &mut Vec<TrackedFinding>) {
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
    if is_rule_enabled(unparameterized_sql::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) =
                unparameterized_sql::UnparameterizedSqlRule.evaluate_request_query(req, q, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(
        http_security_headers::MISSING_RATE_LIMIT_AUTH_RULE_ID,
        config,
    ) && let Some(tf) =
        http_security_headers::MissingRateLimitAuthRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(http_security_headers::MISSING_CACHE_CONTROL_RULE_ID, config)
        && let Some(tf) =
            http_security_headers::MissingCacheControlSensitiveRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(
        http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID,
        config,
    ) && let Some(tf) =
        http_security_headers::MissingSecurityHeadersRule.evaluate_request(req, config)
    {
        out.push(tf);
    }
    if is_rule_enabled(select_star::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = select_star::SelectStarRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(deep_offset::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = deep_offset::DeepOffsetRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(leading_wildcard_like::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) =
                leading_wildcard_like::LeadingWildcardLikeRule.evaluate_query(q, route, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(unindexed_jsonb::RULE_ID, config) {
        for q in &queries {
            if let Some(tf) = unindexed_jsonb::UnindexedJsonbRule.evaluate_query(q, route, config) {
                out.push(tf);
            }
        }
    }
}

fn evaluate_tracked_window(
    window: &WindowView,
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
    if is_rule_enabled(for_update_contention::RULE_ID, config) {
        out.extend(for_update_contention::ForUpdateContentionRule.evaluate_window(window, config));
    }
    if is_rule_enabled(select_star::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) = select_star::SelectStarRule.evaluate_query(q, bg_route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(deep_offset::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) = deep_offset::DeepOffsetRule.evaluate_query(q, bg_route, config) {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(leading_wildcard_like::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) =
                leading_wildcard_like::LeadingWildcardLikeRule.evaluate_query(q, bg_route, config)
            {
                out.push(tf);
            }
        }
    }
    if is_rule_enabled(unindexed_jsonb::RULE_ID, config) {
        for q in &bg_queries {
            if let Some(tf) =
                unindexed_jsonb::UnindexedJsonbRule.evaluate_query(q, bg_route, config)
            {
                out.push(tf);
            }
        }
    }
}

fn resolve_window_finding_method<'a>(finding: &Finding, window: &'a WindowView) -> Option<&'a str> {
    if !finding.method.is_empty() || finding.route == Attribution::Background.as_str() {
        return None;
    }

    let req_id = finding
        .evidence
        .get("request_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            finding
                .evidence
                .get("request_ids")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_str)
        });

    if let Some(rid) = req_id
        && let Some(rv) = window.requests.iter().find(|r| r.request.id == rid)
    {
        return Some(rv.request.method.as_str());
    }

    let qry_id = finding
        .evidence
        .get("query_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            finding
                .evidence
                .get("query_ids")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_str)
        });

    if let Some(qid) = qry_id
        && let Some(rv) = window
            .requests
            .iter()
            .find(|r| r.queries.iter().any(|q| q.id == qid))
    {
        return Some(rv.request.method.as_str());
    }

    window
        .requests
        .iter()
        .find(|r| r.request.normalized_route == finding.route)
        .map(|r| r.request.method.as_str())
}

#[cfg(test)]
mod method_identity_tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;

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
        let leaks: Vec<&Finding> = findings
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
