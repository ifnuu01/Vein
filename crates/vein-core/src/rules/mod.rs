//! Deterministic runtime rule engine (Critical -> High -> Performance) and `vein.yml` contract.
//!
//! All rules in this module are pure, sub-millisecond, and strictly free of OS-specific APIs.

pub mod app_overhead;
pub mod client_field_leak;
mod common;
pub mod double_submit;
pub mod duplicate_fetch;
pub mod mass_write;
pub mod n_plus_one;
pub mod payload_bloat;
pub mod runtime_ddl;
pub mod sensitive_leak;
pub mod side_effect_then_fail;
pub mod slow_db;
pub mod swallowed_error;
pub mod tenant_filter_missing;
pub mod tx_left_open;
pub mod unauthenticated_mutation;
pub mod unbounded_select;
pub mod write_without_tx;

pub use common::TrackedFinding;

use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, WindowView};
use common::{deduplicate_findings, enrich_ambiguous_finding, sorted_effective_queries};

/// All known v0.1 rule IDs ordered Critical -> High -> Performance.
pub const KNOWN_RULE_IDS: [&str; 17] = [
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
    n_plus_one::RULE_ID,
    duplicate_fetch::RULE_ID,
    slow_db::RULE_ID,
    app_overhead::RULE_ID,
    unbounded_select::RULE_ID,
    payload_bloat::RULE_ID,
];

/// Returns `true` if `rule_id` is a valid registered v0.1 rule identifier.
#[must_use]
pub fn is_known_rule_id(rule_id: &str) -> bool {
    KNOWN_RULE_IDS.contains(&rule_id)
}

/// Returns `true` when `rule_id` is not listed in `config.rules.disable`.
#[must_use]
pub fn is_rule_enabled(rule_id: &str, config: &VeinConfig) -> bool {
    !config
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
            Box::new(slow_db::SlowDbRule),
            Box::new(app_overhead::AppOverheadRule),
            Box::new(unbounded_select::UnboundedSelectRule),
            Box::new(payload_bloat::PayloadBloatRule),
        ];

        let window_rules: Vec<Box<dyn WindowRule>> = vec![
            Box::new(mass_write::MassWriteRule),
            Box::new(tenant_filter_missing::TenantFilterMissingRule),
            Box::new(double_submit::DoubleSubmitRule),
            Box::new(tx_left_open::TxLeftOpenRule),
            Box::new(runtime_ddl::RuntimeDdlRule),
            Box::new(n_plus_one::NPlusOneRule),
            Box::new(duplicate_fetch::DuplicateFetchRule),
            Box::new(slow_db::SlowDbRule),
            Box::new(unbounded_select::UnboundedSelectRule),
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
                    raw.extend(rule.check(req, config));
                }
            }
        }

        for rule in &self.window_rules {
            if is_rule_enabled(rule.id(), config) {
                raw.extend(rule.check(window, config));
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
            evaluate_tracked_request(req, config, &mut tracked);
        }

        evaluate_tracked_window(window, config, &mut tracked);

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
}
