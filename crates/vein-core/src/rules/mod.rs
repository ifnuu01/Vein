//! Deterministic runtime rule engine (Critical -> High -> Performance) and `vein.yml` contract.
//!
//! All rules in this module are pure, sub-millisecond, and strictly free of OS-specific APIs.

pub mod ai_guardrails;
pub mod app_overhead;
pub mod chatty_endpoint;
pub mod client_field_leak;
mod common;
pub mod conn_fanout;
pub mod cors_misconfig;
pub mod cross_conn_tx;
pub mod db_error_leak;
mod dedup;
pub mod double_submit;
pub mod duplicate_fetch;
pub mod empty_tx;
pub mod idempotency;
pub mod idle_in_tx;
pub mod insecure_cookie;
pub mod large_in_params;
pub mod mass_assignment;
pub mod mass_write;
pub mod meta;
pub mod mutation_on_get;
pub mod n_plus_one;
pub mod oversized_body;
pub mod payload_bloat;
pub mod rollback_storm;
pub mod runtime_ddl;
pub mod sensitive_leak;
pub mod side_effect_then_fail;
pub mod slow_db;
pub mod status_body_mismatch;
pub mod swallowed_error;
pub mod sync_webhook;
pub mod tenant_filter_missing;
mod tracked;
pub mod tx_left_open;
pub mod unauthenticated_admin;
pub mod unauthenticated_mutation;
pub mod unbounded_select;
pub mod write_without_tx;

pub use common::TrackedFinding;
pub use meta::{ALL_RULE_META, AuditPack, RuleMeta, rule_meta};

use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, WindowView};
use dedup::{deduplicate_findings, enrich_ambiguous_finding};

/// All known Vein rule IDs (17 v0.1 + 21 Tier-1 = 38) ordered Critical -> High -> Performance.
pub const KNOWN_RULE_IDS: &[&str] = &[
    // Critical
    mass_write::RULE_ID,
    side_effect_then_fail::RULE_ID,
    swallowed_error::RULE_ID,
    client_field_leak::RULE_ID,
    mass_assignment::RULE_ID,
    unauthenticated_admin::RULE_ID,
    idempotency::RULE_ID_CACHED_5XX,
    ai_guardrails::RULE_ID_EXCESSIVE_AGENCY,
    ai_guardrails::RULE_ID_AGENT_PII_EXFIL,
    ai_guardrails::RULE_ID_RAW_SQL_RISK,
    // High
    write_without_tx::RULE_ID,
    tenant_filter_missing::RULE_ID,
    double_submit::RULE_ID,
    tx_left_open::RULE_ID,
    runtime_ddl::RULE_ID,
    unauthenticated_mutation::RULE_ID,
    sensitive_leak::RULE_ID,
    db_error_leak::RULE_ID,
    cors_misconfig::RULE_ID,
    insecure_cookie::RULE_ID,
    mutation_on_get::RULE_ID,
    status_body_mismatch::RULE_ID,
    idle_in_tx::RULE_ID,
    cross_conn_tx::RULE_ID,
    conn_fanout::RULE_ID,
    idempotency::RULE_ID_MISSING,
    sync_webhook::RULE_ID,
    rollback_storm::RULE_ID,
    // Performance
    n_plus_one::RULE_ID,
    duplicate_fetch::RULE_ID,
    slow_db::RULE_ID,
    app_overhead::RULE_ID,
    unbounded_select::RULE_ID,
    payload_bloat::RULE_ID,
    chatty_endpoint::RULE_ID,
    empty_tx::RULE_ID,
    large_in_params::RULE_ID,
    oversized_body::RULE_ID,
];

/// Returns `true` if `rule_id` is a valid registered rule identifier.
#[must_use]
pub fn is_known_rule_id(rule_id: &str) -> bool {
    KNOWN_RULE_IDS.contains(&rule_id)
}

/// Evaluates whether `rule_id` is active under `config.rules` (`disable` > `strict`/`enable`/`packs` > `default_enabled`).
#[must_use]
pub fn is_rule_enabled(rule_id: &str, config: &VeinConfig) -> bool {
    if config
        .rules
        .disable
        .iter()
        .any(|disabled| disabled == rule_id)
    {
        return false;
    }

    if config.rules.strict
        || config.rules.enable.iter().any(|enabled| enabled == rule_id)
        || config
            .rules
            .packs
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case("all"))
    {
        return true;
    }

    let meta = rule_meta(rule_id);
    if let Some(m) = meta
        && config
            .rules
            .packs
            .iter()
            .any(|p| AuditPack::from_cli_str(p).is_some_and(|pack| pack == m.pack))
    {
        return true;
    }

    meta.is_none_or(|m| m.default_enabled)
}

/// Pure rule evaluated against a single settled HTTP request and its attributed queries.
pub trait RequestRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn class(&self) -> RuleClass;
    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding>;

    fn check_tracked(&self, request: &RequestView, config: &VeinConfig) -> Vec<TrackedFinding> {
        self.check(request, config)
            .into_iter()
            .map(|finding| TrackedFinding {
                source_key: format!(
                    "{}:{}:{}:{}",
                    self.id(),
                    request.request.id,
                    finding.route,
                    finding.sql_fingerprint
                ),
                finding,
            })
            .collect()
    }
}

/// Pure rule evaluated across a settled time window (requests, background queries, connection states).
pub trait WindowRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn class(&self) -> RuleClass;
    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding>;

    fn check_tracked(&self, window: &WindowView, config: &VeinConfig) -> Vec<TrackedFinding> {
        self.check(window, config)
            .into_iter()
            .map(|finding| TrackedFinding {
                source_key: format!(
                    "{}:{}:{}:{}",
                    self.id(),
                    finding.id,
                    finding.route,
                    finding.sql_fingerprint
                ),
                finding,
            })
            .collect()
    }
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
    /// Builds a [`RuleEngine`] with all 38 Critical, High, and Performance rules registered.
    #[must_use]
    pub fn new() -> Self {
        let request_rules: Vec<Box<dyn RequestRule>> = vec![
            // v0.1 rules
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
            // Tier-1 Security
            Box::new(mass_assignment::MassAssignmentRule),
            Box::new(unauthenticated_admin::UnauthenticatedAdminRule),
            Box::new(db_error_leak::DbErrorLeakRule),
            Box::new(cors_misconfig::CorsMisconfigRule),
            Box::new(insecure_cookie::InsecureCookieRule),
            Box::new(mutation_on_get::MutationOnGetRule),
            Box::new(status_body_mismatch::StatusBodyMismatchRule),
            // Tier-1 Integrity / Reliability
            Box::new(cross_conn_tx::CrossConnTxRule),
            Box::new(conn_fanout::ConnFanoutRule),
            Box::new(idempotency::MissingIdempotencyKeyRule),
            Box::new(sync_webhook::SyncWebhookRule),
            // Tier-1 Performance / Hygiene
            Box::new(chatty_endpoint::ChattyEndpointRule),
            Box::new(empty_tx::EmptyTxRule),
            Box::new(large_in_params::LargeInClauseParamsRule),
            Box::new(oversized_body::OversizedBodyRule),
            // Tier-1 AI Agentic
            Box::new(ai_guardrails::ExcessiveAgencyRule),
            Box::new(ai_guardrails::AgentPiiExfilRule),
            Box::new(ai_guardrails::AiRawSqlRiskRule),
        ];

        let window_rules: Vec<Box<dyn WindowRule>> = vec![
            // v0.1 rules
            Box::new(mass_write::MassWriteRule),
            Box::new(tenant_filter_missing::TenantFilterMissingRule),
            Box::new(double_submit::DoubleSubmitRule),
            Box::new(tx_left_open::TxLeftOpenRule),
            Box::new(runtime_ddl::RuntimeDdlRule),
            Box::new(n_plus_one::NPlusOneRule),
            Box::new(duplicate_fetch::DuplicateFetchRule),
            Box::new(slow_db::SlowDbRule),
            Box::new(unbounded_select::UnboundedSelectRule),
            // Tier-1
            Box::new(idle_in_tx::IdleInTxGapRule),
            Box::new(idempotency::Cached5xxOnIdempotentRetryRule),
            Box::new(rollback_storm::RollbackStormRule),
            Box::new(large_in_params::LargeInClauseParamsRule),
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
                        common::stamp_finding_method(f, &req.request.method);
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
                        common::stamp_finding_method(f, method);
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
            tracked::evaluate_tracked_request(req, &self.request_rules, config, &mut tracked);
            for item in &mut tracked[start_idx..] {
                common::stamp_finding_method(&mut item.finding, &req.request.method);
            }
        }

        let win_start_idx = tracked.len();
        tracked::evaluate_tracked_window(window, &self.window_rules, config, &mut tracked);
        for item in &mut tracked[win_start_idx..] {
            if let Some(method) = resolve_window_finding_method(&item.finding, window) {
                common::stamp_finding_method(&mut item.finding, method);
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
