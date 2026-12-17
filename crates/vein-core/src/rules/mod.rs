//! Deterministic runtime rule engine (Critical -> High -> Performance) and `vein.yml` contract.
//!
//! All rules in this module are pure, sub-millisecond, and strictly free of OS-specific APIs.

pub mod ai_guardrails;
pub mod app_overhead;
pub mod chatty_endpoint;
pub mod client_field_leak;
pub mod client_polling_storm;
mod common;
pub mod conn_fanout;
pub mod cookie_mutation_missing_csrf;
pub mod cors_misconfig;
pub mod cross_conn_tx;
pub mod db_constraint_unhandled_500;
pub mod db_error_leak;
mod dedup;
pub mod deep_offset;
pub mod double_submit;
pub mod duplicate_fetch;
pub mod empty_tx;
pub mod for_update_contention;
pub mod http_security_headers;
pub mod idempotency;
pub mod idle_in_tx;
pub mod insecure_cookie;
pub mod large_in_params;
pub mod leading_wildcard_like;
pub mod lost_update_missing_lock;
pub mod mass_assignment;
pub mod mass_write;
pub mod meta;
pub mod mutation_on_get;
pub mod n_plus_one;
pub mod open_redirect_unvalidated;
pub mod overfetch_row_discard;
pub mod oversized_body;
pub mod payload_bloat;
pub mod pooler_incompatible_session_state;
pub mod redis_rules;
pub mod rollback_storm;
pub mod runtime_ddl;
pub mod select_star;
pub mod sensitive_leak;
pub mod sequential_api_waterfall;
pub mod side_effect_then_fail;
pub mod silent_noop_mutation;
pub mod slow_db;
pub mod soft_delete_filter_missing;
pub mod status_body_mismatch;
pub mod swallowed_error;
pub mod sync_webhook;
pub mod tenant_filter_missing;
mod tracked;
pub mod tx_left_open;
pub mod unauthenticated_admin;
pub mod unauthenticated_mutation;
pub mod unbounded_select;
pub mod unindexed_jsonb;
pub mod unparameterized_sql;
pub mod write_without_tx;

pub use common::TrackedFinding;
pub use meta::{ALL_RULE_META, AuditPack, RuleMeta, rule_meta};

use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RedisEvent, RuleClass};
use crate::view::{RequestView, WindowView};
use dedup::{deduplicate_findings, enrich_ambiguous_finding};

/// All known Vein rule IDs (64 rules) ordered Critical -> High -> Performance.
pub const KNOWN_RULE_IDS: &[&str] = &[
    // Critical
    mass_write::RULE_ID,
    side_effect_then_fail::RULE_ID,
    swallowed_error::RULE_ID,
    client_field_leak::RULE_ID,
    mass_assignment::RULE_ID,
    unauthenticated_admin::RULE_ID,
    idempotency::RULE_ID_CACHED_5XX,
    soft_delete_filter_missing::RULE_ID,
    redis_rules::RULE_ID_KEYS_SCAN_BLOCKING,
    ai_guardrails::RULE_ID_EXCESSIVE_AGENCY,
    ai_guardrails::RULE_ID_AGENT_PII_EXFIL,
    ai_guardrails::RULE_ID_RAW_SQL_RISK,
    ai_guardrails::RULE_ID_TOOL_LOOP_RUNAWAY,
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
    for_update_contention::RULE_ID,
    unparameterized_sql::RULE_ID,
    http_security_headers::MISSING_RATE_LIMIT_AUTH_RULE_ID,
    http_security_headers::MISSING_CACHE_CONTROL_RULE_ID,
    http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID,
    client_polling_storm::RULE_ID,
    lost_update_missing_lock::RULE_ID,
    silent_noop_mutation::RULE_ID,
    db_constraint_unhandled_500::RULE_ID,
    pooler_incompatible_session_state::RULE_ID,
    open_redirect_unvalidated::RULE_ID,
    cookie_mutation_missing_csrf::RULE_ID,
    redis_rules::RULE_ID_MISSING_TTL,
    ai_guardrails::RULE_ID_UNBOUNDED_RAG,
    ai_guardrails::RULE_ID_UNTHROTTLED_LLM,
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
    select_star::RULE_ID,
    deep_offset::RULE_ID,
    leading_wildcard_like::RULE_ID,
    unindexed_jsonb::RULE_ID,
    sequential_api_waterfall::RULE_ID,
    overfetch_row_discard::RULE_ID,
    redis_rules::RULE_ID_N_PLUS_ONE,
    redis_rules::RULE_ID_OVERSIZED_VALUE,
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

/// Pure rule evaluated against settled Redis RESP2/RESP3 events.
pub trait RedisRule: Send + Sync {
    fn id(&self) -> &'static str;
    fn class(&self) -> RuleClass;
    fn check_redis(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        config: &VeinConfig,
    ) -> Vec<TrackedFinding>;
}

/// Registry and deterministic evaluator for all Vein request, window, and protocol rules.
pub struct RuleEngine {
    request_rules: Vec<Box<dyn RequestRule>>,
    window_rules: Vec<Box<dyn WindowRule>>,
    redis_rules: Vec<Box<dyn RedisRule>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    /// Builds a [`RuleEngine`] with all 60 Critical, High, and Performance rules registered.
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
            Box::new(unparameterized_sql::UnparameterizedSqlRule),
            Box::new(http_security_headers::MissingRateLimitAuthRule),
            Box::new(http_security_headers::MissingCacheControlSensitiveRule),
            Box::new(http_security_headers::MissingSecurityHeadersRule),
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
            // Tier-2 SQL AST
            Box::new(select_star::SelectStarRule),
            Box::new(deep_offset::DeepOffsetRule),
            Box::new(leading_wildcard_like::LeadingWildcardLikeRule),
            Box::new(unindexed_jsonb::UnindexedJsonbRule),
            // Expansion (TKT-VEIN-21)
            Box::new(overfetch_row_discard::OverfetchRowDiscardRule),
            Box::new(lost_update_missing_lock::LostUpdateMissingLockRule),
            Box::new(silent_noop_mutation::SilentNoopMutationRule),
            Box::new(db_constraint_unhandled_500::DbConstraintUnhandled500Rule),
            Box::new(pooler_incompatible_session_state::PoolerIncompatibleSessionStateRule),
            Box::new(open_redirect_unvalidated::OpenRedirectUnvalidatedRule),
            Box::new(cookie_mutation_missing_csrf::CookieMutationMissingCsrfRule),
            // Expansion (TKT-VEIN-22 AI Agentic)
            Box::new(ai_guardrails::UnboundedRagRetrievalRule),
            Box::new(ai_guardrails::UnthrottledLlmEndpointRule),
        ];

        let window_rules: Vec<Box<dyn WindowRule>> = vec![
            // v0.1 rules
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
            // Tier-1
            Box::new(idle_in_tx::IdleInTxGapRule),
            Box::new(idempotency::Cached5xxOnIdempotentRetryRule),
            Box::new(rollback_storm::RollbackStormRule),
            Box::new(large_in_params::LargeInClauseParamsRule),
            // Tier-2
            Box::new(select_star::SelectStarRule),
            Box::new(deep_offset::DeepOffsetRule),
            Box::new(leading_wildcard_like::LeadingWildcardLikeRule),
            Box::new(unindexed_jsonb::UnindexedJsonbRule),
            // Expansion (TKT-VEIN-21)
            Box::new(client_polling_storm::ClientPollingStormRule),
            Box::new(sequential_api_waterfall::SequentialApiWaterfallRule),
            Box::new(soft_delete_filter_missing::SoftDeleteFilterMissingRule),
            Box::new(pooler_incompatible_session_state::PoolerIncompatibleSessionStateRule),
            // Expansion (TKT-VEIN-22 AI Agentic)
            Box::new(ai_guardrails::AgentToolLoopRunawayRule),
        ];

        let redis_rules: Vec<Box<dyn RedisRule>> = vec![
            Box::new(redis_rules::RedisNPlusOneRule),
            Box::new(redis_rules::RedisMissingTtlRule),
            Box::new(redis_rules::RedisOversizedValueRule),
            Box::new(redis_rules::RedisKeysScanBlockingRule),
        ];

        Self {
            request_rules,
            window_rules,
            redis_rules,
        }
    }

    /// Returns the registered Redis-scoped rules.
    #[must_use]
    pub fn redis_rules(&self) -> &[Box<dyn RedisRule>] {
        &self.redis_rules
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

    /// Evaluates all enabled Redis rules and returns tracked findings.
    #[must_use]
    pub fn evaluate_redis_tracked(
        &self,
        window: &WindowView,
        redis_events: &[RedisEvent],
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        redis_rules::evaluate_redis_rules(&self.redis_rules, window, redis_events, config)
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
