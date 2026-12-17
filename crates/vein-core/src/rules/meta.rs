//! Static metadata registry (`RuleMeta` and `AuditPack`) for all 64 Vein rules.

use crate::event::RuleClass;
use serde::{Deserialize, Serialize};

/// Logical audit pack grouping for CLI filtering, reporting, and UI facets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPack {
    Security,
    Integrity,
    Performance,
    Hygiene,
    AiAgentic,
}

impl AuditPack {
    /// Canonical snake_case identifier used in JSON, config, and serialization.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Integrity => "integrity",
            Self::Performance => "performance",
            Self::Hygiene => "hygiene",
            Self::AiAgentic => "ai_agentic",
        }
    }

    /// Human-friendly display label for UI badges and reports.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Security => "Security",
            Self::Integrity => "Integrity",
            Self::Performance => "PG & ORM",
            Self::Hygiene => "Hygiene",
            Self::AiAgentic => "AI Agentic",
        }
    }

    /// Parses a CLI or `vein.yml` pack identifier (case-insensitive).
    #[must_use]
    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "security" => Some(Self::Security),
            "integrity" => Some(Self::Integrity),
            "performance" | "pg" => Some(Self::Performance),
            "hygiene" => Some(Self::Hygiene),
            "ai_agentic" | "ai-agentic" => Some(Self::AiAgentic),
            _ => None,
        }
    }
}

/// Static classification metadata for a registered Vein rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub class: RuleClass,
    pub pack: AuditPack,
    pub standards: &'static [&'static str],
    pub default_enabled: bool,
}

const fn r(
    id: &'static str,
    class: RuleClass,
    pack: AuditPack,
    standards: &'static [&'static str],
    default_enabled: bool,
) -> RuleMeta {
    RuleMeta {
        id,
        class,
        pack,
        standards,
        default_enabled,
    }
}

use AuditPack::{AiAgentic, Hygiene, Integrity, Performance, Security};
use RuleClass::{Critical, High, Performance as Perf};

/// Complete metadata table for all 64 Vein rules.
pub const ALL_RULE_META: &[RuleMeta] = &[
    // --- Critical (v0.1 + Tier-1) ---
    r(
        super::mass_write::RULE_ID,
        Critical,
        Integrity,
        &["CWE-89", "PG Safety"],
        true,
    ),
    r(
        super::side_effect_then_fail::RULE_ID,
        Critical,
        Integrity,
        &["ACID", "Reliability"],
        true,
    ),
    r(
        super::swallowed_error::RULE_ID,
        Critical,
        Integrity,
        &["A10:2025", "CWE-390"],
        true,
    ),
    r(
        super::client_field_leak::RULE_ID,
        Critical,
        Security,
        &["OWASP API3:2023", "A01:2025", "CWE-200"],
        true,
    ),
    r(
        super::mass_assignment::RULE_ID,
        Critical,
        Security,
        &["OWASP API3:2023", "A01:2025", "CWE-915"],
        true,
    ),
    r(
        super::unauthenticated_admin::RULE_ID,
        Critical,
        Security,
        &["A01:2025", "OWASP API5:2023", "CWE-306"],
        true,
    ),
    r(
        super::idempotency::RULE_ID_CACHED_5XX,
        Critical,
        Integrity,
        &["Idempotency", "A10:2025"],
        true,
    ),
    r(
        super::ai_guardrails::RULE_ID_EXCESSIVE_AGENCY,
        Critical,
        AiAgentic,
        &["OWASP LLM06:2025", "OWASP ASI"],
        true,
    ),
    r(
        super::ai_guardrails::RULE_ID_AGENT_PII_EXFIL,
        Critical,
        AiAgentic,
        &["OWASP LLM02:2025", "CWE-200"],
        true,
    ),
    r(
        super::ai_guardrails::RULE_ID_RAW_SQL_RISK,
        Critical,
        AiAgentic,
        &["OWASP LLM05:2025", "CWE-89"],
        true,
    ),
    // --- High (v0.1 + Tier-1) ---
    r(
        super::write_without_tx::RULE_ID,
        High,
        Integrity,
        &["ACID", "PG MVCC"],
        true,
    ),
    r(
        super::tenant_filter_missing::RULE_ID,
        High,
        Security,
        &["A01:2025", "OWASP API1:2023", "CWE-639"],
        true,
    ),
    r(
        super::double_submit::RULE_ID,
        High,
        Integrity,
        &["Idempotency", "CWE-362"],
        true,
    ),
    r(
        super::tx_left_open::RULE_ID,
        High,
        Integrity,
        &["PG MVCC", "CWE-404"],
        true,
    ),
    r(
        super::runtime_ddl::RULE_ID,
        High,
        Integrity,
        &["PG DDL", "Schema Safety"],
        true,
    ),
    r(
        super::unauthenticated_mutation::RULE_ID,
        High,
        Security,
        &["A01:2025", "OWASP API2:2023", "CWE-306"],
        true,
    ),
    r(
        super::sensitive_leak::RULE_ID,
        High,
        Security,
        &["A02:2025", "CWE-200", "CWE-532"],
        true,
    ),
    r(
        super::db_error_leak::RULE_ID,
        High,
        Security,
        &["A10:2025", "CWE-209"],
        true,
    ),
    r(
        super::cors_misconfig::RULE_ID,
        High,
        Security,
        &["A02:2025", "CWE-942"],
        true,
    ),
    r(
        super::insecure_cookie::RULE_ID,
        High,
        Security,
        &["A02:2025", "CWE-614", "CWE-1004"],
        true,
    ),
    r(
        super::mutation_on_get::RULE_ID,
        High,
        Security,
        &["A01:2025", "RFC 9110", "CWE-352"],
        true,
    ),
    r(
        super::status_body_mismatch::RULE_ID,
        High,
        Security,
        &["A10:2025", "CWE-390"],
        true,
    ),
    r(
        super::idle_in_tx::RULE_ID,
        High,
        Integrity,
        &["PG MVCC", "CWE-404"],
        true,
    ),
    r(
        super::cross_conn_tx::RULE_ID,
        High,
        Integrity,
        &["PG MVCC", "ACID", "CWE-362"],
        true,
    ),
    r(
        super::conn_fanout::RULE_ID,
        High,
        Integrity,
        &["PG Pool", "CWE-400"],
        true,
    ),
    r(
        super::idempotency::RULE_ID_MISSING,
        High,
        Integrity,
        &["Idempotency", "RFC Draft-Idempotency"],
        false,
    ),
    r(
        super::sync_webhook::RULE_ID,
        High,
        Integrity,
        &["Webhook Reliability", "CWE-400"],
        true,
    ),
    r(
        super::rollback_storm::RULE_ID,
        High,
        Integrity,
        &["PG MVCC", "Reliability"],
        true,
    ),
    // --- Performance & Hygiene (v0.1 + Tier-1) ---
    r(
        super::n_plus_one::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "ORM N+1"],
        true,
    ),
    r(
        super::duplicate_fetch::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Query Hygiene"],
        true,
    ),
    r(
        super::slow_db::RULE_ID,
        Perf,
        Performance,
        &["PG Performance"],
        true,
    ),
    r(
        super::app_overhead::RULE_ID,
        Perf,
        Performance,
        &["App Latency"],
        true,
    ),
    r(
        super::unbounded_select::RULE_ID,
        Perf,
        Performance,
        &["OWASP API4:2023", "PG & ORM"],
        true,
    ),
    r(
        super::payload_bloat::RULE_ID,
        Perf,
        Hygiene,
        &["OWASP API4:2023", "Payload Hygiene"],
        true,
    ),
    r(
        super::chatty_endpoint::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Round-Trip Latency"],
        true,
    ),
    r(
        super::empty_tx::RULE_ID,
        Perf,
        Hygiene,
        &["PG & ORM", "Tx Hygiene"],
        true,
    ),
    r(
        super::large_in_params::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Query Plan Cache"],
        true,
    ),
    r(
        super::oversized_body::RULE_ID,
        Perf,
        Hygiene,
        &["OWASP API4:2023", "CWE-770"],
        true,
    ),
    // --- Tier-2 SQL AST & HTTP Security Headers ---
    r(
        super::for_update_contention::RULE_ID,
        High,
        Integrity,
        &["PG MVCC", "Lock Contention", "CWE-362"],
        true,
    ),
    r(
        super::unparameterized_sql::RULE_ID,
        High,
        Security,
        &["A05:2025", "OWASP API8:2023", "CWE-89"],
        true,
    ),
    r(
        super::http_security_headers::MISSING_RATE_LIMIT_AUTH_RULE_ID,
        High,
        Security,
        &["OWASP API4:2023", "OWASP API6:2023", "CWE-307"],
        true,
    ),
    r(
        super::http_security_headers::MISSING_CACHE_CONTROL_RULE_ID,
        High,
        Security,
        &["A02:2025", "CWE-524"],
        false,
    ),
    r(
        super::http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID,
        High,
        Security,
        &["A02:2025", "CWE-693"],
        false,
    ),
    r(
        super::select_star::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Query Hygiene"],
        false,
    ),
    r(
        super::deep_offset::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Keyset Pagination"],
        true,
    ),
    r(
        super::leading_wildcard_like::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "Indexability"],
        true,
    ),
    r(
        super::unindexed_jsonb::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "GIN Index"],
        true,
    ),
    // --- Expansion (TKT-VEIN-21) ---
    r(
        super::soft_delete_filter_missing::RULE_ID,
        Critical,
        Integrity,
        &["Data Integrity", "A01:2025", "CWE-200"],
        true,
    ),
    r(
        super::client_polling_storm::RULE_ID,
        High,
        Performance,
        &["OWASP API4:2023", "Frontend Hygiene", "CWE-400"],
        true,
    ),
    r(
        super::lost_update_missing_lock::RULE_ID,
        High,
        Integrity,
        &["ACID", "PG MVCC", "CWE-362"],
        true,
    ),
    r(
        super::silent_noop_mutation::RULE_ID,
        High,
        Integrity,
        &["API Reliability", "A10:2025"],
        true,
    ),
    r(
        super::db_constraint_unhandled_500::RULE_ID,
        High,
        Hygiene,
        &["A10:2025", "API Hygiene", "CWE-755"],
        true,
    ),
    r(
        super::pooler_incompatible_session_state::RULE_ID,
        High,
        Performance,
        &["PG Pool", "PgBouncer", "Supabase/Neon"],
        true,
    ),
    r(
        super::open_redirect_unvalidated::RULE_ID,
        High,
        Security,
        &["A01:2025", "CWE-601"],
        true,
    ),
    r(
        super::cookie_mutation_missing_csrf::RULE_ID,
        High,
        Security,
        &["A01:2025", "CWE-352"],
        true,
    ),
    r(
        super::sequential_api_waterfall::RULE_ID,
        Perf,
        Performance,
        &["Web Performance", "API Waterfall"],
        true,
    ),
    r(
        super::overfetch_row_discard::RULE_ID,
        Perf,
        Performance,
        &["PG & ORM", "OWASP API4:2023"],
        true,
    ),
    // --- Expansion (TKT-VEIN-22 AI Agentic) ---
    r(
        super::ai_guardrails::RULE_ID_TOOL_LOOP_RUNAWAY,
        Critical,
        AiAgentic,
        &["OWASP LLM10:2025", "OWASP ASI"],
        true,
    ),
    r(
        super::ai_guardrails::RULE_ID_UNBOUNDED_RAG,
        High,
        AiAgentic,
        &["OWASP LLM10:2025", "RAG Hygiene"],
        true,
    ),
    r(
        super::ai_guardrails::RULE_ID_UNTHROTTLED_LLM,
        High,
        AiAgentic,
        &["OWASP LLM10:2025", "OWASP API4:2023", "CWE-770"],
        true,
    ),
    // --- Redis Wire Proxy Rules (TKT-VEIN-19) ---
    r(
        super::redis_rules::RULE_ID_KEYS_SCAN_BLOCKING,
        Critical,
        Performance,
        &["CWE-400", "Redis Best Practices"],
        true,
    ),
    r(
        super::redis_rules::RULE_ID_MISSING_TTL,
        High,
        Integrity,
        &["CWE-400", "Redis Best Practices"],
        true,
    ),
    r(
        super::redis_rules::RULE_ID_N_PLUS_ONE,
        Perf,
        Performance,
        &["CWE-400", "Redis Best Practices"],
        true,
    ),
    r(
        super::redis_rules::RULE_ID_OVERSIZED_VALUE,
        Perf,
        Performance,
        &["CWE-400", "Redis Best Practices"],
        true,
    ),
];

/// Looks up static [`RuleMeta`] by `rule_id`.
#[must_use]
pub fn rule_meta(id: &str) -> Option<&'static RuleMeta> {
    ALL_RULE_META.iter().find(|meta| meta.id == id)
}

#[cfg(test)]
mod tests;
