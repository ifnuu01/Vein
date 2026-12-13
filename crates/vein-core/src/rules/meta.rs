//! Static metadata registry (`RuleMeta` and `AuditPack`) for all 38 Vein rules.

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

/// Complete metadata table for all 38 Vein rules (17 v0.1 + 21 Tier-1).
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
];

/// Looks up static [`RuleMeta`] by `rule_id`.
#[must_use]
pub fn rule_meta(id: &str) -> Option<&'static RuleMeta> {
    ALL_RULE_META.iter().find(|meta| meta.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{KNOWN_RULE_IDS, RuleEngine};
    use std::collections::HashSet;

    #[test]
    fn all_rule_meta_matches_known_rule_ids_one_to_one() {
        assert_eq!(ALL_RULE_META.len(), 38);
        assert_eq!(KNOWN_RULE_IDS.len(), 38);

        let meta_ids: HashSet<&str> = ALL_RULE_META.iter().map(|m| m.id).collect();
        assert_eq!(meta_ids.len(), ALL_RULE_META.len());

        let known_ids: HashSet<&str> = KNOWN_RULE_IDS.iter().copied().collect();
        assert_eq!(known_ids.len(), KNOWN_RULE_IDS.len());
        assert_eq!(meta_ids, known_ids);
    }

    #[test]
    fn all_rule_meta_has_matching_engine_class_and_non_empty_standards() {
        for meta in ALL_RULE_META {
            assert!(
                !meta.standards.is_empty(),
                "rule `{}` lacks standards",
                meta.id
            );
            assert_eq!(rule_meta(meta.id), Some(meta));
            if meta.id == super::super::idempotency::RULE_ID_MISSING {
                assert!(!meta.default_enabled);
            } else {
                assert!(
                    meta.default_enabled,
                    "rule `{}` should default_enabled=true",
                    meta.id
                );
            }
        }

        let engine = RuleEngine::new();
        for rule in engine.request_rules() {
            let meta = rule_meta(rule.id()).expect("request rule must have meta");
            assert_eq!(
                meta.class,
                rule.class(),
                "class mismatch for `{}`",
                rule.id()
            );
        }
        for rule in engine.window_rules() {
            let meta = rule_meta(rule.id()).expect("window rule must have meta");
            assert_eq!(
                meta.class,
                rule.class(),
                "class mismatch for `{}`",
                rule.id()
            );
        }
    }

    #[test]
    fn audit_pack_round_trips_and_parses_aliases() {
        assert_eq!(AuditPack::Security.as_str(), "security");
        assert_eq!(AuditPack::Security.label(), "Security");
        assert_eq!(AuditPack::Performance.label(), "PG & ORM");
        assert_eq!(AuditPack::AiAgentic.as_str(), "ai_agentic");
        assert_eq!(AuditPack::AiAgentic.label(), "AI Agentic");

        assert_eq!(AuditPack::from_cli_str("PG"), Some(AuditPack::Performance));
        assert_eq!(
            AuditPack::from_cli_str("AI-Agentic"),
            Some(AuditPack::AiAgentic)
        );
        assert_eq!(
            AuditPack::from_cli_str("ai_agentic"),
            Some(AuditPack::AiAgentic)
        );
        assert_eq!(AuditPack::from_cli_str("unknown"), None);
    }
}
