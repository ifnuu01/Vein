use super::*;
use crate::rules::{KNOWN_RULE_IDS, RuleEngine};
use std::collections::HashSet;

#[test]
fn all_rule_meta_matches_known_rule_ids_one_to_one() {
    assert_eq!(ALL_RULE_META.len(), 64);
    assert_eq!(KNOWN_RULE_IDS.len(), 64);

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
        if matches!(
            meta.id,
            super::super::idempotency::RULE_ID_MISSING
                | super::super::select_star::RULE_ID
                | super::super::http_security_headers::MISSING_CACHE_CONTROL_RULE_ID
                | super::super::http_security_headers::MISSING_SECURITY_HEADERS_RULE_ID
        ) {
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
    for rule in engine.redis_rules() {
        let meta = rule_meta(rule.id()).expect("redis rule must have meta");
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
