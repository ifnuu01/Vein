use super::*;
use crate::compare::CompareRequestSample;
use crate::event::Attribution;
use serde_json::json;
use std::collections::BTreeMap;

fn mk_sample(
    method: &str,
    route: &str,
    duration_ms: u64,
    db_total_ms: u64,
    query_count: u64,
) -> CompareRequestSample {
    CompareRequestSample {
        method: method.to_owned(),
        normalized_route: route.to_owned(),
        duration_ms,
        db_total_ms,
        query_count,
        rows_written: 0,
    }
}

fn mk_finding(rule_id: &str, class: RuleClass, method: &str, route: &str, fp: &str) -> Finding {
    Finding {
        id: format!("f-{rule_id}-{route}"),
        capture_id: Some("cap-1".to_owned()),
        rule_id: rule_id.to_owned(),
        class,
        method: method.to_owned(),
        route: route.to_owned(),
        sql_fingerprint: fp.to_owned(),
        attribution: Some(Attribution::Exact),
        summary: format!("{rule_id} on {method} {route}"),
        why: "why".to_owned(),
        fix_direction: "fix".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 1_000,
        last_seen_ts_ms: 1_100,
    }
}

#[test]
fn defaults_to_critical_fail_on_when_unconfigured() {
    let snap = CaptureSnapshot {
        capture_id: "cap-1".to_owned(),
        label: "run".to_owned(),
        requests: vec![mk_sample("GET", "/api/items", 20, 5, 2)],
        findings: vec![
            mk_finding(
                "n-plus-one",
                RuleClass::Performance,
                "GET",
                "/api/items",
                "fp1",
            ),
            mk_finding(
                "write-without-tx",
                RuleClass::Critical,
                "POST",
                "/api/orders",
                "fp2",
            ),
        ],
    };

    let report = evaluate_budgets(&snap, &BudgetsConfig::default(), None, None);
    assert!(!report.passed);
    assert_eq!(report.fail_on, Some(RuleClass::Critical));
    assert_eq!(report.failing_findings.len(), 1);
    assert_eq!(report.failing_findings[0].rule_id, "write-without-tx");

    let clean_snap = CaptureSnapshot {
        capture_id: "cap-clean".to_owned(),
        label: "clean".to_owned(),
        requests: vec![mk_sample("GET", "/api/items", 20, 5, 2)],
        findings: vec![mk_finding(
            "n-plus-one",
            RuleClass::Performance,
            "GET",
            "/api/items",
            "fp1",
        )],
    };
    let clean_report = evaluate_budgets(&clean_snap, &BudgetsConfig::default(), None, None);
    assert!(clean_report.passed);
}

#[test]
fn fail_on_override_filters_by_severity_hierarchy() {
    let snap = CaptureSnapshot {
        capture_id: "cap-1".to_owned(),
        label: "run".to_owned(),
        requests: vec![mk_sample("GET", "/api/items", 20, 5, 2)],
        findings: vec![
            mk_finding(
                "n-plus-one",
                RuleClass::Performance,
                "GET",
                "/api/items",
                "fp1",
            ),
            mk_finding(
                "swallowed-db-error",
                RuleClass::High,
                "POST",
                "/api/items",
                "fp2",
            ),
        ],
    };

    let cfg = BudgetsConfig {
        fail_on: Some(RuleClass::Critical),
        ..Default::default()
    };
    assert!(evaluate_budgets(&snap, &cfg, None, None).passed);

    let high_report = evaluate_budgets(&snap, &cfg, Some(RuleClass::High), None);
    assert!(!high_report.passed);
    assert_eq!(high_report.fail_on, Some(RuleClass::High));
    assert_eq!(high_report.failing_findings.len(), 1);
    assert_eq!(
        high_report.failing_findings[0].rule_id,
        "swallowed-db-error"
    );

    let perf_report = evaluate_budgets(&snap, &cfg, Some(RuleClass::Performance), None);
    assert!(!perf_report.passed);
    assert_eq!(perf_report.failing_findings.len(), 2);
}

#[test]
fn detects_per_route_sql_db_ms_and_duration_violations_case_insensitively() {
    let snap = CaptureSnapshot {
        capture_id: "cap-budget".to_owned(),
        label: "budget".to_owned(),
        requests: vec![
            mk_sample("post", "/api/orders", 320, 110, 8),
            mk_sample("POST", "/api/orders", 180, 70, 6),
            mk_sample("GET", "/api/health", 5, 0, 0),
        ],
        findings: Vec::new(),
    };

    let mut routes = BTreeMap::new();
    routes.insert(
        "post /api/orders".to_owned(),
        RouteBudget {
            max_sql: Some(5),
            max_db_ms: Some(90),
            max_duration_ms: Some(250),
        },
    );
    routes.insert(
        "GET /api/health".to_owned(),
        RouteBudget {
            max_sql: Some(0),
            max_db_ms: Some(10),
            max_duration_ms: Some(20),
        },
    );
    let cfg = BudgetsConfig {
        fail_on: None,
        routes,
    };

    let report = evaluate_budgets(&snap, &cfg, None, None);
    assert!(!report.passed);
    assert_eq!(report.violations.len(), 3);
    assert_eq!(report.violations[0].route, "POST /api/orders");
    assert_eq!(report.violations[0].metric, "max_sql");
    assert_eq!(report.violations[0].actual, 7.0);
    assert_eq!(report.violations[1].metric, "max_db_ms");
    assert_eq!(report.violations[1].actual, 110.0);
    assert_eq!(report.violations[2].metric, "max_duration_ms");
    assert_eq!(report.violations[2].actual, 320.0);
}

#[test]
fn fails_when_baseline_diff_has_new_regressions() {
    let before = CaptureSnapshot {
        capture_id: "cap-base".to_owned(),
        label: "base".to_owned(),
        requests: vec![mk_sample("GET", "/api/items", 20, 5, 1)],
        findings: Vec::new(),
    };
    let after = CaptureSnapshot {
        capture_id: "cap-after".to_owned(),
        label: "after".to_owned(),
        requests: vec![mk_sample("GET", "/api/items", 25, 8, 1)],
        findings: vec![mk_finding(
            "n-plus-one",
            RuleClass::Performance,
            "GET",
            "/api/items",
            "fp-new",
        )],
    };
    let diff = compare_captures(&before, &after);
    let cfg = BudgetsConfig {
        fail_on: Some(RuleClass::Critical),
        routes: BTreeMap::new(),
    };

    let report = evaluate_budgets(&after, &cfg, None, Some(&diff));
    assert!(!report.passed);
    assert_eq!(report.baseline_id.as_deref(), Some("cap-base"));
    assert_eq!(report.new_regressions_count, 1);
    assert!(report.failing_findings.is_empty());
}

#[test]
fn verify_fix_returns_all_four_verdicts_and_supports_route_filter() {
    let before = CaptureSnapshot {
        capture_id: "cap-before".to_owned(),
        label: "before".to_owned(),
        requests: vec![
            mk_sample("POST", "/api/orders", 140, 80, 12),
            mk_sample("GET", "/api/feed", 90, 45, 9),
        ],
        findings: vec![
            mk_finding(
                "n-plus-one",
                RuleClass::Performance,
                "POST",
                "/api/orders",
                "fp1",
            ),
            mk_finding(
                "n-plus-one",
                RuleClass::Performance,
                "GET",
                "/api/feed",
                "fp2",
            ),
        ],
    };

    // 1. Fixed on POST /api/orders, even while GET /api/feed was untested -> route-scoped returns Fixed!
    let after_orders_fixed = CaptureSnapshot {
        capture_id: "cap-after-1".to_owned(),
        label: "after-1".to_owned(),
        requests: vec![mk_sample("POST", "/api/orders", 25, 8, 2)],
        findings: Vec::new(),
    };
    let scoped_fixed = verify_fix(&before, &after_orders_fixed, Some("post /api/orders"));
    assert_eq!(scoped_fixed.verdict, FixVerdict::Fixed);
    assert_eq!(scoped_fixed.route.as_deref(), Some("POST /api/orders"));
    assert_eq!(scoped_fixed.resolved_count, 1);
    assert_eq!(scoped_fixed.untested_count, 0);
    assert_eq!(scoped_fixed.before_avg_sql, 12.0);
    assert_eq!(scoped_fixed.after_avg_sql, 2.0);
    assert_eq!(scoped_fixed.before_p95_db_ms, 80);
    assert_eq!(scoped_fixed.after_p95_db_ms, 8);

    // 2. Untested when target route was not exercised at all
    let after_untested = CaptureSnapshot {
        capture_id: "cap-after-2".to_owned(),
        label: "after-2".to_owned(),
        requests: vec![mk_sample("GET", "/api/health", 5, 0, 0)],
        findings: Vec::new(),
    };
    let untested = verify_fix(&before, &after_untested, Some("/api/orders"));
    assert_eq!(untested.verdict, FixVerdict::Untested);
    assert_eq!(untested.untested_count, 1);

    // 3. NotFixed when finding remains open
    let after_open = CaptureSnapshot {
        capture_id: "cap-after-3".to_owned(),
        label: "after-3".to_owned(),
        requests: vec![mk_sample("POST", "/api/orders", 130, 75, 11)],
        findings: vec![mk_finding(
            "n-plus-one",
            RuleClass::Performance,
            "POST",
            "/api/orders",
            "fp1",
        )],
    };
    let not_fixed = verify_fix(&before, &after_open, Some("POST /api/orders"));
    assert_eq!(not_fixed.verdict, FixVerdict::NotFixed);
    assert_eq!(not_fixed.open_count, 1);

    // 4. Regressed when a new finding appears
    let after_regressed = CaptureSnapshot {
        capture_id: "cap-after-4".to_owned(),
        label: "after-4".to_owned(),
        requests: vec![
            mk_sample("POST", "/api/orders", 30, 10, 2),
            mk_sample("GET", "/api/feed", 20, 5, 1),
        ],
        findings: vec![mk_finding(
            "write-without-tx",
            RuleClass::Critical,
            "POST",
            "/api/orders",
            "fp-new",
        )],
    };
    let regressed = verify_fix(&before, &after_regressed, None);
    assert_eq!(regressed.verdict, FixVerdict::Regressed);
    assert_eq!(regressed.new_count, 1);
    assert_eq!(regressed.resolved_count, 2);
}
