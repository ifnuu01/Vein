use super::*;
use vein_core::compare::{CaptureSnapshot, CompareRequestSample};
use vein_core::event::{Attribution, RuleClass};

fn mk_req(method: &str, route: &str, db_ms: u64, q: u64) -> CompareRequestSample {
    CompareRequestSample {
        method: method.to_owned(),
        normalized_route: route.to_owned(),
        duration_ms: db_ms + 10,
        db_total_ms: db_ms,
        query_count: q,
        rows_written: 0,
    }
}

fn mk_finding(rule: &str, class: RuleClass, method: &str, route: &str, fp: &str) -> Finding {
    Finding {
        id: format!("{rule}-{method}-{route}"),
        capture_id: Some("c".to_owned()),
        rule_id: rule.to_owned(),
        class,
        method: method.to_owned(),
        route: route.to_owned(),
        sql_fingerprint: fp.to_owned(),
        attribution: Some(Attribution::Exact),
        summary: format!("{rule} on `{route}`"),
        why: "w".to_owned(),
        fix_direction: "d".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 100,
        last_seen_ts_ms: 200,
    }
}

#[test]
fn compare_report_never_marks_before_only_resolved_and_requires_zero_issues_for_clean() {
    let before = CaptureSnapshot {
        capture_id: "b".to_owned(),
        label: "before-fix".to_owned(),
        requests: vec![
            mk_req("POST", "/api/orders", 147, 38),
            mk_req("GET", "/api/invoices", 24, 1),
            mk_req("GET", "/api/reports/export", 82, 1),
        ],
        findings: vec![
            mk_finding(
                "mass-write",
                RuleClass::Critical,
                "POST",
                "/api/orders",
                "fp1",
            ),
            mk_finding(
                "tenant-filter-missing",
                RuleClass::High,
                "GET",
                "/api/invoices",
                "fp2",
            ),
            mk_finding(
                "tenant-filter-missing",
                RuleClass::High,
                "GET",
                "/api/reports/export",
                "fp3",
            ),
        ],
    };
    let after = CaptureSnapshot {
        capture_id: "a".to_owned(),
        label: "after-fix".to_owned(),
        requests: vec![
            mk_req("POST", "/api/orders", 17, 6),
            mk_req("GET", "/api/invoices", 11, 1),
            mk_req("POST", "/api/refunds", 15, 2),
        ],
        findings: vec![
            mk_finding(
                "tenant-filter-missing",
                RuleClass::High,
                "GET",
                "/api/invoices",
                "fp2",
            ),
            mk_finding(
                "write-without-tx",
                RuleClass::High,
                "POST",
                "/api/refunds",
                "",
            ),
        ],
    };

    let diff = compare_captures(&before, &after);
    let md = render_compare_report_markdown(&diff, None);

    assert!(md.contains("## Resolved (1)"));
    assert!(md.contains("## Open (still present) (1)"));
    assert!(md.contains("## Not tested in After (1)"));
    assert!(md.contains("`GET /api/reports/export`"));
    assert!(md.contains("## New regressions (1)"));
    assert!(md.contains("**Verdict:** not clean: 1 open, 1 not tested, 1 new."));
    assert!(md.contains("| p95 DB time | 147 ms | 17 ms |"));
}
