use super::*;
use crate::event::{Attribution, RuleClass};
use serde_json::json;

fn req(
    method: &str,
    route: &str,
    duration_ms: u64,
    db_total_ms: u64,
    query_count: u64,
    rows_written: u64,
) -> CompareRequestSample {
    CompareRequestSample {
        method: method.to_owned(),
        normalized_route: route.to_owned(),
        duration_ms,
        db_total_ms,
        query_count,
        rows_written,
    }
}

fn finding(rule_id: &str, class: RuleClass, method: &str, route: &str, fp: &str) -> Finding {
    Finding {
        id: format!("{rule_id}-{method}-{route}-{fp}"),
        capture_id: Some("c".to_owned()),
        rule_id: rule_id.to_owned(),
        class,
        method: method.to_owned(),
        route: route.to_owned(),
        sql_fingerprint: fp.to_owned(),
        attribution: Some(Attribution::Likely),
        summary: format!("{rule_id} on {method} {route}"),
        why: "why".to_owned(),
        fix_direction: "fix".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 100,
        last_seen_ts_ms: 200,
    }
}

#[test]
fn normalizes_per_request_metrics_and_marks_before_only_as_untested() {
    let before = CaptureSnapshot {
        capture_id: "cap-before".to_owned(),
        label: "buggy".to_owned(),
        requests: vec![
            req("GET", "/api/feed", 100, 60, 10, 0),
            req("GET", "/api/feed", 200, 140, 10, 0),
            req("DELETE", "/api/old-only", 30, 10, 1, 2),
        ],
        findings: vec![
            finding(
                "n-plus-one",
                RuleClass::Performance,
                "GET",
                "/api/feed",
                "fp-cust",
            ),
            finding(
                "mass-write",
                RuleClass::Critical,
                "DELETE",
                "/api/old-only",
                "fp-del",
            ),
        ],
    };

    let after = CaptureSnapshot {
        capture_id: "cap-after".to_owned(),
        label: "fixed".to_owned(),
        requests: vec![
            req("GET", "/api/feed", 20, 5, 2, 0),
            req("GET", "/api/feed", 30, 8, 2, 0),
            req("GET", "/api/feed", 40, 12, 2, 0),
            req("GET", "/api/feed", 50, 18, 2, 0),
            req("POST", "/api/new-only", 15, 7, 1, 3),
        ],
        findings: vec![finding(
            "slow-db",
            RuleClass::Performance,
            "POST",
            "/api/new-only",
            "fp-slow",
        )],
    };

    let diff = compare_captures(&before, &after);
    assert_eq!(diff.status, CompareStatus::Ok);
    assert!(diff.message.is_none());
    assert_eq!(diff.only_in_before, vec!["DELETE /api/old-only"]);
    assert_eq!(diff.only_in_after, vec!["POST /api/new-only"]);
    // 1 shared endpoint (GET /api/feed) out of 3 unique = 0.33
    assert!((diff.endpoint_overlap_ratio - 0.33).abs() < f64::EPSILON);

    let feed = diff
        .routes
        .iter()
        .find(|r| r.endpoint == "GET /api/feed")
        .expect("missing GET /api/feed");
    assert_eq!(feed.presence, RoutePresence::Both);
    assert_eq!(feed.before_requests, 2);
    assert_eq!(feed.after_requests, 4);
    assert!((feed.before_avg_queries_per_req - 10.0).abs() < f64::EPSILON);
    assert!((feed.after_avg_queries_per_req - 2.0).abs() < f64::EPSILON);
    assert!((feed.delta_avg_queries_per_req - (-8.0)).abs() < f64::EPSILON);
    assert_eq!(feed.before_p50_ms, 150);
    assert_eq!(feed.after_p50_ms, 35);
    assert_eq!(feed.delta_p50_ms, -115);
    assert_eq!(feed.before_p95_db_ms, 140);
    assert_eq!(feed.after_p95_db_ms, 18);
    assert_eq!(feed.delta_p95_db_ms, -122);
    assert_eq!(feed.findings_resolved.len(), 1);
    assert_eq!(feed.findings_resolved[0].rule_id, "n-plus-one");
    assert!(feed.findings_open.is_empty());
    assert!(feed.findings_untested.is_empty());
    assert!(feed.findings_new.is_empty());

    // Totals: before = 21 queries / 3 reqs = 7.0; after = 9 queries / 5 reqs = 1.8
    assert_eq!(diff.totals.before_requests, 3);
    assert_eq!(diff.totals.after_requests, 5);
    assert!((diff.totals.before_avg_queries_per_req - 7.0).abs() < f64::EPSILON);
    assert!((diff.totals.after_avg_queries_per_req - 1.8).abs() < f64::EPSILON);
    assert!((diff.totals.delta_avg_queries_per_req - (-5.2)).abs() < f64::EPSILON);
    assert_eq!(diff.totals.before_p95_db_ms, 140);
    assert_eq!(diff.totals.after_p95_db_ms, 18);
    assert_eq!(diff.totals.delta_p95_db_ms, -122);
    assert_eq!(diff.totals.before_rows_written, 2);
    assert_eq!(diff.totals.after_rows_written, 3);
    assert_eq!(diff.totals.delta_rows_written, 1);
    // Honest rule: BeforeOnly finding goes to untested, NOT resolved!
    assert_eq!(diff.totals.findings_resolved_count, 1);
    assert_eq!(diff.totals.findings_open_count, 0);
    assert_eq!(diff.totals.findings_untested_count, 1);
    assert_eq!(diff.totals.findings_new_count, 1);
    assert_eq!(diff.findings_resolved[0].class, RuleClass::Performance);
    assert_eq!(diff.findings_untested[0].class, RuleClass::Critical);
    assert_eq!(diff.findings_untested[0].endpoint, "DELETE /api/old-only");
}

#[test]
fn distinguishes_get_and_post_on_same_path_and_classifies_open_resolved_new() {
    let before = CaptureSnapshot {
        capture_id: "b".to_owned(),
        label: "before".to_owned(),
        requests: vec![
            req("GET", "/api/orders", 15, 6, 1, 0),
            req("POST", "/api/orders", 120, 90, 20, 5),
            req("GET", "/api/invoices", 40, 20, 1, 0),
        ],
        findings: vec![
            finding(
                "mass-write",
                RuleClass::Critical,
                "POST",
                "/api/orders",
                "fp-mw",
            ),
            finding(
                "write-without-tx",
                RuleClass::High,
                "POST",
                "/api/orders",
                "",
            ),
            finding(
                "n-plus-one",
                RuleClass::Performance,
                "POST",
                "/api/orders",
                "fp-n1",
            ),
            finding(
                "tenant-filter-missing",
                RuleClass::High,
                "GET",
                "/api/invoices",
                "fp-inv",
            ),
        ],
    };

    let after = CaptureSnapshot {
        capture_id: "a".to_owned(),
        label: "after".to_owned(),
        requests: vec![
            req("GET", "/api/orders", 14, 5, 1, 0),
            req("POST", "/api/orders", 30, 12, 2, 5),
            req("GET", "/api/invoices", 38, 19, 1, 0),
        ],
        findings: vec![
            finding(
                "tenant-filter-missing",
                RuleClass::High,
                "GET",
                "/api/invoices",
                "fp-inv",
            ),
            finding(
                "slow-db",
                RuleClass::Performance,
                "POST",
                "/api/orders",
                "fp-new1",
            ),
            finding(
                "app-overhead",
                RuleClass::Performance,
                "GET",
                "/api/orders",
                "",
            ),
        ],
    };

    let diff = compare_captures(&before, &after);
    // 3 fixed (all on POST /api/orders), 1 open (GET /api/invoices), 2 new
    assert_eq!(diff.totals.findings_resolved_count, 3);
    assert_eq!(diff.totals.findings_open_count, 1);
    assert_eq!(diff.totals.findings_untested_count, 0);
    assert_eq!(diff.totals.findings_new_count, 2);
    assert!((diff.endpoint_overlap_ratio - 1.0).abs() < f64::EPSILON);

    let get_orders = diff
        .routes
        .iter()
        .find(|r| r.endpoint == "GET /api/orders")
        .expect("missing GET /api/orders");
    let post_orders = diff
        .routes
        .iter()
        .find(|r| r.endpoint == "POST /api/orders")
        .expect("missing POST /api/orders");
    assert_eq!(get_orders.findings_new.len(), 1);
    assert!(get_orders.findings_resolved.is_empty());
    assert_eq!(post_orders.findings_resolved.len(), 3);
    assert_eq!(post_orders.findings_new.len(), 1);

    // Swap before/after when all endpoints are Both flips resolved <-> new
    let swapped = compare_captures(&after, &before);
    assert_eq!(swapped.totals.findings_resolved_count, 2);
    assert_eq!(swapped.totals.findings_new_count, 3);
    assert_eq!(swapped.totals.findings_open_count, 1);
}

#[test]
fn nearest_rank_p95_handles_0_1_2_and_20_samples() {
    assert_eq!(p95_u64(&[]), 0);
    assert_eq!(p95_u64(&[42]), 42);
    assert_eq!(p95_u64(&[10, 90]), 90);
    let twenty: Vec<u64> = (1..=20).map(|x| x * 10).collect();
    assert_eq!(p95_u64(&twenty), 190);
}

#[test]
fn zero_requests_on_either_or_both_sides_returns_clear_status_without_div_by_zero() {
    let empty = CaptureSnapshot {
        capture_id: "empty".to_owned(),
        label: "empty".to_owned(),
        requests: Vec::new(),
        findings: Vec::new(),
    };
    let non_empty = CaptureSnapshot {
        capture_id: "non-empty".to_owned(),
        label: "has-reqs".to_owned(),
        requests: vec![req("POST", "/api/orders", 40, 12, 3, 1)],
        findings: Vec::new(),
    };

    let b_empty = compare_captures(&empty, &non_empty);
    assert_eq!(b_empty.status, CompareStatus::BeforeEmpty);
    assert!(
        b_empty
            .message
            .as_deref()
            .unwrap_or("")
            .contains("0 requests")
    );
    assert!(!b_empty.totals.before_avg_queries_per_req.is_nan());
    assert_eq!(b_empty.totals.before_avg_queries_per_req, 0.0);
    assert_eq!(b_empty.totals.before_p50_ms, 0);
    assert_eq!(b_empty.totals.before_p95_db_ms, 0);
    assert_eq!(b_empty.only_in_after, vec!["POST /api/orders"]);

    let a_empty = compare_captures(&non_empty, &empty);
    assert_eq!(a_empty.status, CompareStatus::AfterEmpty);
    assert!(
        a_empty
            .message
            .as_deref()
            .unwrap_or("")
            .contains("0 requests")
    );
    assert!(!a_empty.totals.after_avg_queries_per_req.is_nan());
    assert_eq!(a_empty.totals.after_avg_queries_per_req, 0.0);
    assert_eq!(a_empty.totals.after_p95_db_ms, 0);
    assert_eq!(a_empty.only_in_before, vec!["POST /api/orders"]);

    let both_empty = compare_captures(&empty, &empty);
    assert_eq!(both_empty.status, CompareStatus::BothEmpty);
    assert!((both_empty.endpoint_overlap_ratio - 0.0).abs() < f64::EPSILON);
    assert!(!both_empty.totals.delta_avg_queries_per_req.is_nan());
    assert_eq!(both_empty.totals.delta_avg_queries_per_req, 0.0);
}
