use super::*;
use crate::event::Attribution;
use serde_json::json;

fn req(route: &str, duration_ms: u64, query_count: u64, rows_written: u64) -> CompareRequestSample {
    CompareRequestSample {
        normalized_route: route.to_owned(),
        duration_ms,
        query_count,
        rows_written,
    }
}

fn finding(rule_id: &str, class: RuleClass, route: &str, fp: &str) -> Finding {
    Finding {
        id: format!("{rule_id}-{route}-{fp}"),
        capture_id: Some("c".to_owned()),
        rule_id: rule_id.to_owned(),
        class,
        route: route.to_owned(),
        sql_fingerprint: fp.to_owned(),
        attribution: Some(Attribution::Likely),
        summary: format!("{rule_id} on {route}"),
        why: "why".to_owned(),
        fix_direction: "fix".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 100,
        last_seen_ts_ms: 200,
    }
}

#[test]
fn normalizes_per_request_metrics_when_request_counts_differ() {
    // Before: 2 requests to /api/feed totaling 20 queries (10.0 avg/req)
    // After:  4 requests to /api/feed totaling 8 queries (2.0 avg/req)
    let before = CaptureSnapshot {
        capture_id: "cap-before".to_owned(),
        label: "buggy".to_owned(),
        requests: vec![
            req("/api/feed", 100, 10, 0),
            req("/api/feed", 200, 10, 0),
            req("/api/old-only", 30, 1, 2),
        ],
        findings: vec![
            finding("n-plus-one", RuleClass::Performance, "/api/feed", "fp-cust"),
            finding("mass-write", RuleClass::Critical, "/api/old-only", "fp-del"),
        ],
    };

    let after = CaptureSnapshot {
        capture_id: "cap-after".to_owned(),
        label: "fixed".to_owned(),
        requests: vec![
            req("/api/feed", 20, 2, 0),
            req("/api/feed", 30, 2, 0),
            req("/api/feed", 40, 2, 0),
            req("/api/feed", 50, 2, 0),
            req("/api/new-only", 15, 1, 3),
        ],
        findings: vec![finding(
            "slow-db",
            RuleClass::Performance,
            "/api/new-only",
            "fp-slow",
        )],
    };

    let diff = compare_captures(&before, &after);
    assert_eq!(diff.status, CompareStatus::Ok);
    assert!(diff.message.is_none());
    assert_eq!(diff.only_in_before, vec!["/api/old-only"]);
    assert_eq!(diff.only_in_after, vec!["/api/new-only"]);

    let feed = diff
        .routes
        .iter()
        .find(|r| r.route == "/api/feed")
        .expect("missing /api/feed");
    assert_eq!(feed.presence, RoutePresence::Both);
    assert_eq!(feed.before_requests, 2);
    assert_eq!(feed.after_requests, 4);
    assert!((feed.before_avg_queries_per_req - 10.0).abs() < f64::EPSILON);
    assert!((feed.after_avg_queries_per_req - 2.0).abs() < f64::EPSILON);
    assert!((feed.delta_avg_queries_per_req - (-8.0)).abs() < f64::EPSILON);
    assert_eq!(feed.before_p50_ms, 150);
    assert_eq!(feed.after_p50_ms, 35);
    assert_eq!(feed.delta_p50_ms, -115);
    assert_eq!(feed.before_max_ms, 200);
    assert_eq!(feed.after_max_ms, 50);
    assert_eq!(feed.findings_resolved.len(), 1);
    assert_eq!(feed.findings_resolved[0].rule_id, "n-plus-one");
    assert!(feed.findings_new.is_empty());

    // Totals: before = 21 queries / 3 reqs = 7.0; after = 9 queries / 5 reqs = 1.8
    assert_eq!(diff.totals.before_requests, 3);
    assert_eq!(diff.totals.after_requests, 5);
    assert!((diff.totals.before_avg_queries_per_req - 7.0).abs() < f64::EPSILON);
    assert!((diff.totals.after_avg_queries_per_req - 1.8).abs() < f64::EPSILON);
    assert!((diff.totals.delta_avg_queries_per_req - (-5.2)).abs() < f64::EPSILON);
    assert_eq!(diff.totals.before_rows_written, 2);
    assert_eq!(diff.totals.after_rows_written, 3);
    assert_eq!(diff.totals.delta_rows_written, 1);
    assert_eq!(diff.totals.findings_resolved_count, 2);
    assert_eq!(diff.totals.findings_new_count, 1);
    // Critical finding comes first in resolved list
    assert_eq!(diff.findings_resolved[0].class, RuleClass::Critical);
    assert_eq!(diff.findings_resolved[1].class, RuleClass::Performance);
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
        requests: vec![req("/api/orders", 40, 3, 1)],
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
    assert_eq!(b_empty.only_in_after, vec!["/api/orders"]);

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
    assert_eq!(a_empty.only_in_before, vec!["/api/orders"]);

    let both_empty = compare_captures(&empty, &empty);
    assert_eq!(both_empty.status, CompareStatus::BothEmpty);
    assert!(
        both_empty
            .message
            .as_deref()
            .unwrap_or("")
            .contains("0 requests")
    );
    assert!(!both_empty.totals.delta_avg_queries_per_req.is_nan());
    assert_eq!(both_empty.totals.delta_avg_queries_per_req, 0.0);
}
