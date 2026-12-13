//! End-to-end `RuleEngine` tests for Tier-2 rules (TKT-VEIN-09b).

use std::collections::{BTreeMap, BTreeSet};
use vein_core::config::VeinConfig;
use vein_core::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
use vein_core::rules::RuleEngine;
use vein_core::sql::SqlAnalyzer;
use vein_core::view::{RequestAggregates, RequestView, WindowView};

fn mk_analyzed_query(
    id: &str,
    req_id: &str,
    conn_id: &str,
    raw_sql: &str,
    param_count: usize,
    timing: (i64, u64),
    analyzer: &SqlAnalyzer,
) -> QueryEvent {
    let (start_ts_ms, duration_ms) = timing;
    let analysis = analyzer.analyze(raw_sql);
    QueryEvent {
        id: id.to_owned(),
        capture_id: Some("cap-t2".to_owned()),
        connection_id: conn_id.to_owned(),
        request_id: Some(req_id.to_owned()),
        attribution: Attribution::Exact,
        sql_normalized: analysis.sql_normalized,
        sql_fingerprint: analysis.sql_fingerprint,
        param_count,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: analysis.parse_failed,
        start_ts_ms,
        end_ts_ms: start_ts_ms + i64::try_from(duration_ms).unwrap_or(0),
        duration_ms,
        traceparent: None,
        meta: IngestMeta {
            sql_facts: analysis.facts,
            ..IngestMeta::default()
        },
    }
}

fn mk_req(
    id: &str,
    method: &str,
    route: &str,
    qs: Option<&str>,
    queries: Vec<QueryEvent>,
    start_ts_ms: i64,
) -> RequestView {
    RequestView {
        request: HttpEvent {
            id: id.to_owned(),
            capture_id: Some("cap-t2".to_owned()),
            method: method.to_owned(),
            path: route.to_owned(),
            normalized_route: route.to_owned(),
            query_string: qs.map(ToOwned::to_owned),
            status: 200,
            start_ts_ms,
            end_ts_ms: start_ts_ms + 120,
            duration_ms: 120,
            request_headers: vec![("authorization".to_owned(), "[REDACTED]".to_owned())],
            response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            request_body: None,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: None,
        },
        queries,
        twin: None,
        deduplicated_query_ids: BTreeSet::new(),
        aggregates: RequestAggregates::default(),
    }
}

#[test]
fn rule_engine_fires_default_enabled_tier2_rules_and_gates_strict_posture_rules() {
    let analyzer = SqlAnalyzer::new();
    let cfg = VeinConfig::default();

    let r1 = mk_req(
        "r1",
        "GET",
        "/api/orders",
        Some("q=foo"),
        vec![
            mk_analyzed_query(
                "q-off",
                "r1",
                "c1",
                "SELECT * FROM orders ORDER BY id LIMIT 20 OFFSET 2500",
                0,
                (1_010, 10),
                &analyzer,
            ),
            mk_analyzed_query(
                "q-like",
                "r1",
                "c1",
                "SELECT id FROM users WHERE email LIKE '%@corp.io'",
                0,
                (1_025, 10),
                &analyzer,
            ),
            mk_analyzed_query(
                "q-jsonb",
                "r1",
                "c1",
                "SELECT id FROM events WHERE payload @> $1::jsonb",
                1,
                (1_040, 65),
                &analyzer,
            ),
        ],
        1_000,
    );

    let r2 = mk_req(
        "r2",
        "POST",
        "/api/auth/login",
        None,
        vec![mk_analyzed_query(
            "q-lock-1",
            "r2",
            "c1",
            "SELECT id FROM wallets WHERE id = $1 FOR UPDATE",
            1,
            (2_010, 30),
            &analyzer,
        )],
        2_000,
    );

    let r3 = mk_req(
        "r3",
        "POST",
        "/api/wallets/:id",
        None,
        vec![mk_analyzed_query(
            "q-lock-2",
            "r3",
            "c2",
            "SELECT id FROM wallets WHERE id = $1 FOR UPDATE",
            1,
            (2_020, 30),
            &analyzer,
        )],
        2_005,
    );

    let window = WindowView {
        window_start_ms: 900,
        window_end_ms: 2_500,
        requests: vec![r1, r2, r3],
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };

    let engine = RuleEngine::new();
    let findings = engine.evaluate(&window, &cfg);
    let ids: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();

    for expected in [
        "deep-offset-pagination",
        "leading-wildcard-like",
        "unindexed-jsonb-filter",
        "select-for-update-contention",
        "unparameterized-sql",
        "missing-rate-limit-auth",
    ] {
        assert!(ids.contains(expected), "expected `{expected}` in {ids:?}");
    }

    // Strict-posture rules must stay gated off by default in RuleEngine::new().
    for strict_id in [
        "select-star",
        "missing-cache-control-sensitive",
        "missing-security-headers",
    ] {
        assert!(
            !ids.contains(strict_id),
            "strict rule `{strict_id}` must not fire by default"
        );
    }

    // evaluate_tracked produces matching tracked findings.
    let tracked = engine.evaluate_tracked(&window, &cfg);
    let tracked_ids: BTreeSet<&str> = tracked.iter().map(|t| t.finding.rule_id.as_str()).collect();
    assert_eq!(ids, tracked_ids);
}
