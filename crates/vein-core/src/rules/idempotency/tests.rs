use super::*;
use crate::event::{HttpEvent, IngestMeta, QueryEvent, TxState};
use crate::rules::{RuleEngine, is_rule_enabled};
use crate::view::RequestAggregates;
use std::collections::BTreeSet;

fn mk_rv(
    id: &str,
    path: &str,
    status: u16,
    headers: Vec<(&str, &str)>,
    queries: Vec<QueryEvent>,
    ts: i64,
) -> RequestView {
    RequestView {
        request: HttpEvent {
            id: id.to_owned(),
            capture_id: None,
            method: "POST".to_owned(),
            path: path.to_owned(),
            normalized_route: path.to_owned(),
            query_string: None,
            status,
            start_ts_ms: ts,
            end_ts_ms: ts + 30,
            duration_ms: 30,
            request_headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            response_headers: Vec::new(),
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

fn mk_write(id: &str, sql: &str) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: "c1".to_owned(),
        request_id: Some("r1".to_owned()),
        attribution: Attribution::Exact,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: "fp1".to_owned(),
        param_count: 1,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: Some("INSERT 0 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 105,
        end_ts_ms: 115,
        duration_ms: 10,
        traceparent: None,
        meta: IngestMeta::default(),
    }
}

#[test]
fn missing_idempotency_off_by_default_and_fires_when_strict_enabled() {
    let default_cfg = VeinConfig::default();
    assert!(!is_rule_enabled(RULE_ID_MISSING, &default_cfg));

    let mut strict_cfg = VeinConfig::default();
    strict_cfg.rules.strict = true;
    assert!(is_rule_enabled(RULE_ID_MISSING, &strict_cfg));

    let tp = mk_rv(
        "r1",
        "/api/payments",
        201,
        vec![],
        vec![mk_write("q1", "INSERT INTO payments (id) VALUES ($1)")],
        100,
    );
    assert_eq!(MissingIdempotencyKeyRule.check(&tp, &strict_cfg).len(), 1);

    let win = WindowView {
        window_start_ms: 0,
        window_end_ms: 500,
        requests: vec![tp],
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    let engine = RuleEngine::new();
    assert!(
        !engine
            .evaluate(&win, &default_cfg)
            .iter()
            .any(|f| f.rule_id == RULE_ID_MISSING)
    );
    assert!(
        engine
            .evaluate(&win, &strict_cfg)
            .iter()
            .any(|f| f.rule_id == RULE_ID_MISSING)
    );
}

#[test]
fn missing_idempotency_respects_header_allowlist_and_ignore_tables() {
    let mut strict_cfg = VeinConfig::default();
    strict_cfg.rules.strict = true;
    strict_cfg.allow.missing_idempotency = vec!["POST /api/orders/preview".to_owned()];

    let with_hdr = mk_rv(
        "r2",
        "/api/payments",
        201,
        vec![("X-Idempotency-Key", "idem-123")],
        vec![mk_write("q1", "INSERT INTO payments (id) VALUES ($1)")],
        100,
    );
    assert!(
        MissingIdempotencyKeyRule
            .check(&with_hdr, &strict_cfg)
            .is_empty()
    );

    let allowed = mk_rv(
        "r3",
        "/api/orders/preview",
        200,
        vec![],
        vec![mk_write("q1", "INSERT INTO orders (id) VALUES ($1)")],
        100,
    );
    assert!(
        MissingIdempotencyKeyRule
            .check(&allowed, &strict_cfg)
            .is_empty()
    );

    let ignored_tbl = mk_rv(
        "r4",
        "/api/checkout",
        200,
        vec![],
        vec![mk_write("q1", "INSERT INTO sessions (id) VALUES ($1)")],
        100,
    );
    assert!(
        MissingIdempotencyKeyRule
            .check(&ignored_tbl, &strict_cfg)
            .is_empty()
    );
}

#[test]
fn cached_5xx_flags_zero_query_retry_with_same_key() {
    let cfg = VeinConfig::default();
    let r1 = mk_rv(
        "r1",
        "/api/charges",
        500,
        vec![("Idempotency-Key", "k-99")],
        vec![mk_write("q1", "INSERT INTO charges (id) VALUES ($1)")],
        100,
    );
    let r2_cached = mk_rv(
        "r2",
        "/api/charges",
        502,
        vec![("idempotency-key", "k-99")],
        Vec::new(),
        200,
    );
    let win_tp = WindowView {
        window_start_ms: 0,
        window_end_ms: 500,
        requests: vec![r1, r2_cached],
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    assert_eq!(Cached5xxOnIdempotentRetryRule.check(&win_tp, &cfg).len(), 1);
}

#[test]
fn cached_5xx_ignores_reexecuted_retry_or_200_retry() {
    let cfg = VeinConfig::default();
    let r1 = mk_rv(
        "r1",
        "/api/charges",
        500,
        vec![("Idempotency-Key", "k-99")],
        vec![mk_write("q1", "INSERT INTO charges (id) VALUES ($1)")],
        100,
    );
    let r2_reexec = mk_rv(
        "r2",
        "/api/charges",
        500,
        vec![("Idempotency-Key", "k-99")],
        vec![mk_write("q2", "INSERT INTO charges (id) VALUES ($1)")],
        200,
    );
    let win_neg = WindowView {
        window_start_ms: 0,
        window_end_ms: 500,
        requests: vec![r1, r2_reexec],
        queries: Vec::new(),
        connection_states: Vec::new(),
        twin_links: Vec::new(),
        deduplicated_query_ids: BTreeSet::new(),
        attribution_details: BTreeMap::new(),
    };
    assert!(
        Cached5xxOnIdempotentRetryRule
            .check(&win_neg, &cfg)
            .is_empty()
    );
}
