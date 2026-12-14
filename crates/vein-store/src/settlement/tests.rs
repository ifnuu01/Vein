use crate::{SettledQueryUpdate, SettledRequestUpdate, SqliteStore, Store};
use vein_core::event::{Attribution, HttpEvent, IngestMeta, QueryEvent, TxState};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_core::view::{CandidateScore, RequestAggregates, TwinMetadata, TwinRole};

#[test]
fn settlement_roundtrip_updates_aggregates_twins_and_candidates() {
    let store = SqliteStore::open_in_memory().unwrap();
    let req = HttpEvent {
        id: "req-1".to_owned(),
        capture_id: None,
        method: "GET".to_owned(),
        path: "/api/orders".to_owned(),
        normalized_route: "/api/orders".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: 1_000,
        end_ts_ms: 1_100,
        duration_ms: 100,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };
    let qry = QueryEvent {
        id: "qry-1".to_owned(),
        capture_id: None,
        connection_id: "c1".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: "select * from orders".to_owned(),
        sql_fingerprint: "fp-1".to_owned(),
        param_count: 0,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: Some("SELECT 5".to_owned()),
        rows_affected: Some(5),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 1_010,
        end_ts_ms: 1_040,
        duration_ms: 30,
        traceparent: None,
        meta: IngestMeta::default(),
    };

    store
        .insert_request(&redact_http_event(req, 64 * 1024))
        .unwrap();
    store.insert_query(&redact_query_event(qry)).unwrap();

    assert_eq!(store.latest_unsettled_end_ts().unwrap(), Some(1_100));
    assert_eq!(
        store.unsettled_window_bounds(1_100, 100).unwrap(),
        Some((1_000, 1_100))
    );

    let aggs = RequestAggregates {
        http_total_ms: 100,
        db_total_ms: 30,
        query_count: 1,
        rows_read: 5,
        rows_written: 0,
        final_tx_state: TxState::Idle,
    };
    let twin = Some(TwinMetadata {
        group_id: "twin-1".to_owned(),
        role: TwinRole::Primary,
        peer_request_id: "req-2".to_owned(),
        delta_ms: 25,
    });
    let cand = CandidateScore {
        request_id: "req-1".to_owned(),
        normalized_route: "/api/orders".to_owned(),
        overlap_ms: 30,
        share_bps: 10_000,
        tightness_bps: 3_000,
    };

    store
        .apply_settlement_updates(
            &[SettledRequestUpdate {
                request_id: "req-1".to_owned(),
                aggregates: aggs,
                twin: twin.clone(),
            }],
            &[SettledQueryUpdate {
                query_id: "qry-1".to_owned(),
                request_id: Some("req-1".to_owned()),
                attribution: Attribution::Likely,
                candidates: vec![cand.clone()],
            }],
            2_000,
        )
        .unwrap();

    assert_eq!(store.latest_unsettled_end_ts().unwrap(), None);
    assert_eq!(store.unsettled_window_bounds(2_000, 100).unwrap(), None);
    let (got_aggs, got_twin, settled) = store.get_request_settlement("req-1").unwrap().unwrap();
    assert!(settled);
    assert_eq!(got_aggs, aggs);
    assert_eq!(got_twin, twin);

    let loaded = store.load_settlement_window(900, 1_200, 100).unwrap();
    assert_eq!(loaded.queries[0].candidates, vec![cand]);
}

#[test]
fn load_settlement_window_includes_full_queries_of_straddling_requests() {
    let store = SqliteStore::open_in_memory().unwrap();
    let req = HttpEvent {
        id: "req-straddle".to_owned(),
        capture_id: None,
        method: "GET".to_owned(),
        path: "/api/products".to_owned(),
        normalized_route: "/api/products".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: 1_000,
        end_ts_ms: 1_120,
        duration_ms: 120,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };
    store
        .insert_request(&redact_http_event(req, 64 * 1024))
        .unwrap();

    for idx in 0..7_i64 {
        let q = QueryEvent {
            id: format!("qry-straddle-{idx}"),
            capture_id: None,
            connection_id: "c1".to_owned(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: "select * from reviews where product_id = ?".to_owned(),
            sql_fingerprint: "fp-rev".to_owned(),
            param_count: 1,
            param_types: None,
            params_redacted: Vec::new(),
            command_tag: Some("SELECT 1".to_owned()),
            rows_affected: Some(1),
            tx_state: TxState::Idle,
            error_message: None,
            parse_failed: false,
            start_ts_ms: 1_002 + idx * 15,
            end_ts_ms: 1_016 + idx * 15,
            duration_ms: 14,
            traceparent: None,
            meta: IngestMeta::default(),
        };
        store.insert_query(&redact_query_event(q)).unwrap();
    }

    // Window start arrives halfway through the request (e.g. a resettlement lookback).
    let loaded = store.load_settlement_window(1_060, 1_200, 100).unwrap();
    assert_eq!(loaded.requests.len(), 1);
    assert_eq!(loaded.queries.len(), 7);
}
