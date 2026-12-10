use crate::{SettledQueryUpdate, SettledRequestUpdate, SqliteStore, Store};
use serde_json::json;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, Finding, HttpEvent, IngestMeta, QueryEvent, RuleClass,
    TxState,
};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_core::view::RequestAggregates;

#[test]
fn capture_lifecycle_summary_snapshot_and_filtered_findings_roundtrip() {
    let store = SqliteStore::open_in_memory().unwrap();

    let cap1 = Capture {
        id: "cap-1".to_owned(),
        label: "before".to_owned(),
        started_ts_ms: 1_000,
        stopped_ts_ms: None,
        status: CaptureStatus::Active,
        timeout_s: 300,
        pinned: false,
    };
    store.create_capture(&cap1).unwrap();
    assert_eq!(
        store.get_active_capture().unwrap().map(|c| c.id),
        Some("cap-1".to_owned())
    );

    let req = HttpEvent {
        id: "r1".to_owned(),
        capture_id: Some("cap-1".to_owned()),
        method: "GET".to_owned(),
        path: "/api/orders/1".to_owned(),
        normalized_route: "/api/orders/:id".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: 1_100,
        end_ts_ms: 1_140,
        duration_ms: 40,
        request_headers: vec![("authorization".to_owned(), "Bearer tok".to_owned())],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        request_body: None,
        response_body: Some(r#"{"ok":true}"#.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };
    let qry = QueryEvent {
        id: "q1".to_owned(),
        capture_id: Some("cap-1".to_owned()),
        connection_id: "c1".to_owned(),
        request_id: Some("r1".to_owned()),
        attribution: Attribution::Likely,
        sql_normalized: "SELECT * FROM orders WHERE id = $1".to_owned(),
        sql_fingerprint: "fp-orders".to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["1".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 1_110,
        end_ts_ms: 1_120,
        duration_ms: 10,
        traceparent: None,
        meta: IngestMeta::default(),
    };
    store
        .insert_request(&redact_http_event(req, 64 * 1024))
        .unwrap();
    store.insert_query(&redact_query_event(qry)).unwrap();
    store
        .apply_settlement_updates(
            &[SettledRequestUpdate {
                request_id: "r1".to_owned(),
                aggregates: RequestAggregates {
                    http_total_ms: 40,
                    db_total_ms: 10,
                    query_count: 1,
                    rows_read: 1,
                    rows_written: 0,
                    final_tx_state: TxState::Idle,
                },
                twin: None,
            }],
            &[SettledQueryUpdate {
                query_id: "q1".to_owned(),
                request_id: Some("r1".to_owned()),
                attribution: Attribution::Likely,
                candidates: Vec::new(),
            }],
            1_200,
        )
        .unwrap();

    let f_crit = Finding {
        id: "f1".to_owned(),
        capture_id: Some("cap-1".to_owned()),
        rule_id: "mass-write".to_owned(),
        class: RuleClass::Critical,
        method: "GET".to_owned(),
        route: "/api/orders/:id".to_owned(),
        sql_fingerprint: "fp1".to_owned(),
        attribution: Some(Attribution::Likely),
        summary: "crit".to_owned(),
        why: "w".to_owned(),
        fix_direction: "f".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 1_110,
        last_seen_ts_ms: 1_120,
    };
    let mut f_perf = f_crit.clone();
    f_perf.id = "f2".to_owned();
    f_perf.rule_id = "n-plus-one".to_owned();
    f_perf.class = RuleClass::Performance;
    f_perf.sql_fingerprint = "fp2".to_owned();
    store.upsert_findings(&[f_crit, f_perf]).unwrap();

    assert!(
        store
            .stop_capture("cap-1", 2_000, CaptureStatus::AutoStopped)
            .unwrap()
    );
    assert!(store.get_active_capture().unwrap().is_none());
    assert!(store.set_capture_pinned("cap-1", true).unwrap());

    let captures = store.list_captures(10).unwrap();
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].status, CaptureStatus::AutoStopped);
    assert!(captures[0].pinned);

    let crit_only = store
        .list_findings_filtered(Some("cap-1"), Some(RuleClass::Critical))
        .unwrap();
    assert_eq!(crit_only.len(), 1);
    assert_eq!(crit_only[0].rule_id, "mass-write");

    let detail = store.get_request_detail("r1").unwrap().unwrap();
    assert_eq!(detail.queries.len(), 1);
    assert_eq!(detail.aggregates.query_count, 1);

    let summary = store.capture_summary("cap-1").unwrap().unwrap();
    assert_eq!(summary.request_count, 1);
    assert_eq!(summary.query_count, 1);
    assert_eq!(summary.findings_by_class.critical, 1);
    assert_eq!(summary.findings_by_class.performance, 1);
    assert_eq!(summary.top_routes.len(), 1);

    let snap = store.load_capture_snapshot("cap-1").unwrap().unwrap();
    assert_eq!(snap.requests.len(), 1);
    assert_eq!(snap.findings.len(), 2);
}
