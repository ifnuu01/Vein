use crate::{
    FlowCaptureStatus, MapEdgeKind, RequestListQuery, SettledQueryUpdate, SettledRequestUpdate,
    SqliteStore, StatusClass, Store, StoreError, UpsertFeatureFlow,
};
use rusqlite::Connection;
use vein_core::event::{
    Attribution, Capture, CaptureStatus, HttpEvent, IngestMeta, QueryEvent, TxState,
};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_core::sql::extract_sql_facts;
use vein_core::view::{CandidateScore, RequestAggregates};

fn mk_http(id: &str, capture_id: Option<&str>, method: &str, route: &str, ts: i64) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: capture_id.map(ToOwned::to_owned),
        method: method.to_owned(),
        path: route.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: ts,
        end_ts_ms: ts + 30,
        duration_ms: 30,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        request_body: None,
        response_body: Some(r#"{"secret":"abc"}"#.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

fn mk_query(
    id: &str,
    capture_id: Option<&str>,
    req_id: Option<&str>,
    attr: Attribution,
    sql: &str,
    fp: &str,
    ts: i64,
) -> QueryEvent {
    let facts = extract_sql_facts(sql);
    QueryEvent {
        id: id.to_owned(),
        capture_id: capture_id.map(ToOwned::to_owned),
        connection_id: "c1".to_owned(),
        request_id: req_id.map(ToOwned::to_owned),
        attribution: attr,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: fp.to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["[REDACTED]".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: ts,
        end_ts_ms: ts + 8,
        duration_ms: 8,
        traceparent: None,
        meta: IngestMeta {
            sql_facts: facts,
            ..IngestMeta::default()
        },
    }
}

#[test]
fn migration_v3_to_v4_preserves_findings_and_infers_method() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY);
         INSERT INTO schema_migrations (version) VALUES (1), (2), (3);
         CREATE TABLE captures (id TEXT PRIMARY KEY, label TEXT NOT NULL, started_ts_ms INTEGER NOT NULL, stopped_ts_ms INTEGER, status TEXT NOT NULL DEFAULT 'active', timeout_s INTEGER NOT NULL DEFAULT 300, pinned INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE requests (id TEXT PRIMARY KEY, capture_id TEXT, method TEXT NOT NULL, path TEXT NOT NULL, normalized_route TEXT NOT NULL, query_string TEXT, status INTEGER NOT NULL, start_ts_ms INTEGER NOT NULL, end_ts_ms INTEGER NOT NULL, duration_ms INTEGER NOT NULL, request_headers_json TEXT NOT NULL, response_headers_json TEXT NOT NULL, request_body TEXT, response_body TEXT, request_meta_json TEXT NOT NULL, response_meta_json TEXT NOT NULL, traceparent TEXT, settled INTEGER NOT NULL DEFAULT 0, db_total_ms INTEGER NOT NULL DEFAULT 0, query_count INTEGER NOT NULL DEFAULT 0, rows_read INTEGER NOT NULL DEFAULT 0, rows_written INTEGER NOT NULL DEFAULT 0, final_tx_state TEXT NOT NULL DEFAULT 'idle', twin_group_id TEXT, twin_role TEXT, twin_peer_id TEXT, twin_delta_ms INTEGER, settled_at_ms INTEGER);
         CREATE TABLE queries (id TEXT PRIMARY KEY, capture_id TEXT, connection_id TEXT NOT NULL, request_id TEXT, attribution TEXT NOT NULL, sql_normalized TEXT NOT NULL, sql_fingerprint TEXT NOT NULL, param_count INTEGER NOT NULL, param_types_json TEXT, params_redacted_json TEXT NOT NULL, command_tag TEXT, rows_affected INTEGER, tx_state TEXT NOT NULL, error_message TEXT, parse_failed INTEGER NOT NULL DEFAULT 0, start_ts_ms INTEGER NOT NULL, end_ts_ms INTEGER NOT NULL, duration_ms INTEGER NOT NULL, traceparent TEXT, meta_json TEXT NOT NULL, settled INTEGER NOT NULL DEFAULT 0, attribution_candidates_json TEXT);
         CREATE TABLE findings (id TEXT PRIMARY KEY, capture_id TEXT NOT NULL DEFAULT '', rule_id TEXT NOT NULL, class TEXT NOT NULL, route TEXT NOT NULL, sql_fingerprint TEXT NOT NULL DEFAULT '', attribution TEXT, summary TEXT NOT NULL, why TEXT NOT NULL, fix_direction TEXT NOT NULL, evidence_json TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1, first_seen_ts_ms INTEGER NOT NULL, last_seen_ts_ms INTEGER NOT NULL, UNIQUE(capture_id, rule_id, route, sql_fingerprint));
         INSERT INTO requests (id, capture_id, method, path, normalized_route, status, start_ts_ms, end_ts_ms, duration_ms, request_headers_json, response_headers_json, request_meta_json, response_meta_json)
         VALUES ('r1', 'cap1', 'POST', '/api/orders', '/api/orders', 201, 100, 120, 20, '[]', '[]', '{}', '{}');
         INSERT INTO findings (id, capture_id, rule_id, class, route, sql_fingerprint, summary, why, fix_direction, evidence_json, occurrences, first_seen_ts_ms, last_seen_ts_ms)
         VALUES ('f1', 'cap1', 'mass-write', 'critical', '/api/orders', 'fp1', 's', 'w', 'd', '{}', 1, 100, 120);"
    ).unwrap();

    crate::migrations::initialize(&mut conn).unwrap();
    let method: String = conn
        .query_row("SELECT method FROM findings WHERE id = 'f1'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(method, "POST");
    let v: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(v, 4);
}

#[test]
fn flows_capture_rename_and_delete_enforces_pin_and_preserves_expired_flows() {
    let store = SqliteStore::open_in_memory().unwrap();
    let cap = Capture {
        id: "cap-1".to_owned(),
        label: "initial".to_owned(),
        started_ts_ms: 1_000,
        stopped_ts_ms: Some(2_000),
        status: CaptureStatus::Stopped,
        timeout_s: 300,
        pinned: true,
    };
    store.create_capture(&cap).unwrap();
    let renamed = store
        .rename_capture("cap-1", "before-fix")
        .unwrap()
        .expect("capture must exist");
    assert_eq!(renamed.label, "before-fix");

    let flow = store
        .upsert_flow(&UpsertFeatureFlow {
            id: "flow-1".to_owned(),
            title: "Checkout".to_owned(),
            capture_id: Some("cap-1".to_owned()),
            steps_json: r#"[{"order":1,"method":"POST","normalized_route":"/api/orders"}]"#
                .to_owned(),
            layout_json: Some(
                r#"{"canvas_texts":[{"id":"t1","x":10,"y":20,"text":"Note"}]}"#.to_owned(),
            ),
            now_ts_ms: 3_000,
        })
        .unwrap();
    assert_eq!(flow.capture_status, FlowCaptureStatus::Available);

    let err = store.delete_capture("cap-1").unwrap_err();
    assert!(matches!(err, StoreError::CapturePinned { .. }));

    assert!(store.set_capture_pinned("cap-1", false).unwrap());
    assert!(store.delete_capture("cap-1").unwrap());
    assert!(!store.delete_capture("cap-1").unwrap());

    let expired = store
        .get_flow("flow-1")
        .unwrap()
        .expect("flow must survive capture delete");
    assert_eq!(expired.capture_status, FlowCaptureStatus::Expired);
    assert!(expired.layout_json.unwrap().contains("canvas_texts"));
    assert_eq!(store.list_flows(10).unwrap().len(), 1);
    assert!(store.delete_flow("flow-1").unwrap());
}

#[test]
fn requests_page_map_and_ui_detail_support_filters_pagination_and_topology() {
    let store = SqliteStore::open_in_memory().unwrap();
    store
        .create_capture(&Capture {
            id: "cap-a".to_owned(),
            label: "a".to_owned(),
            started_ts_ms: 100,
            stopped_ts_ms: Some(900),
            status: CaptureStatus::Stopped,
            timeout_s: 300,
            pinned: false,
        })
        .unwrap();

    for (id, method, route, ts) in [
        ("r1", "GET", "/api/products", 200),
        ("r2", "GET", "/_next/static/chunks/main.js", 250),
        ("r3", "POST", "/api/orders", 300),
    ] {
        store
            .insert_request(&redact_http_event(
                mk_http(id, Some("cap-a"), method, route, ts),
                64 * 1024,
            ))
            .unwrap();
    }

    let q_order = mk_query(
        "q1",
        Some("cap-a"),
        Some("r3"),
        Attribution::Ambiguous,
        "UPDATE inventory SET qty = qty - $1 WHERE id = $2",
        "fp-inv",
        305,
    );
    let q_bg = mk_query(
        "q2",
        Some("cap-a"),
        None,
        Attribution::Background,
        "DELETE FROM sessions WHERE expires_at < $1",
        "fp-sess",
        400,
    );
    store.insert_query(&redact_query_event(q_order)).unwrap();
    store.insert_query(&redact_query_event(q_bg)).unwrap();

    store
        .apply_settlement_updates(
            &[SettledRequestUpdate {
                request_id: "r3".to_owned(),
                aggregates: RequestAggregates {
                    http_total_ms: 30,
                    db_total_ms: 8,
                    query_count: 1,
                    rows_read: 0,
                    rows_written: 1,
                    final_tx_state: TxState::Idle,
                },
                twin: None,
            }],
            &[SettledQueryUpdate {
                query_id: "q1".to_owned(),
                request_id: Some("r3".to_owned()),
                attribution: Attribution::Ambiguous,
                candidates: vec![CandidateScore {
                    request_id: "r3".to_owned(),
                    normalized_route: "/api/orders".to_owned(),
                    overlap_ms: 8,
                    share_bps: 7000,
                    tightness_bps: 8000,
                }],
            }],
            500,
        )
        .unwrap();

    let page1 = store
        .list_requests_page(&RequestListQuery {
            capture_id: Some("cap-a".to_owned()),
            include_noise: false,
            limit: Some(1),
            ..RequestListQuery::default()
        })
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].endpoint, "POST /api/orders");
    assert_eq!(page1.items[0].attribution_mix.ambiguous, 1);
    assert_eq!(page1.background_queries_count, 1);
    assert!(page1.next_cursor.is_some());

    let page2 = store
        .list_requests_page(&RequestListQuery {
            capture_id: Some("cap-a".to_owned()),
            include_noise: false,
            limit: Some(1),
            cursor: page1.next_cursor,
            ..RequestListQuery::default()
        })
        .unwrap();
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].endpoint, "GET /api/products");
    assert!(page2.next_cursor.is_none());

    let only_orders = store
        .list_requests_page(&RequestListQuery {
            route: Some("POST /api/orders".to_owned()),
            status_class: Some(StatusClass::S2xx),
            include_noise: true,
            ..RequestListQuery::default()
        })
        .unwrap();
    assert_eq!(only_orders.items.len(), 1);

    let ui_detail = store.get_ui_request_detail("r3").unwrap().expect("detail");
    assert_eq!(ui_detail.attribution_mix.ambiguous, 1);
    assert_eq!(ui_detail.query_candidates["q1"].len(), 1);

    let map = store.build_workspace_map(Some("cap-a")).unwrap();
    assert!(map.background.as_ref().is_some_and(|b| b.query_count == 1));
    assert!(map.tables.iter().any(|t| t.table == "inventory"));
    assert!(
        map.edges
            .iter()
            .any(|e| e.kind == MapEdgeKind::EndpointTable && e.from == "POST /api/orders")
    );
}

#[test]
fn capture_counts_groups_requests_and_findings_per_capture_in_one_pass() {
    let store = SqliteStore::open_in_memory().unwrap();
    for (i, cap) in ["cap-a", "cap-a", "cap-a", "cap-b"].iter().enumerate() {
        let ts = 1_000 + i64::try_from(i).unwrap() * 100;
        let evt = redact_http_event(
            mk_http(&format!("r{i}"), Some(cap), "GET", "/x", ts),
            64 * 1024,
        );
        store.insert_request(&evt).unwrap();
    }
    let rolling = redact_http_event(mk_http("r-roll", None, "GET", "/x", 5_000), 64 * 1024);
    store.insert_request(&rolling).unwrap();
    let finding = |id: &str, cap: &str, route: &str| vein_core::event::Finding {
        id: id.to_owned(),
        capture_id: Some(cap.to_owned()),
        rule_id: "n-plus-one".to_owned(),
        class: vein_core::event::RuleClass::Performance,
        method: "GET".to_owned(),
        route: route.to_owned(),
        sql_fingerprint: format!("fp-{id}"),
        attribution: Some(Attribution::Exact),
        summary: "s".to_owned(),
        why: "w".to_owned(),
        fix_direction: "f".to_owned(),
        evidence: serde_json::json!({}),
        occurrences: 3,
        first_seen_ts_ms: 1_000,
        last_seen_ts_ms: 1_000,
    };
    store.upsert_finding(&finding("f1", "cap-a", "/x")).unwrap();
    store.upsert_finding(&finding("f2", "cap-a", "/y")).unwrap();

    let ids = vec![
        "cap-a".to_owned(),
        "cap-b".to_owned(),
        "cap-empty".to_owned(),
    ];
    let counts = store.capture_counts(&ids).unwrap();
    assert_eq!(counts["cap-a"].request_count, 3);
    assert_eq!(counts["cap-a"].findings_count, 2, "rows, not occurrences");
    assert_eq!(counts["cap-b"].request_count, 1);
    assert_eq!(counts["cap-b"].findings_count, 0);
    assert!(!counts.contains_key("cap-empty"));
    assert!(store.capture_counts(&[]).unwrap().is_empty());
}
