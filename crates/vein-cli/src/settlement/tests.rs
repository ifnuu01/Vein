use super::*;
use std::sync::Mutex;
use vein_core::config::VeinConfig;
use vein_core::event::{
    Attribution, ConnectionStateEvent, HttpEvent, IngestMeta, QueryEvent, TxState,
};
use vein_core::redact::{redact_http_event, redact_query_event};
use vein_core::view::TwinRole;
use vein_store::SqliteStore;

fn mk_http(id: &str, route: &str, start_ts_ms: i64, end_ts_ms: i64) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: "POST".to_owned(),
        path: route.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        request_headers: Vec::new(),
        response_headers: Vec::new(),
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

fn mk_query(
    id: &str,
    conn_id: &str,
    tag: &str,
    rows: u64,
    tx_state: TxState,
    start_ts_ms: i64,
    end_ts_ms: i64,
) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: conn_id.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: "insert into orders (id) values ($1)".to_owned(),
        sql_fingerprint: "fp-insert".to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["42".to_owned()],
        command_tag: Some(tag.to_owned()),
        rows_affected: Some(rows),
        tx_state,
        error_message: None,
        parse_failed: false,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        traceparent: None,
        meta: IngestMeta::default(),
    }
}

#[derive(Default)]
struct RecordingObserver {
    batches: Mutex<Vec<(WindowView, Vec<RequestView>)>>,
}

impl SettlementObserver for RecordingObserver {
    fn on_settled(&self, window: &WindowView, affected_requests: &[RequestView]) -> u64 {
        let mut guard = self.batches.lock().unwrap();
        guard.push((window.clone(), affected_requests.to_vec()));
        u64::try_from(affected_requests.len()).unwrap_or(0)
    }
}

#[tokio::test]
async fn settlement_loop_ticks_and_supports_explicit_flush() {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (handle, join) = spawn_settlement_loop(store, shutdown_rx);

    let report = handle.flush().await.unwrap();
    assert!(report.ticks_completed >= 1);
    assert_eq!(report.findings_emitted, 0);
    assert_eq!(report.requests_settled, 0);

    let _ = shutdown_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn periodic_pass_respects_500ms_grace_window_while_flush_settles_pending() {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let now_ms = Utc::now().timestamp_millis();

    // Recent event inside the 500 ms grace window (ended 50 ms ago).
    let recent_req = mk_http("req-recent", "/api/orders", now_ms - 100, now_ms - 50);
    let recent_qry = mk_query(
        "qry-recent",
        "conn-1",
        "INSERT 0 2",
        2,
        TxState::Idle,
        now_ms - 90,
        now_ms - 60,
    );
    store
        .insert_request(&redact_http_event(recent_req, 64 * 1024))
        .unwrap();
    store.insert_query(&redact_query_event(recent_qry)).unwrap();

    // Periodic pass at `now_ms` must NOT settle events still inside the 500 ms grace window.
    let opts = SettlementOptions::default();
    let mut tx_watch = VecDeque::new();
    let periodic_stats =
        run_settlement_pass(&store, &opts, SettleMode::Periodic, now_ms, &mut tx_watch).await;
    assert_eq!(periodic_stats.requests_settled, 0);
    assert_eq!(periodic_stats.queries_settled, 0);

    let (_, _, settled_before) = store.get_request_settlement("req-recent").unwrap().unwrap();
    assert!(!settled_before);

    // Explicit `flush()` waits out remaining grace window (~450 ms) and settles everything pending.
    // Use a long periodic tick so background ticks cannot race `flush()` under parallel test load.
    let observer = Arc::new(RecordingObserver::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (handle, join) = spawn_settlement_loop_with_tick(
        Arc::clone(&store),
        SettlementOptions {
            correlation: CorrelationConfig::default(),
            observer: Some(Arc::clone(&observer) as Arc<dyn SettlementObserver>),
        },
        Duration::from_secs(60),
        shutdown_rx,
    );

    let report = handle.flush().await.unwrap();
    assert_eq!(report.requests_settled, 1);
    assert_eq!(report.queries_settled, 1);
    assert_eq!(report.findings_emitted, 1);

    let (aggs, _, settled_after) = store.get_request_settlement("req-recent").unwrap().unwrap();
    assert!(settled_after);
    assert_eq!(aggs.query_count, 1);
    assert_eq!(aggs.rows_written, 2);
    assert_eq!(aggs.db_total_ms, 30);
    assert_eq!(aggs.http_total_ms, 50);
    assert_eq!(aggs.final_tx_state, TxState::Idle);

    // Second flush is idempotent with zero changes.
    let second = handle.flush().await.unwrap();
    assert_eq!(second.requests_settled, 0);
    assert_eq!(second.queries_settled, 0);
    assert_eq!(second.requests_resettled, 0);

    let _ = shutdown_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn late_arriving_query_triggers_idempotent_resettle_of_affected_request() {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let base = 100_000_i64;

    // 1. Initial request settles before its late query arrives.
    let req = mk_http("req-1", "/api/orders", base, base + 100);
    store
        .insert_request(&redact_http_event(req, 64 * 1024))
        .unwrap();

    let observer = Arc::new(RecordingObserver::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (handle, join) = spawn_settlement_loop_with_tick(
        Arc::clone(&store),
        SettlementOptions {
            correlation: CorrelationConfig::default(),
            observer: Some(Arc::clone(&observer) as Arc<dyn SettlementObserver>),
        },
        Duration::from_secs(60),
        shutdown_rx,
    );

    let first_report = handle.flush().await.unwrap();
    assert_eq!(first_report.requests_settled, 1);
    assert_eq!(first_report.queries_settled, 0);

    let (aggs_before, _, settled_1) = store.get_request_settlement("req-1").unwrap().unwrap();
    assert!(settled_1);
    assert_eq!(aggs_before.query_count, 0);

    // 2. Late-arriving query (executed inside req-1's window) arrives up to 2 s later.
    let late_qry = mk_query(
        "qry-late",
        "conn-1",
        "SELECT 7",
        7,
        TxState::InTransaction,
        base + 20,
        base + 65,
    );
    let mut late_qry_select = late_qry;
    late_qry_select.sql_normalized = "select * from items where order_id = $1".to_owned();
    store
        .insert_query(&redact_query_event(late_qry_select))
        .unwrap();

    let resettle_report = handle.flush().await.unwrap();
    assert_eq!(resettle_report.queries_settled, 1);
    assert_eq!(resettle_report.requests_resettled, 1);
    assert_eq!(resettle_report.requests_settled, 0);

    let (aggs_after, _, settled_2) = store.get_request_settlement("req-1").unwrap().unwrap();
    assert!(settled_2);
    assert_eq!(aggs_after.query_count, 1);
    assert_eq!(aggs_after.rows_read, 7);
    assert_eq!(aggs_after.db_total_ms, 45);
    assert_eq!(aggs_after.final_tx_state, TxState::InTransaction);

    // 3. Re-running flush must remain completely idempotent.
    let noop_report = handle.flush().await.unwrap();
    assert_eq!(noop_report.queries_settled, 0);
    assert_eq!(noop_report.requests_resettled, 0);

    let _ = shutdown_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn settlement_persists_twins_and_delivers_window_view_with_background_and_conn_states() {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::open_in_memory().unwrap());
    let base = 200_000_i64;

    let twin_a = mk_http("twin-a", "/api/feed", base, base + 40);
    let twin_b = mk_http("twin-b", "/api/feed", base + 60, base + 100);
    let q_a = mk_query(
        "qa",
        "conn-1",
        "SELECT 3",
        3,
        TxState::Idle,
        base + 10,
        base + 25,
    );
    let q_b = mk_query(
        "qb",
        "conn-2",
        "SELECT 3",
        3,
        TxState::Idle,
        base + 70,
        base + 85,
    );
    let q_bg = mk_query(
        "qbg",
        "conn-cron",
        "DELETE 5",
        5,
        TxState::Idle,
        base + 500,
        base + 530,
    );

    store
        .insert_request(&redact_http_event(twin_a, 64 * 1024))
        .unwrap();
    store
        .insert_request(&redact_http_event(twin_b, 64 * 1024))
        .unwrap();
    store.insert_query(&redact_query_event(q_a)).unwrap();
    store.insert_query(&redact_query_event(q_b)).unwrap();
    store.insert_query(&redact_query_event(q_bg)).unwrap();
    store
        .insert_connection_state(&ConnectionStateEvent {
            id: "cs-open".to_owned(),
            capture_id: None,
            connection_id: "conn-leak".to_owned(),
            tx_state: TxState::InTransaction,
            ts_ms: base + 1_200,
        })
        .unwrap();

    let observer = Arc::new(RecordingObserver::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (handle, join) = spawn_settlement_loop_with_tick(
        Arc::clone(&store),
        SettlementOptions {
            correlation: CorrelationConfig::default(),
            observer: Some(Arc::clone(&observer) as Arc<dyn SettlementObserver>),
        },
        Duration::from_secs(60),
        shutdown_rx,
    );

    let report = handle.flush().await.unwrap();
    assert_eq!(report.requests_settled, 2);
    assert_eq!(report.queries_settled, 3);

    let (_, twin_meta_a, _) = store.get_request_settlement("twin-a").unwrap().unwrap();
    let (_, twin_meta_b, _) = store.get_request_settlement("twin-b").unwrap().unwrap();
    assert_eq!(twin_meta_a.unwrap().role, TwinRole::Primary);
    assert_eq!(twin_meta_b.unwrap().role, TwinRole::Secondary);

    {
        let batches = observer.batches.lock().unwrap();
        assert_eq!(batches.len(), 1);
        let (window, affected) = &batches[0];
        assert_eq!(affected.len(), 2);
        assert_eq!(window.background_queries().len(), 1);
        assert_eq!(window.effective_queries().len(), 2); // qa + qbg (qb deduplicated)
        assert_eq!(window.connection_states.len(), 1);
        assert_eq!(window.connection_states[0].connection_id, "conn-leak");
        assert_eq!(window.connection_states[0].tx_state, TxState::InTransaction);
    }

    let _ = shutdown_tx.send(true);
    join.await.unwrap();
}

#[tokio::test]
async fn rule_engine_observer_persists_findings_without_double_counting_and_respects_tx_left_open_window()
 {
    let store = Arc::new(SqliteStore::open_in_memory().unwrap());
    let store_dyn: Arc<dyn Store> = Arc::clone(&store) as Arc<dyn Store>;
    let cfg = VeinConfig::default();
    let observer = Arc::new(RuleEngineObserver::new(Arc::clone(&store_dyn), cfg));
    let opts = SettlementOptions {
        correlation: CorrelationConfig::default(),
        observer: Some(observer),
    };

    let base = 500_000_i64;
    // Request 1: leaves connection `conn-open` in `T`, plus a `mass-write` query.
    let mut req1 = mk_http("req-1", "/api/orders", base, base + 50);
    req1.request_headers = vec![("authorization".to_owned(), "Bearer tok".to_owned())];
    let mut q1 = mk_query(
        "q-1",
        "conn-open",
        "DELETE 5",
        5,
        TxState::InTransaction,
        base + 10,
        base + 30,
    );
    q1.sql_normalized = "DELETE FROM orders".to_owned();
    q1.sql_fingerprint = "fp-del-orders".to_owned();
    store_dyn
        .insert_request(&redact_http_event(req1, 64 * 1024))
        .unwrap();
    store_dyn.insert_query(&redact_query_event(q1)).unwrap();

    // Pass 1 at `base + 600` (> 500 ms grace window, < 1500 ms tx-left-open window):
    // `mass-write` fires immediately; `tx-left-open` MUST NOT fire yet.
    let mut tx_watch = VecDeque::new();
    let stats1 = run_settlement_pass(
        &store_dyn,
        &opts,
        SettleMode::Periodic,
        base + 600,
        &mut tx_watch,
    )
    .await;
    assert_eq!(stats1.requests_settled, 1);
    assert_eq!(stats1.findings_emitted, 1);
    assert_eq!(tx_watch.len(), 1);

    let findings_1 = store_dyn.list_findings(None).unwrap();
    assert_eq!(findings_1.len(), 1);
    assert_eq!(findings_1[0].rule_id, "mass-write");
    assert_eq!(findings_1[0].occurrences, 1);

    // Pass 2 at `base + 2_100` (> 1500 ms after req1.end_ts_ms):
    // `tx-left-open` now matures and fires, while `mass-write` MUST NOT double-count!
    let stats2 = run_settlement_pass(
        &store_dyn,
        &opts,
        SettleMode::Periodic,
        base + 2_100,
        &mut tx_watch,
    )
    .await;
    assert_eq!(stats2.findings_emitted, 1);

    let findings_2 = store_dyn.list_findings(None).unwrap();
    assert_eq!(findings_2.len(), 2);
    assert_eq!(findings_2[0].rule_id, "mass-write");
    assert_eq!(findings_2[0].occurrences, 1);
    assert_eq!(findings_2[1].rule_id, "tx-left-open");
    assert_eq!(findings_2[1].occurrences, 1);

    // Request 2 on the same route & SQL fingerprint: occurrences increments cleanly from 1 -> 2.
    let mut req2 = mk_http("req-2", "/api/orders", base + 2_200, base + 2_240);
    req2.request_headers = vec![("authorization".to_owned(), "Bearer tok".to_owned())];
    let mut q2 = mk_query(
        "q-2",
        "conn-clean",
        "DELETE 3",
        3,
        TxState::Idle,
        base + 2_210,
        base + 2_230,
    );
    q2.sql_normalized = "DELETE FROM orders".to_owned();
    q2.sql_fingerprint = "fp-del-orders".to_owned();
    store_dyn
        .insert_request(&redact_http_event(req2, 64 * 1024))
        .unwrap();
    store_dyn.insert_query(&redact_query_event(q2)).unwrap();

    let stats3 = run_settlement_pass(
        &store_dyn,
        &opts,
        SettleMode::Periodic,
        base + 3_000,
        &mut tx_watch,
    )
    .await;
    assert_eq!(stats3.findings_emitted, 1);

    let findings_3 = store_dyn.list_findings(None).unwrap();
    assert_eq!(findings_3.len(), 2);
    assert_eq!(findings_3[0].rule_id, "mass-write");
    assert_eq!(findings_3[0].occurrences, 2);
    assert_eq!(findings_3[1].rule_id, "tx-left-open");
    assert_eq!(findings_3[1].occurrences, 1);
}
