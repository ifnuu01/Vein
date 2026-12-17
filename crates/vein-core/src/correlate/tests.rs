use super::*;
use crate::event::{Attribution, IngestMeta, TxState};
use crate::sql::SqlCommenter;
use crate::view::TwinRole;

fn mk_http(
    id: &str,
    method: &str,
    path: &str,
    route: &str,
    span: (i64, i64),
    traceparent: Option<&str>,
) -> HttpEvent {
    let (start_ts_ms, end_ts_ms) = span;
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: method.to_owned(),
        path: path.to_owned(),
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
        traceparent: traceparent.map(ToOwned::to_owned),
    }
}

struct QueryBuilder {
    event: QueryEvent,
}

impl QueryBuilder {
    fn new(id: &str, conn: &str, sql: &str, fp: &str, span: (i64, i64)) -> Self {
        let (start_ts_ms, end_ts_ms) = span;
        Self {
            event: QueryEvent {
                id: id.to_owned(),
                capture_id: None,
                connection_id: conn.to_owned(),
                request_id: None,
                attribution: Attribution::Background,
                sql_normalized: sql.to_owned(),
                sql_fingerprint: fp.to_owned(),
                param_count: 0,
                param_types: None,
                params_redacted: Vec::new(),
                command_tag: Some("SELECT 1".to_owned()),
                rows_affected: Some(1),
                tx_state: TxState::Idle,
                error_message: None,
                parse_failed: false,
                start_ts_ms,
                end_ts_ms,
                duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0))
                    .unwrap_or(0),
                traceparent: None,
                meta: IngestMeta::default(),
            },
        }
    }

    fn tag(mut self, tag: &str, rows: u64) -> Self {
        self.event.command_tag = Some(tag.to_owned());
        self.event.rows_affected = Some(rows);
        self
    }

    fn tx(mut self, tx_state: TxState) -> Self {
        self.event.tx_state = tx_state;
        self
    }

    fn traceparent(mut self, tp: &str) -> Self {
        self.event.traceparent = Some(tp.to_owned());
        self
    }

    fn build(self) -> QueryEvent {
        self.event
    }
}

#[test]
fn single_request_likely_and_computes_all_aggregates() {
    let req = mk_http(
        "r1",
        "POST",
        "/api/orders",
        "/api/orders",
        (1_000, 1_120),
        None,
    );
    let q1 = QueryBuilder::new(
        "q1",
        "conn-1",
        "select * from items where order_id = ?",
        "fp-select-items",
        (1_010, 1_035),
    )
    .tag("SELECT 4", 4)
    .tx(TxState::InTransaction)
    .build();
    let q2 = QueryBuilder::new(
        "q2",
        "conn-1",
        "insert into orders (total) values (?)",
        "fp-insert-order",
        (1_040, 1_090),
    )
    .tag("INSERT 0 1", 1)
    .tx(TxState::Idle)
    .build();

    let out = correlate(&[req], &[q1, q2], &[], &CorrelationConfig::default());
    assert_eq!(out.window.requests.len(), 1);
    let rv = &out.window.requests[0];
    assert_eq!(rv.queries.len(), 2);
    assert!(
        rv.queries
            .iter()
            .all(|q| q.attribution == Attribution::Likely)
    );
    assert_eq!(rv.aggregates.http_total_ms, 120);
    assert_eq!(rv.aggregates.db_total_ms, 75);
    assert_eq!(rv.aggregates.query_count, 2);
    assert_eq!(rv.aggregates.rows_read, 4);
    assert_eq!(rv.aggregates.rows_written, 1);
    assert_eq!(rv.aggregates.final_tx_state, TxState::Idle);
}

#[test]
fn parallel_x8_marks_ambiguous_with_8_candidates_and_exact_with_traceparent() {
    let mut requests = Vec::new();
    let mut plain_queries = Vec::new();
    let mut exact_queries = Vec::new();

    for i in 0..8_i64 {
        let tp = format!(
            "00-4bf92f3577b34da6a3ce929d0e0e47{:02x}-00f067aa0ba902{:02x}-01",
            i, i
        );
        requests.push(mk_http(
            &format!("r-{i}"),
            "GET",
            &format!("/api/items/{i}"),
            "/api/items/:id",
            (1_000, 1_200),
            Some(&tp),
        ));
        plain_queries.push(
            QueryBuilder::new(
                &format!("qp-{i}"),
                &format!("conn-{i}"),
                "select * from items where id = ?",
                "fp-item",
                (1_020 + i, 1_050 + i),
            )
            .build(),
        );
        exact_queries.push(
            QueryBuilder::new(
                &format!("qe-{i}"),
                &format!("conn-{i}"),
                "select * from items where id = ?",
                "fp-item",
                (1_020 + i, 1_050 + i),
            )
            .traceparent(&tp)
            .build(),
        );
    }

    let ambig = correlate(
        &requests,
        &plain_queries,
        &[],
        &CorrelationConfig::default(),
    );
    for q in &ambig.window.queries {
        assert_eq!(q.attribution, Attribution::Ambiguous);
        let detail = ambig.window.attribution_details.get(&q.id).unwrap();
        assert_eq!(detail.candidates.len(), 8);
    }

    let exact = correlate(
        &requests,
        &exact_queries,
        &[],
        &CorrelationConfig::default(),
    );
    assert_eq!(exact.window.queries.len(), 8);
    for (i, q) in exact.window.queries.iter().enumerate() {
        assert_eq!(q.attribution, Attribution::Exact);
        assert_eq!(q.request_id.as_deref(), Some(format!("r-{i}").as_str()));
    }
}

#[test]
fn pooled_n_plus_one_spread_over_4_connections_attaches_all_queries() {
    let req = mk_http(
        "r-orders",
        "GET",
        "/api/orders",
        "/api/orders",
        (2_000, 2_300),
        None,
    );
    let mut queries = Vec::new();
    for i in 0..8_i64 {
        let conn = format!("pool-conn-{}", (i % 4) + 1);
        queries.push(
            QueryBuilder::new(
                &format!("q-{i}"),
                &conn,
                "select * from order_items where order_id = ?",
                "fp-n-plus-one",
                (2_010 + i * 25, 2_025 + i * 25),
            )
            .tag("SELECT 3", 3)
            .build(),
        );
    }

    let out = correlate(&[req], &queries, &[], &CorrelationConfig::default());
    assert_eq!(out.window.requests.len(), 1);
    let rv = &out.window.requests[0];
    assert_eq!(rv.aggregates.query_count, 8);
    assert_eq!(rv.aggregates.rows_read, 24);
    assert_eq!(rv.aggregates.db_total_ms, 120);
    assert!(
        rv.queries
            .iter()
            .all(|q| q.attribution == Attribution::Likely)
    );
}

#[test]
fn background_cron_and_noise_filtered_requests_yield_background() {
    let hmr = mk_http(
        "r-hmr",
        "GET",
        "/_next/webpack-hmr",
        "/_next/webpack-hmr",
        (1_000, 5_000),
        None,
    );
    let static_js = mk_http(
        "r-js",
        "GET",
        "/assets/app.js",
        "/assets/app.js",
        (1_000, 5_000),
        None,
    );
    let cron_q = QueryBuilder::new(
        "q-cron",
        "conn-cron",
        "delete from expired_tokens where expires_at < now()",
        "fp-cron",
        (2_000, 2_040),
    )
    .tag("DELETE 12", 12)
    .build();

    let out = correlate(
        &[hmr, static_js],
        &[cron_q],
        &[],
        &CorrelationConfig::default(),
    );
    assert!(out.window.requests.is_empty());
    assert_eq!(out.window.background_queries().len(), 1);
    assert_eq!(out.window.queries[0].attribution, Attribution::Background);
    assert_eq!(out.window.queries[0].request_id, None);
}

#[test]
fn strict_mode_twins_within_200ms_are_linked_and_deduplicated_while_both_kept() {
    let mut r1 = mk_http(
        "r1",
        "POST",
        "/api/checkout",
        "/api/checkout",
        (1_000, 1_060),
        None,
    );
    r1.request_body = Some(r#"{"cartId":42}"#.to_owned());
    let mut r2 = mk_http(
        "r2",
        "POST",
        "/api/checkout",
        "/api/checkout",
        (1_080, 1_140),
        None,
    );
    r2.request_body = Some(r#"{"cartId":42}"#.to_owned());

    // Non-twin 300 ms later (> 200 ms window)
    let mut r3 = mk_http(
        "r3",
        "POST",
        "/api/checkout",
        "/api/checkout",
        (1_380, 1_440),
        None,
    );
    r3.request_body = Some(r#"{"cartId":42}"#.to_owned());

    let queries = vec![
        QueryBuilder::new(
            "q1a",
            "c1",
            "select * from carts where id = ?",
            "fp-cart",
            (1_010, 1_020),
        )
        .build(),
        QueryBuilder::new(
            "q1b",
            "c1",
            "select * from items where cart_id = ?",
            "fp-items",
            (1_025, 1_045),
        )
        .tag("SELECT 2", 2)
        .build(),
        QueryBuilder::new(
            "q2a",
            "c2",
            "select * from carts where id = ?",
            "fp-cart",
            (1_090, 1_105),
        )
        .build(),
        QueryBuilder::new(
            "q2b",
            "c2",
            "select * from items where cart_id = ?",
            "fp-items",
            (1_110, 1_130),
        )
        .tag("SELECT 2", 2)
        .build(),
        QueryBuilder::new(
            "q3a",
            "c1",
            "select * from carts where id = ?",
            "fp-cart",
            (1_390, 1_410),
        )
        .build(),
    ];

    let out = correlate(&[r1, r2, r3], &queries, &[], &CorrelationConfig::default());
    assert_eq!(
        out.window.requests.len(),
        3,
        "both twins and third request stay stored"
    );
    assert_eq!(out.window.twin_links.len(), 1);
    assert_eq!(out.window.twin_links[0].primary_request_id, "r1");
    assert_eq!(out.window.twin_links[0].secondary_request_id, "r2");
    assert_eq!(out.window.twin_links[0].delta_ms, 80);

    let rv1 = &out.window.requests[0];
    let rv2 = &out.window.requests[1];
    let rv3 = &out.window.requests[2];
    assert_eq!(rv1.twin.as_ref().map(|t| t.role), Some(TwinRole::Primary));
    assert_eq!(rv2.twin.as_ref().map(|t| t.role), Some(TwinRole::Secondary));
    assert!(rv3.twin.is_none());

    assert_eq!(rv1.effective_queries().len(), 2);
    assert_eq!(rv2.queries.len(), 2);
    assert_eq!(
        rv2.effective_queries().len(),
        0,
        "secondary twin queries deduplicated"
    );
    assert_eq!(
        out.window.effective_queries().len(),
        3,
        "r1(2) + r3(1) = 3 effective queries"
    );
}

#[test]
fn sqlcommenter_route_and_controller_produce_exact_attribution() {
    let r_orders = mk_http(
        "r-orders",
        "GET",
        "/api/orders/99",
        "/api/orders/:id",
        (1_000, 1_100),
        None,
    );
    let r_users = mk_http(
        "r-users",
        "GET",
        "/api/users/12",
        "/api/users/:id",
        (1_000, 1_100),
        None,
    );

    let q_route = QueryBuilder::new(
        "q-route",
        "c1",
        "select * from orders where id = 99",
        "fp-order",
        (1_020, 1_050),
    )
    .build();
    let q_ctrl = QueryBuilder::new(
        "q-ctrl",
        "c2",
        "select * from users where id = 12 /*controller='UsersController'*/",
        "fp-user",
        (1_025, 1_055),
    )
    .build();

    let mut commenters = BTreeMap::new();
    let mut c1 = SqlCommenter::default();
    c1.attributes
        .insert("route".to_owned(), "/api/orders/99".to_owned());
    commenters.insert("q-route".to_owned(), c1);

    let out = correlate_with_commenters(
        &[r_orders, r_users],
        &[q_route, q_ctrl],
        &[],
        Some(&commenters),
        &CorrelationConfig::default(),
    );
    let q0 = &out.window.queries[0];
    let q1 = &out.window.queries[1];
    assert_eq!(q0.attribution, Attribution::Exact);
    assert_eq!(q0.request_id.as_deref(), Some("r-orders"));
    assert_eq!(q1.attribution, Attribution::Exact);
    assert_eq!(q1.request_id.as_deref(), Some("r-users"));
}

#[test]
fn five_ms_clock_skew_is_tolerated_while_six_ms_is_background() {
    let req = mk_http("r1", "GET", "/api/ping", "/api/ping", (1_000, 1_050), None);
    let q_within = QueryBuilder::new("q-5ms", "c1", "select 1", "fp-1", (995, 1_010)).build();
    let q_outside = QueryBuilder::new("q-6ms", "c2", "select 1", "fp-1", (994, 1_010)).build();

    let out = correlate(
        &[req],
        &[q_within, q_outside],
        &[],
        &CorrelationConfig::default(),
    );
    let by_id: BTreeMap<&str, &QueryEvent> = out
        .window
        .queries
        .iter()
        .map(|q| (q.id.as_str(), q))
        .collect();
    assert_eq!(by_id["q-5ms"].attribution, Attribution::Likely);
    assert_eq!(by_id["q-5ms"].request_id.as_deref(), Some("r1"));
    assert_eq!(by_id["q-6ms"].attribution, Attribution::Background);
    assert_eq!(by_id["q-6ms"].request_id, None);
}

#[test]
fn five_ms_end_clock_skew_is_tolerated_while_six_ms_and_post_end_start_are_background() {
    let req = mk_http(
        "r1",
        "POST",
        "/api/profile",
        "/api/profile",
        (1_000, 1_050),
        None,
    );
    let q_end_within = QueryBuilder::new(
        "q-end-5ms",
        "c1",
        "update users set name = ?",
        "fp-u",
        (1_010, 1_055),
    )
    .build();
    let q_end_outside = QueryBuilder::new(
        "q-end-6ms",
        "c2",
        "update users set name = ?",
        "fp-u",
        (1_010, 1_056),
    )
    .build();
    let q_started_after = QueryBuilder::new(
        "q-post-end",
        "c3",
        "update users set name = ?",
        "fp-u",
        (1_051, 1_054),
    )
    .build();

    let out = correlate(
        &[req],
        &[q_end_within, q_end_outside, q_started_after],
        &[],
        &CorrelationConfig::default(),
    );
    let by_id: BTreeMap<&str, &QueryEvent> = out
        .window
        .queries
        .iter()
        .map(|q| (q.id.as_str(), q))
        .collect();
    assert_eq!(by_id["q-end-5ms"].attribution, Attribution::Likely);
    assert_eq!(by_id["q-end-5ms"].request_id.as_deref(), Some("r1"));
    assert_eq!(by_id["q-end-6ms"].attribution, Attribution::Background);
    assert_eq!(by_id["q-end-6ms"].request_id, None);
    assert_eq!(by_id["q-post-end"].attribution, Attribution::Background);
    assert_eq!(by_id["q-post-end"].request_id, None);
}

#[test]
fn long_streaming_request_does_not_outrank_tight_short_request() {
    let streaming = mk_http(
        "r-stream",
        "GET",
        "/api/events",
        "/api/events",
        (0, 10_000),
        None,
    );
    let mut requests = vec![streaming];
    let mut queries = Vec::new();

    for i in 0..50_i64 {
        let start = 100 + i * 180;
        let end = start + 80;
        requests.push(mk_http(
            &format!("r-short-{i}"),
            "GET",
            "/api/orders",
            "/api/orders",
            (start, end),
            None,
        ));
        queries.push(
            QueryBuilder::new(
                &format!("q-{i}"),
                "c1",
                "select * from orders",
                "fp-ord",
                (start + 10, start + 50),
            )
            .tag("SELECT 5", 5)
            .build(),
        );
    }

    let out = correlate(&requests, &queries, &[], &CorrelationConfig::default());
    assert_eq!(out.window.queries.len(), 50);
    for (i, q) in out.window.queries.iter().enumerate() {
        assert_eq!(q.attribution, Attribution::Ambiguous);
        assert_eq!(
            q.request_id.as_deref(),
            Some(format!("r-short-{i}").as_str()),
            "short request must outrank streaming request for {q:?}"
        );
    }
}

#[test]
fn requests_ended_before_query_or_burst_ended_are_pruned_from_candidates() {
    let ended_early = mk_http("r-early", "GET", "/api/a", "/api/a", (1_000, 1_080), None);
    let active_b = mk_http("r-b", "GET", "/api/b", "/api/b", (1_020, 1_200), None);
    let active_c = mk_http("r-c", "GET", "/api/c", "/api/c", (1_040, 1_250), None);

    // Burst on conn-1 inside transaction: [1_050..1_120]. `r-early` ended at 1_080 < 1_120!
    let q1 = QueryBuilder::new("q1", "conn-1", "select 1", "fp1", (1_050, 1_070))
        .tx(TxState::InTransaction)
        .build();
    let q2 = QueryBuilder::new("q2", "conn-1", "select 2", "fp2", (1_075, 1_120))
        .tx(TxState::Idle)
        .build();

    let out = correlate(
        &[ended_early, active_b, active_c],
        &[q1, q2],
        &[],
        &CorrelationConfig::default(),
    );

    let d1 = out.window.attribution_details.get("q1").unwrap();
    assert!(
        !d1.candidates.iter().any(|c| c.request_id == "r-early"),
        "r-early ended before burst ended and must be removed: {:?}",
        d1.candidates
    );
    assert_eq!(d1.request_id.as_deref(), Some("r-b"));

    let d2 = out.window.attribution_details.get("q2").unwrap();
    assert_eq!(d2.attribution, Attribution::Ambiguous);
    assert_eq!(d2.candidates.len(), 2);
    assert_eq!(d2.request_id.as_deref(), Some("r-b"));
}

#[test]
fn latest_connection_states_tracks_most_recent_per_connection() {
    let states = vec![
        ConnectionStateEvent {
            id: "cs-1".to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            tx_state: TxState::InTransaction,
            ts_ms: 100,
        },
        ConnectionStateEvent {
            id: "cs-2".to_owned(),
            capture_id: None,
            connection_id: "c1".to_owned(),
            tx_state: TxState::Idle,
            ts_ms: 200,
        },
        ConnectionStateEvent {
            id: "cs-3".to_owned(),
            capture_id: None,
            connection_id: "c2".to_owned(),
            tx_state: TxState::InTransaction,
            ts_ms: 150,
        },
    ];

    let out = correlate(&[], &[], &states, &CorrelationConfig::default());
    assert_eq!(out.window.connection_states.len(), 2);
    assert_eq!(out.window.connection_states[0].connection_id, "c1");
    assert_eq!(out.window.connection_states[0].tx_state, TxState::Idle);
    assert_eq!(out.window.connection_states[1].connection_id, "c2");
    assert_eq!(
        out.window.connection_states[1].tx_state,
        TxState::InTransaction
    );
}

#[test]
fn synthetic_fixture_suite_measures_attribution_accuracy() {
    let mut requests = Vec::new();
    let mut queries = Vec::new();
    let mut expected: Vec<(String, Option<String>, Attribution)> = Vec::new();
    let mut commenters = BTreeMap::new();

    // 1. Single requests (4 queries)
    for i in 0..4_i64 {
        let base = 1_000 + i * 500;
        let rid = format!("single-r-{i}");
        requests.push(mk_http(
            &rid,
            "GET",
            "/api/single",
            "/api/single",
            (base, base + 100),
            None,
        ));
        let qid = format!("single-q-{i}");
        queries.push(
            QueryBuilder::new(&qid, "c-single", "select 1", "fp-s", (base + 10, base + 50)).build(),
        );
        expected.push((qid, Some(rid), Attribution::Likely));
    }

    // 2. Pooled N+1 over 4 connections (8 queries)
    requests.push(mk_http(
        "pool-r",
        "GET",
        "/api/orders",
        "/api/orders",
        (10_000, 10_400),
        None,
    ));
    for i in 0..8_i64 {
        let qid = format!("pool-q-{i}");
        queries.push(
            QueryBuilder::new(
                &qid,
                &format!("pool-c-{}", i % 4),
                "select * from items where order_id = ?",
                "fp-pool",
                (10_010 + i * 35, 10_030 + i * 35),
            )
            .tag("SELECT 2", 2)
            .build(),
        );
        expected.push((qid, Some("pool-r".to_owned()), Attribution::Likely));
    }

    // 3. Background cron + noise request (3 queries)
    requests.push(mk_http(
        "noise-hmr",
        "GET",
        "/_next/webpack-hmr",
        "/_next/webpack-hmr",
        (20_000, 22_000),
        None,
    ));
    for i in 0..3_i64 {
        let qid = format!("bg-q-{i}");
        queries.push(
            QueryBuilder::new(
                &qid,
                "c-cron",
                "delete from jobs",
                "fp-cron",
                (20_500 + i * 200, 20_550 + i * 200),
            )
            .tag("DELETE 1", 1)
            .build(),
        );
        expected.push((qid, None, Attribution::Background));
    }

    // 4. sqlcommenter exact under 8x full concurrency (8 queries)
    for i in 0..8_i64 {
        let tp = format!(
            "00-111111111111111111111111111111{:02x}-22222222222222{:02x}-01",
            i, i
        );
        let rid = format!("exact-r-{i}");
        requests.push(mk_http(
            &rid,
            "GET",
            &format!("/api/e/{i}"),
            "/api/e/:id",
            (30_000, 30_200),
            Some(&tp),
        ));
        let qid = format!("exact-q-{i}");
        queries.push(
            QueryBuilder::new(
                &qid,
                &format!("c-ex-{i}"),
                "select * from t",
                "fp-ex",
                (30_010, 30_090),
            )
            .traceparent(&tp)
            .build(),
        );
        expected.push((qid, Some(rid), Attribution::Exact));
    }

    // 5. sqlcommenter route under 2x concurrency (1 query)
    requests.push(mk_http(
        "route-r1",
        "GET",
        "/api/alpha",
        "/api/alpha",
        (40_000, 40_100),
        None,
    ));
    requests.push(mk_http(
        "route-r2",
        "GET",
        "/api/beta",
        "/api/beta",
        (40_000, 40_100),
        None,
    ));
    let mut cm = SqlCommenter::default();
    cm.attributes
        .insert("route".to_owned(), "/api/alpha".to_owned());
    commenters.insert("route-q1".to_owned(), cm);
    queries
        .push(QueryBuilder::new("route-q1", "c-rt", "select 1", "fp-rt", (40_020, 40_050)).build());
    expected.push((
        "route-q1".to_owned(),
        Some("route-r1".to_owned()),
        Attribution::Exact,
    ));

    // 6. 5 ms clock skew (1 query)
    requests.push(mk_http(
        "skew-r",
        "GET",
        "/api/skew",
        "/api/skew",
        (50_000, 50_100),
        None,
    ));
    queries.push(
        QueryBuilder::new("skew-q-ok", "c-sk", "select 1", "fp-sk", (49_995, 50_020)).build(),
    );
    expected.push((
        "skew-q-ok".to_owned(),
        Some("skew-r".to_owned()),
        Attribution::Likely,
    ));

    // 7. Streaming request overlap with short requests (10 queries)
    requests.push(mk_http(
        "stream-long",
        "GET",
        "/api/sse",
        "/api/sse",
        (60_000, 70_000),
        None,
    ));
    for i in 0..10_i64 {
        let start = 60_200 + i * 300;
        let rid = format!("stream-short-{i}");
        requests.push(mk_http(
            &rid,
            "GET",
            "/api/item",
            "/api/item",
            (start, start + 90),
            None,
        ));
        let qid = format!("stream-q-{i}");
        queries.push(
            QueryBuilder::new(
                &qid,
                "c-str",
                "select 1",
                "fp-str",
                (start + 10, start + 50),
            )
            .build(),
        );
        expected.push((qid, Some(rid), Attribution::Ambiguous));
    }

    // 8. Early-ended request pruned in overlap (1 query)
    requests.push(mk_http(
        "prune-early",
        "GET",
        "/api/early",
        "/api/early",
        (80_000, 80_050),
        None,
    ));
    requests.push(mk_http(
        "prune-live",
        "GET",
        "/api/live",
        "/api/live",
        (80_020, 80_150),
        None,
    ));
    queries
        .push(QueryBuilder::new("prune-q", "c-pr", "select 1", "fp-pr", (80_030, 80_100)).build());
    expected.push((
        "prune-q".to_owned(),
        Some("prune-live".to_owned()),
        Attribution::Likely,
    ));

    let out = correlate_with_commenters(
        &requests,
        &queries,
        &[],
        Some(&commenters),
        &CorrelationConfig::default(),
    );

    let actual_map: BTreeMap<&str, &QueryEvent> = out
        .window
        .queries
        .iter()
        .map(|q| (q.id.as_str(), q))
        .collect();

    let mut correct_req = 0_usize;
    let mut correct_conf = 0_usize;
    for (qid, exp_req, exp_conf) in &expected {
        let got = actual_map[qid.as_str()];
        if got.request_id == *exp_req {
            correct_req += 1;
        }
        if got.attribution == *exp_conf {
            correct_conf += 1;
        }
    }

    let total = expected.len();
    assert_eq!(total, 36);
    assert_eq!(
        correct_req, total,
        "request attribution mismatch: {correct_req}/{total}"
    );
    assert_eq!(
        correct_conf, total,
        "confidence mismatch: {correct_conf}/{total}"
    );
}

#[test]
fn staggered_parallel_x8_ranks_correct_request_first_without_sqlcommenter() {
    let mut requests = Vec::new();
    let mut queries = Vec::new();
    let mut expected_reqs = Vec::new();

    for i in 0..8_i64 {
        let start = 10_000 + i * 20;
        let end = start + 80;
        let rid = format!("stag-r-{i}");
        requests.push(mk_http(
            &rid,
            "GET",
            &format!("/api/stag/{i}"),
            "/api/stag/:id",
            (start, end),
            None,
        ));
        let q1 = format!("stag-q-{i}-a");
        let q2 = format!("stag-q-{i}-b");
        queries.push(
            QueryBuilder::new(
                &q1,
                &format!("conn-{i}"),
                "select 1",
                "fp-1",
                (start + 10, start + 30),
            )
            .tx(TxState::InTransaction)
            .build(),
        );
        queries.push(
            QueryBuilder::new(
                &q2,
                &format!("conn-{i}"),
                "select 2",
                "fp-2",
                (start + 35, start + 70),
            )
            .tx(TxState::Idle)
            .build(),
        );
        expected_reqs.push((q1, rid.clone()));
        expected_reqs.push((q2, rid));
    }

    let out = correlate(&requests, &queries, &[], &CorrelationConfig::default());
    let actual: BTreeMap<&str, &QueryEvent> = out
        .window
        .queries
        .iter()
        .map(|q| (q.id.as_str(), q))
        .collect();

    let mut hits = 0_usize;
    for (qid, exp_rid) in &expected_reqs {
        if actual[qid.as_str()].request_id.as_deref() == Some(exp_rid.as_str()) {
            hits += 1;
        }
    }
    assert_eq!(
        hits,
        expected_reqs.len(),
        "staggered x8 top-candidate hits: {hits}/16"
    );
}

#[test]
fn parallel_overlap_without_commenter_marks_ambiguous_with_low_confidence() {
    let requests = vec![
        mk_http(
            "req-a",
            "GET",
            "/api/orders",
            "/api/orders",
            (1_000, 1_100),
            None,
        ),
        mk_http(
            "req-b",
            "GET",
            "/api/users",
            "/api/users",
            (1_000, 1_100),
            None,
        ),
    ];
    let queries = vec![
        QueryBuilder::new(
            "q-overlap",
            "conn-shared",
            "SELECT $1",
            "fp-1",
            (1_020, 1_030),
        )
        .build(),
    ];

    let out = correlate(&requests, &queries, &[], &CorrelationConfig::default());
    let detail = &out.window.attribution_details["q-overlap"];
    assert_eq!(detail.attribution, Attribution::Ambiguous);
    assert!(detail.confidence_bps <= 5_000);
    assert_eq!(detail.reason, "ambiguous_overlap");
    assert_eq!(detail.candidates.len(), 2);
}

#[test]
fn parallel_overlap_with_sqlcommenter_traceparent_gives_exact_full_confidence() {
    let tp_b = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let requests = vec![
        mk_http(
            "req-a",
            "GET",
            "/api/orders",
            "/api/orders",
            (2_000, 2_120),
            Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1111111111111111-01"),
        ),
        mk_http(
            "req-b",
            "POST",
            "/api/checkout",
            "/api/checkout",
            (2_000, 2_120),
            Some(tp_b),
        ),
    ];
    let mut q2 = QueryBuilder::new(
        "q-tp",
        "conn-shared",
        &format!("INSERT INTO orders VALUES ($1) /*traceparent='{tp_b}'*/"),
        "fp-ins",
        (2_030, 2_050),
    )
    .build();
    q2.traceparent = Some(tp_b.to_owned());

    let out = correlate(&requests, &[q2], &[], &CorrelationConfig::default());
    let detail = &out.window.attribution_details["q-tp"];
    assert_eq!(detail.request_id.as_deref(), Some("req-b"));
    assert_eq!(detail.attribution, Attribution::Exact);
    assert_eq!(detail.confidence_bps, 10_000);
    assert_eq!(detail.reason, "traceparent");
}

#[test]
fn parallel_overlap_uses_open_tx_connection_affinity() {
    let requests = vec![
        mk_http(
            "req-a",
            "POST",
            "/api/orders",
            "/api/orders",
            (3_000, 3_150),
            None,
        ),
        mk_http(
            "req-b",
            "GET",
            "/api/catalog",
            "/api/catalog",
            (3_025, 3_160),
            None,
        ),
    ];
    // q1 starts inside req-a alone (before req-b starts), opening a transaction on conn-tx.
    let q1 = QueryBuilder::new("q-tx-1", "conn-tx", "BEGIN", "fp-begin", (3_010, 3_020))
        .tx(TxState::InTransaction)
        .build();
    // q2 runs 10ms later on the same conn-tx while BOTH req-a and req-b are open.
    let q2 = QueryBuilder::new(
        "q-tx-2",
        "conn-tx",
        "UPDATE inventory SET qty = $1",
        "fp-upd",
        (3_030, 3_055),
    )
    .tx(TxState::InTransaction)
    .build();

    let out = correlate(&requests, &[q1, q2], &[], &CorrelationConfig::default());
    let d1 = &out.window.attribution_details["q-tx-1"];
    assert_eq!(d1.request_id.as_deref(), Some("req-a"));
    assert_eq!(d1.attribution, Attribution::Likely);
    assert_eq!(d1.reason, "unique_window");

    let d2 = &out.window.attribution_details["q-tx-2"];
    assert_eq!(d2.request_id.as_deref(), Some("req-a"));
    assert_eq!(d2.attribution, Attribution::Likely);
    assert_eq!(d2.confidence_bps, 8_000);
    assert_eq!(d2.reason, "tx_connection_affinity");
}

#[test]
fn background_query_outside_http_window_stays_unattributed_zero_confidence() {
    let requests = vec![mk_http(
        "req-old",
        "GET",
        "/api/health",
        "/api/health",
        (1_000, 1_020),
        None,
    )];
    let bg = QueryBuilder::new(
        "q-bg",
        "conn-bg",
        "VACUUM ANALYZE",
        "fp-vac",
        (5_000, 5_040),
    )
    .build();

    let out = correlate(&requests, &[bg], &[], &CorrelationConfig::default());
    let detail = &out.window.attribution_details["q-bg"];
    assert_eq!(detail.request_id, None);
    assert_eq!(detail.attribution, Attribution::Background);
    assert_eq!(detail.confidence_bps, 0);
    assert_eq!(detail.reason, "background");
}

fn mk_redis(id: &str, cmd: &str, key: &str, span: (i64, i64)) -> crate::event::RedisEvent {
    let (start_ts_ms, end_ts_ms) = span;
    crate::event::RedisEvent {
        id: id.to_owned(),
        capture_id: None,
        connection_id: "redis-1".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        command: cmd.to_owned(),
        key_redacted: Some(key.to_owned()),
        key_pattern: Some(key.to_owned()),
        payload_bytes: 32,
        has_ttl: true,
        has_count: true,
        is_hit: Some(true),
        error_message: None,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
    }
}

#[test]
fn correlates_redis_events_across_single_overlap_and_background() {
    let requests = vec![
        mk_http(
            "r1",
            "GET",
            "/api/orders",
            "/api/orders",
            (1_000, 1_100),
            None,
        ),
        mk_http("r2", "GET", "/api/cart", "/api/cart", (1_050, 1_150), None),
    ];
    let redis_events = vec![
        mk_redis("red-single", "GET", "orders:1", (1_010, 1_015)),
        mk_redis("red-overlap", "GET", "cart:2", (1_060, 1_080)),
        mk_redis("red-bg", "KEYS", "*", (5_000, 5_020)),
    ];

    let correlated =
        correlate_redis_events(&requests, &redis_events, &CorrelationConfig::default());
    assert_eq!(correlated.len(), 3);

    assert_eq!(correlated[0].request_id.as_deref(), Some("r1"));
    assert_eq!(correlated[0].attribution, Attribution::Likely);

    assert!(correlated[1].request_id.is_some());
    assert_eq!(correlated[1].attribution, Attribution::Ambiguous);

    assert_eq!(correlated[2].request_id, None);
    assert_eq!(correlated[2].attribution, Attribution::Background);
}
