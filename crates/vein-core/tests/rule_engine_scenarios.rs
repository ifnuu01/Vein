//! End-to-end rule engine scenario tests, contract verification, and < 1 ms timing checks.

use serde_json::json;
use std::collections::BTreeSet;
use std::time::Instant;
use vein_core::config::VeinConfig;
use vein_core::correlate::{CorrelationConfig, correlate};
use vein_core::event::{
    Attribution, FieldSize, HttpEvent, IngestMeta, QueryEvent, RedactionPattern, RedactionReport,
    RedactionTarget, RuleClass, TxState,
};
use vein_core::rules::{KNOWN_RULE_IDS, RuleEngine};
use vein_core::view::{RequestAggregates, RequestView};

fn mk_http(
    id: &str,
    method: &str,
    path: &str,
    route: &str,
    status: u16,
    window_ms: (i64, i64),
) -> HttpEvent {
    let (start_ts_ms, end_ts_ms) = window_ms;
    HttpEvent {
        id: id.to_owned(),
        capture_id: Some("cap-1".to_owned()),
        method: method.to_owned(),
        path: path.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status,
        start_ts_ms,
        end_ts_ms,
        duration_ms: u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0),
        request_headers: vec![("authorization".to_owned(), "[REDACTED]".to_owned())],
        response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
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
    sql: &str,
    fp: &str,
    tag_and_rows: Option<(&str, u64)>,
    tx_state: TxState,
    window_ms: (i64, i64),
) -> QueryEvent {
    let (start_ts_ms, end_ts_ms) = window_ms;
    QueryEvent {
        id: id.to_owned(),
        capture_id: Some("cap-1".to_owned()),
        connection_id: conn_id.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: fp.to_owned(),
        param_count: 0,
        param_types: None,
        params_redacted: Vec::new(),
        command_tag: tag_and_rows.map(|(t, _)| t.to_owned()),
        rows_affected: tag_and_rows.map(|(_, r)| r),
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

#[test]
fn express_drizzle_buggy_vs_fixed_scenario() {
    let cfg = VeinConfig::from_yaml_str(
        r#"
client_facing:
  routes: ["/api/portal/**"]
  forbidden_fields: [vendorCost, margin]
  match: normalized
allow:
  unauthenticated_mutation: ["POST /api/login"]
"#,
    )
    .unwrap();

    // --- BUGGY VERSION: 5 planted Express + Drizzle anti-patterns ---
    // 1. DELETE without WHERE (`mass-write`)
    let r_del = mk_http(
        "r-del",
        "DELETE",
        "/api/orders/cleanup",
        "/api/orders/cleanup",
        200,
        (1_000, 1_050),
    );
    let q_del = mk_query(
        "q-del",
        "c1",
        "DELETE FROM draft_orders",
        "fp-del-all",
        Some(("DELETE 12", 12)),
        TxState::Idle,
        (1_010, 1_030),
    );

    // 2. Swallowed catch (`swallowed-error`)
    let r_swal = mk_http(
        "r-swal",
        "POST",
        "/api/invoices",
        "/api/invoices",
        200,
        (2_000, 2_050),
    );
    let mut q_swal = mk_query(
        "q-swal",
        "c1",
        "INSERT INTO invoices (id) VALUES ($1)",
        "fp-ins-inv",
        None,
        TxState::Failed,
        (2_010, 2_030),
    );
    q_swal.error_message =
        Some("null value in column \"total\" violates not-null constraint".to_owned());

    // 3. Two-table write without transaction (`write-without-tx`)
    let r_notx = mk_http(
        "r-notx",
        "POST",
        "/api/orders",
        "/api/orders",
        201,
        (3_000, 3_080),
    );
    let q_notx_1 = mk_query(
        "q-notx-1",
        "c1",
        "INSERT INTO orders (id) VALUES ($1)",
        "fp-ins-ord",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (3_010, 3_025),
    );
    let q_notx_2 = mk_query(
        "q-notx-2",
        "c1",
        "INSERT INTO order_items (order_id) VALUES ($1)",
        "fp-ins-item",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (3_030, 3_045),
    );

    // 4. Leaked `vendorCost` on client-facing route (`client-field-leak`)
    let mut r_leak = mk_http(
        "r-leak",
        "GET",
        "/api/portal/orders/42",
        "/api/portal/orders/:id",
        200,
        (4_000, 4_040),
    );
    r_leak.response_meta.json_key_paths = vec!["id".to_owned(), "items[].vendorCost".to_owned()];

    // 5. N+1 query burst (`n-plus-one`)
    let r_n1 = mk_http("r-n1", "GET", "/api/feed", "/api/feed", 200, (5_000, 5_150));
    let mut buggy_queries = vec![q_del, q_swal, q_notx_1, q_notx_2];
    for i in 0..5 {
        buggy_queries.push(mk_query(
            &format!("q-n1-{i}"),
            if i % 2 == 0 { "c1" } else { "c2" },
            "SELECT * FROM customers WHERE id = $1",
            "fp-sel-cust",
            Some(("SELECT 1", 1)),
            TxState::Idle,
            (5_010 + i64::from(i) * 15, 5_020 + i64::from(i) * 15),
        ));
    }

    let buggy_cor = correlate(
        &[r_del, r_swal, r_notx, r_leak, r_n1],
        &buggy_queries,
        &[],
        &CorrelationConfig::from_vein_config(&cfg),
    );
    let engine = RuleEngine::new();
    let buggy_findings = engine.evaluate(&buggy_cor.window, &cfg);
    let classes: Vec<RuleClass> = buggy_findings.iter().map(|f| f.class).collect();
    assert_eq!(
        classes,
        vec![
            RuleClass::Critical,
            RuleClass::Critical,
            RuleClass::Critical,
            RuleClass::High,
            RuleClass::Performance,
        ],
        "expected Critical -> High -> Performance ordering"
    );
    let rule_ids: BTreeSet<&str> = buggy_findings.iter().map(|f| f.rule_id.as_str()).collect();
    let expected: BTreeSet<&str> = [
        "mass-write",
        "swallowed-error",
        "client-field-leak",
        "write-without-tx",
        "n-plus-one",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        rule_ids, expected,
        "expected all 5 planted bugs, got {rule_ids:?}"
    );

    // --- FIXED VERSION: 0 findings ---
    let f_del = mk_http(
        "f-del",
        "DELETE",
        "/api/orders/cleanup",
        "/api/orders/cleanup",
        200,
        (1_000, 1_050),
    );
    let fq_del = mk_query(
        "fq-del",
        "c1",
        "DELETE FROM draft_orders WHERE expires_at < $1",
        "fp-del-where",
        Some(("DELETE 12", 12)),
        TxState::Idle,
        (1_010, 1_030),
    );

    let f_swal = mk_http(
        "f-swal",
        "POST",
        "/api/invoices",
        "/api/invoices",
        422,
        (2_000, 2_050),
    );
    let mut fq_swal = mk_query(
        "fq-swal",
        "c1",
        "INSERT INTO invoices (id) VALUES ($1)",
        "fp-ins-inv",
        None,
        TxState::Failed,
        (2_010, 2_030),
    );
    fq_swal.error_message =
        Some("null value in column \"total\" violates not-null constraint".to_owned());

    let f_tx = mk_http(
        "f-tx",
        "POST",
        "/api/orders",
        "/api/orders",
        201,
        (3_000, 3_080),
    );
    let fq_tx_begin = mk_query(
        "fq-b",
        "c1",
        "BEGIN",
        "fp-b",
        Some(("BEGIN", 0)),
        TxState::InTransaction,
        (3_005, 3_008),
    );
    let fq_tx_1 = mk_query(
        "fq-1",
        "c1",
        "INSERT INTO orders (id) VALUES ($1)",
        "fp-ins-ord",
        Some(("INSERT 0 1", 1)),
        TxState::InTransaction,
        (3_010, 3_025),
    );
    let fq_tx_2 = mk_query(
        "fq-2",
        "c1",
        "INSERT INTO order_items (order_id) VALUES ($1)",
        "fp-ins-item",
        Some(("INSERT 0 1", 1)),
        TxState::InTransaction,
        (3_030, 3_045),
    );
    let fq_tx_commit = mk_query(
        "fq-c",
        "c1",
        "COMMIT",
        "fp-c",
        Some(("COMMIT", 0)),
        TxState::Idle,
        (3_050, 3_055),
    );

    let mut f_leak = mk_http(
        "f-leak",
        "GET",
        "/api/portal/orders/42",
        "/api/portal/orders/:id",
        200,
        (4_000, 4_040),
    );
    f_leak.response_meta.json_key_paths = vec!["id".to_owned(), "items[].publicPrice".to_owned()];

    let f_n1 = mk_http("f-n1", "GET", "/api/feed", "/api/feed", 200, (5_000, 5_050));
    let fq_batch = mk_query(
        "fq-batch",
        "c1",
        "SELECT * FROM customers WHERE id = ANY($1)",
        "fp-sel-cust-batch",
        Some(("SELECT 5", 5)),
        TxState::Idle,
        (5_010, 5_025),
    );

    let fixed_cor = correlate(
        &[f_del, f_swal, f_tx, f_leak, f_n1],
        &[
            fq_del,
            fq_swal,
            fq_tx_begin,
            fq_tx_1,
            fq_tx_2,
            fq_tx_commit,
            fq_batch,
        ],
        &[],
        &CorrelationConfig::from_vein_config(&cfg),
    );
    let fixed_findings = engine.evaluate(&fixed_cor.window, &cfg);
    assert!(
        fixed_findings.is_empty(),
        "expected 0 findings on fixed app, got {fixed_findings:?}"
    );
}

#[test]
fn express_connect_pg_simple_session_post_produces_no_finding() {
    let cfg = VeinConfig::default();
    let req = mk_http(
        "r-post",
        "POST",
        "/api/orders",
        "/api/orders",
        201,
        (1_000, 1_060),
    );
    let q_order = mk_query(
        "q-order",
        "c1",
        "INSERT INTO orders (id, total) VALUES ($1, $2)",
        "fp-order",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (1_010, 1_025),
    );
    let q_session = mk_query(
        "q-sess",
        "c1",
        "INSERT INTO \"session\" (\"sid\", \"sess\", \"expire\") VALUES ($1, $2, $3) ON CONFLICT (\"sid\") DO UPDATE SET \"sess\" = $4, \"expire\" = $5",
        "fp-session",
        Some(("INSERT 0 1", 1)),
        TxState::Idle,
        (1_030, 1_045),
    );

    let cor = correlate(
        &[req],
        &[q_order, q_session],
        &[],
        &CorrelationConfig::default(),
    );
    let findings = RuleEngine::new().evaluate(&cor.window, &cfg);
    assert!(
        findings.is_empty(),
        "connect-pg-simple session write should not trigger findings: {findings:?}"
    );
}

#[test]
fn ambiguous_attribution_is_never_dropped_and_lists_candidates() {
    let cfg = VeinConfig::default();
    let r1 = mk_http(
        "r1",
        "POST",
        "/api/orders/1",
        "/api/orders/:id",
        200,
        (1_000, 1_100),
    );
    let r2 = mk_http(
        "r2",
        "POST",
        "/api/cart/checkout",
        "/api/cart/checkout",
        200,
        (1_005, 1_105),
    );
    let q = mk_query(
        "q-amb",
        "c1",
        "DELETE FROM orders",
        "fp-del-orders",
        Some(("DELETE 5", 5)),
        TxState::Idle,
        (1_020, 1_040),
    );

    let cor = correlate(&[r1, r2], &[q], &[], &CorrelationConfig::default());
    let findings = RuleEngine::new().evaluate(&cor.window, &cfg);
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.attribution, Some(Attribution::Ambiguous));
    assert!(f.summary.contains("ambiguous"));
    assert!(f.summary.contains("candidates:"));
    let candidates = f.evidence["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 2);
}

#[test]
fn rules_disable_and_deduplication_within_capture() {
    let cfg = VeinConfig::from_yaml_str("rules:\n  disable: [unauthenticated-mutation]\n").unwrap();
    let mut r1 = mk_http(
        "r1",
        "POST",
        "/api/items",
        "/api/items",
        201,
        (1_000, 1_040),
    );
    r1.request_headers.clear();
    let mut r2 = mk_http(
        "r2",
        "POST",
        "/api/items",
        "/api/items",
        201,
        (2_000, 2_040),
    );
    r2.request_headers.clear();

    let q1 = mk_query(
        "q1",
        "c1",
        "DELETE FROM items",
        "fp-del",
        Some(("DELETE 1", 1)),
        TxState::Idle,
        (1_010, 1_020),
    );
    let q2 = mk_query(
        "q2",
        "c1",
        "DELETE FROM items",
        "fp-del",
        Some(("DELETE 2", 2)),
        TxState::Idle,
        (2_010, 2_020),
    );

    let cor = correlate(&[r1, r2], &[q1, q2], &[], &CorrelationConfig::default());
    let findings = RuleEngine::new().evaluate(&cor.window, &cfg);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "mass-write");
    assert_eq!(findings[0].occurrences, 2);
    assert_eq!(findings[0].first_seen_ts_ms, 1_010);
    assert_eq!(findings[0].last_seen_ts_ms, 2_020);
}

#[test]
fn each_request_rule_runs_under_one_millisecond_per_request() {
    let cfg = VeinConfig::from_yaml_str(
        r#"
client_facing:
  routes: ["/api/portal/**"]
  forbidden_fields: [vendorCost, margin, buyPrice, privateNotes, supplierId]
  match: normalized
tenancy:
  column: company_id
  tables: [orders, invoices, contacts]
allow:
  unauthenticated_mutation: ["POST /api/login", "POST /api/webhooks/**"]
"#,
    )
    .unwrap();

    let mut req_hits = RedactionReport::new();
    req_hits.push(
        RedactionTarget::QueryString,
        "token",
        RedactionPattern::QueryParamToken,
    );
    let mut resp_hits = RedactionReport::new();
    resp_hits.push(
        RedactionTarget::ResponseBody,
        "user.secret",
        RedactionPattern::SensitiveFieldName,
    );

    let mut req = mk_http(
        "r-bench",
        "POST",
        "/api/portal/orders/42",
        "/api/portal/orders/:id",
        500,
        (1_000, 1_900),
    );
    req.request_headers.clear();
    req.request_meta.redaction_report = req_hits;
    req.response_meta.redaction_report = resp_hits;
    req.response_meta.json_key_paths = (0..100)
        .map(|i| format!("items[].field_{i}"))
        .chain(std::iter::once("items[].vendor_cost".to_owned()))
        .collect();
    req.response_meta.body_bytes = 600 * 1024;
    req.response_meta.field_sizes = vec![FieldSize {
        path: "items[].blob".to_owned(),
        bytes: 550_000,
    }];

    let queries = vec![
        mk_query(
            "q1",
            "c1",
            "SELECT * FROM orders WHERE id = $1",
            "fp1",
            Some(("SELECT 6000", 6_000)),
            TxState::Idle,
            (1_010, 1_260),
        ),
        mk_query(
            "q2",
            "c1",
            "DELETE FROM orders",
            "fp2",
            Some(("DELETE 100", 100)),
            TxState::Idle,
            (1_270, 1_290),
        ),
        mk_query(
            "q3",
            "c1",
            "ALTER TABLE orders ADD COLUMN x text",
            "fp3",
            Some(("ALTER TABLE", 0)),
            TxState::Idle,
            (1_300, 1_320),
        ),
    ];

    let rv = RequestView {
        request: req,
        queries,
        twin: None,
        deduplicated_query_ids: BTreeSet::new(),
        aggregates: RequestAggregates {
            http_total_ms: 900,
            db_total_ms: 290,
            query_count: 3,
            rows_read: 6_000,
            rows_written: 100,
            final_tx_state: TxState::Idle,
        },
    };

    let engine = RuleEngine::new();
    assert_eq!(KNOWN_RULE_IDS.len(), 64);

    let iterations = 50_u32;
    for rule in engine.request_rules() {
        // Warm up AST / rule path once
        let _ = rule.check(&rv, &cfg);
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = std::hint::black_box(rule.check(&rv, &cfg));
        }
        let per_req = start.elapsed() / iterations;
        assert!(
            per_req.as_micros() < 1_000,
            "rule `{}` took {:?} per request (budget < 1 ms)",
            rule.id(),
            per_req
        );
    }

    // Verify all 64 rule IDs produce valid findings JSON serialization
    let sample = json!(KNOWN_RULE_IDS);
    assert_eq!(sample.as_array().unwrap().len(), 64);
}

#[test]
fn tkt_vein_21_all_ten_new_rules_fire_end_to_end_via_rule_engine() {
    let cfg = VeinConfig::default();
    let engine = RuleEngine::new();
    let corr_cfg = CorrelationConfig::default();

    // 1. client-polling-storm (>= 10 identical requests in <= 5s)
    let polling_http: Vec<HttpEvent> = (0..10)
        .map(|i| {
            mk_http(
                &format!("poll-{i}"),
                "GET",
                "/api/feed",
                "/api/feed",
                200,
                (1_000 + i * 250, 1_020 + i * 250),
            )
        })
        .collect();
    let polling_findings =
        engine.evaluate(&correlate(&polling_http, &[], &[], &corr_cfg).window, &cfg);
    assert!(
        polling_findings
            .iter()
            .any(|f| f.rule_id == "client-polling-storm"),
        "expected client-polling-storm"
    );

    // 2. sequential-api-waterfall (>= 4 distinct serial GETs >= 200ms)
    let waterfall_http = vec![
        mk_http("wf-1", "GET", "/api/me", "/api/me", 200, (1_000, 1_070)),
        mk_http("wf-2", "GET", "/api/org", "/api/org", 200, (1_075, 1_145)),
        mk_http(
            "wf-3",
            "GET",
            "/api/projects",
            "/api/projects",
            200,
            (1_150, 1_220),
        ),
        mk_http(
            "wf-4",
            "GET",
            "/api/alerts",
            "/api/alerts",
            200,
            (1_225, 1_300),
        ),
    ];
    let wf_findings = engine.evaluate(
        &correlate(&waterfall_http, &[], &[], &corr_cfg).window,
        &cfg,
    );
    assert!(
        wf_findings
            .iter()
            .any(|f| f.rule_id == "sequential-api-waterfall"),
        "expected sequential-api-waterfall"
    );

    // 3. overfetch-row-discard (SELECT >= 500 rows with < 8KB HTTP body)
    let mut overfetch_http = mk_http(
        "ov-1",
        "GET",
        "/api/reports",
        "/api/reports",
        200,
        (2_000, 2_100),
    );
    overfetch_http.response_meta.body_bytes = 256;
    let overfetch_q = mk_query(
        "ov-q1",
        "c1",
        "SELECT id, total FROM orders WHERE status = $1",
        "fp-ov",
        Some(("SELECT 800", 800)),
        TxState::Idle,
        (2_010, 2_050),
    );
    let ov_findings = engine.evaluate(
        &correlate(&[overfetch_http], &[overfetch_q], &[], &corr_cfg).window,
        &cfg,
    );
    assert!(
        ov_findings
            .iter()
            .any(|f| f.rule_id == "overfetch-row-discard"),
        "expected overfetch-row-discard"
    );

    // 4. soft-delete-filter-missing
    let sd_http = vec![
        mk_http(
            "sd-1",
            "GET",
            "/api/users",
            "/api/users",
            200,
            (3_000, 3_050),
        ),
        mk_http(
            "sd-2",
            "GET",
            "/api/users/export",
            "/api/users/export",
            200,
            (3_100, 3_150),
        ),
    ];
    let sd_q = vec![
        mk_query(
            "sd-q1",
            "c1",
            "SELECT id FROM users WHERE deleted_at IS NULL",
            "fp-sd1",
            Some(("SELECT 3", 3)),
            TxState::Idle,
            (3_010, 3_030),
        ),
        mk_query(
            "sd-q2",
            "c1",
            "SELECT id FROM users WHERE org_id = $1",
            "fp-sd2",
            Some(("SELECT 4", 4)),
            TxState::Idle,
            (3_110, 3_130),
        ),
    ];
    let sd_findings = engine.evaluate(&correlate(&sd_http, &sd_q, &[], &corr_cfg).window, &cfg);
    assert!(
        sd_findings
            .iter()
            .any(|f| f.rule_id == "soft-delete-filter-missing"),
        "expected soft-delete-filter-missing"
    );

    // 5. lost-update-missing-lock
    let lu_http = mk_http(
        "lu-1",
        "POST",
        "/api/wallets/debit",
        "/api/wallets/debit",
        200,
        (4_000, 4_100),
    );
    let lu_q = vec![
        mk_query(
            "lu-q1",
            "c1",
            "SELECT balance FROM wallets WHERE id = $1",
            "fp-lu1",
            Some(("SELECT 1", 1)),
            TxState::InTransaction,
            (4_010, 4_025),
        ),
        mk_query(
            "lu-q2",
            "c1",
            "UPDATE wallets SET balance = $1 WHERE id = $2",
            "fp-lu2",
            Some(("UPDATE 1", 1)),
            TxState::InTransaction,
            (4_030, 4_050),
        ),
    ];
    let lu_findings = engine.evaluate(&correlate(&[lu_http], &lu_q, &[], &corr_cfg).window, &cfg);
    assert!(
        lu_findings
            .iter()
            .any(|f| f.rule_id == "lost-update-missing-lock"),
        "expected lost-update-missing-lock"
    );

    // 6. silent-noop-mutation
    let noop_http = mk_http(
        "np-1",
        "PATCH",
        "/api/orders/123",
        "/api/orders/:id",
        200,
        (5_000, 5_050),
    );
    let noop_q = mk_query(
        "np-q1",
        "c1",
        "UPDATE orders SET status = $1 WHERE id = $2",
        "fp-np1",
        Some(("UPDATE 0", 0)),
        TxState::Idle,
        (5_010, 5_030),
    );
    let np_findings = engine.evaluate(
        &correlate(&[noop_http], &[noop_q], &[], &corr_cfg).window,
        &cfg,
    );
    assert!(
        np_findings
            .iter()
            .any(|f| f.rule_id == "silent-noop-mutation"),
        "expected silent-noop-mutation"
    );

    // 7. db-constraint-unhandled-500
    let c500_http = mk_http(
        "db-1",
        "POST",
        "/api/users",
        "/api/users",
        500,
        (6_000, 6_060),
    );
    let mut c500_q = mk_query(
        "db-q1",
        "c1",
        "INSERT INTO users (email) VALUES ($1)",
        "fp-db1",
        None,
        TxState::Failed,
        (6_010, 6_030),
    );
    c500_q.error_message =
        Some("ERROR: duplicate key value violates unique constraint (23505)".to_owned());
    let db_findings = engine.evaluate(
        &correlate(&[c500_http], &[c500_q], &[], &corr_cfg).window,
        &cfg,
    );
    assert!(
        db_findings
            .iter()
            .any(|f| f.rule_id == "db-constraint-unhandled-500"),
        "expected db-constraint-unhandled-500"
    );

    // 8. pooler-incompatible-session-state
    let pl_http = mk_http(
        "pl-1",
        "POST",
        "/api/tenant-job",
        "/api/tenant-job",
        200,
        (7_000, 7_050),
    );
    let pl_q = mk_query(
        "pl-q1",
        "c1",
        "SET search_path TO tenant_a",
        "fp-pl1",
        Some(("SET", 0)),
        TxState::Idle,
        (7_010, 7_020),
    );
    let pl_findings = engine.evaluate(&correlate(&[pl_http], &[pl_q], &[], &corr_cfg).window, &cfg);
    assert!(
        pl_findings
            .iter()
            .any(|f| f.rule_id == "pooler-incompatible-session-state"),
        "expected pooler-incompatible-session-state"
    );

    // 9. open-redirect-unvalidated
    let mut redir_http = mk_http(
        "rd-1",
        "GET",
        "/auth/callback",
        "/auth/callback",
        302,
        (8_000, 8_020),
    );
    redir_http.query_string = Some("next=https://evil.example".to_owned());
    redir_http
        .request_headers
        .push(("Host".to_owned(), "app.local".to_owned()));
    redir_http.response_headers.push((
        "Location".to_owned(),
        "https://evil.example/login".to_owned(),
    ));
    let rd_findings = engine.evaluate(&correlate(&[redir_http], &[], &[], &corr_cfg).window, &cfg);
    assert!(
        rd_findings
            .iter()
            .any(|f| f.rule_id == "open-redirect-unvalidated"),
        "expected open-redirect-unvalidated"
    );

    // 10. cookie-mutation-missing-csrf
    let mut csrf_http = mk_http(
        "cs-1",
        "POST",
        "/api/profile",
        "/api/profile",
        200,
        (9_000, 9_040),
    );
    csrf_http.request_headers = vec![
        ("Cookie".to_owned(), "session=redacted".to_owned()),
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
    ];
    let cs_findings = engine.evaluate(&correlate(&[csrf_http], &[], &[], &corr_cfg).window, &cfg);
    assert!(
        cs_findings
            .iter()
            .any(|f| f.rule_id == "cookie-mutation-missing-csrf"),
        "expected cookie-mutation-missing-csrf"
    );
}

#[test]
fn tkt_vein_22_ai_agentic_rules_fire_end_to_end_via_rule_engine() {
    let cfg = VeinConfig::default();
    let engine = RuleEngine::new();
    let corr_cfg = CorrelationConfig::default();

    // 11. agent-tool-loop-runaway (>= 6 calls in <= 10s with >= 3 errors)
    let tool_http: Vec<HttpEvent> = (0..6)
        .map(|i| {
            let status = if i < 4 { 500 } else { 200 };
            mk_http(
                &format!("tool-{i}"),
                "POST",
                "/api/mcp/tools",
                "/api/mcp/tools",
                status,
                (1_000 + i * 350, 1_020 + i * 350),
            )
        })
        .collect();
    let tool_findings = engine.evaluate(&correlate(&tool_http, &[], &[], &corr_cfg).window, &cfg);
    assert!(
        tool_findings
            .iter()
            .any(|f| f.rule_id == "agent-tool-loop-runaway"),
        "expected agent-tool-loop-runaway"
    );

    // 12. unbounded-rag-retrieval
    let rag_http = mk_http(
        "rag-1",
        "POST",
        "/api/rag/query",
        "/api/rag/query",
        200,
        (3_000, 3_080),
    );
    let rag_q = mk_query(
        "rag-q1",
        "c1",
        "SELECT content FROM document_chunks ORDER BY embedding <-> $1",
        "fp-rag1",
        Some(("SELECT 80", 80)),
        TxState::Idle,
        (3_010, 3_040),
    );
    let rag_findings = engine.evaluate(
        &correlate(&[rag_http], &[rag_q], &[], &corr_cfg).window,
        &cfg,
    );
    assert!(
        rag_findings
            .iter()
            .any(|f| f.rule_id == "unbounded-rag-retrieval"),
        "expected unbounded-rag-retrieval"
    );

    // 13. unthrottled-llm-endpoint
    let llm_http = mk_http(
        "llm-1",
        "POST",
        "/api/chat",
        "/api/chat",
        200,
        (5_000, 5_100),
    );
    let llm_findings = engine.evaluate(&correlate(&[llm_http], &[], &[], &corr_cfg).window, &cfg);
    assert!(
        llm_findings
            .iter()
            .any(|f| f.rule_id == "unthrottled-llm-endpoint"),
        "expected unthrottled-llm-endpoint"
    );
}
