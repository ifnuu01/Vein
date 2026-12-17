use super::pruning::delete_oldest_non_pinned;
use super::*;
use crate::DEFAULT_MAX_AGE_MS;
use tempfile::tempdir;
use vein_core::event::{Attribution, IngestMeta, QueryEvent, TxState};
use vein_core::redact::{redact_http_event, redact_query_event};

fn sample_http(id: &str, capture_id: Option<&str>, ts_ms: i64, body: Option<String>) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: capture_id.map(ToOwned::to_owned),
        method: "POST".to_owned(),
        path: "/api/orders".to_owned(),
        normalized_route: "/api/orders".to_owned(),
        query_string: None,
        status: 200,
        start_ts_ms: ts_ms - 10,
        end_ts_ms: ts_ms,
        duration_ms: 10,
        request_headers: vec![("Authorization".to_owned(), "Bearer top-secret".to_owned())],
        response_headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        request_body: body,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

#[test]
fn configures_incremental_auto_vacuum_and_wal_mode_on_disk() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vein.db");
    let store = SqliteStore::open(&db_path).unwrap();

    assert_eq!(store.auto_vacuum_mode().unwrap(), 2); // INCREMENTAL
    assert_eq!(store.journal_mode().unwrap().to_ascii_lowercase(), "wal");
}

#[test]
fn findings_upsert_is_idempotent_for_rolling_buffer_without_null_bug() {
    let store = SqliteStore::open_in_memory().unwrap();
    let f1 = Finding {
        id: "f-1".to_owned(),
        capture_id: None,
        rule_id: "n-plus-one".to_owned(),
        class: RuleClass::Performance,
        method: "GET".to_owned(),
        route: "/api/orders".to_owned(),
        sql_fingerprint: "SELECT * FROM items WHERE order_id = $1".to_owned(),
        attribution: Some(Attribution::Likely),
        summary: "N+1 detected".to_owned(),
        why: "Repeated query inside loop".to_owned(),
        fix_direction: "Batch with IN clause".to_owned(),
        evidence: serde_json::json!({"count": 7}),
        occurrences: 1,
        first_seen_ts_ms: 1_000,
        last_seen_ts_ms: 1_000,
    };
    let mut f2 = f1.clone();
    f2.id = "f-2".to_owned();
    f2.last_seen_ts_ms = 2_000;

    store.upsert_finding(&f1).unwrap();
    store.upsert_finding(&f2).unwrap();

    let findings = store.list_findings(None).unwrap();
    assert_eq!(
        findings.len(),
        1,
        "rolling-buffer findings must deduplicate"
    );
    assert_eq!(findings[0].capture_id, None);
    assert_eq!(findings[0].occurrences, 2);
    assert_eq!(findings[0].last_seen_ts_ms, 2_000);
}

#[test]
fn pruning_shrinks_live_size_with_incremental_vacuum_and_keeps_pinned_captures() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vein.db");
    let store = SqliteStore::open(&db_path).unwrap();

    store
        .create_capture(&Capture {
            id: "cap-pinned".to_owned(),
            label: "baseline".to_owned(),
            started_ts_ms: 1_000,
            stopped_ts_ms: Some(2_000),
            status: CaptureStatus::Stopped,
            timeout_s: 300,
            pinned: true,
        })
        .unwrap();

    // Insert a pinned event that must survive pruning.
    let pinned_evt = redact_http_event(
        sample_http(
            "req-pinned",
            Some("cap-pinned"),
            1_500,
            Some("{\"ok\":true}".to_owned()),
        ),
        64 * 1024,
    );
    store.insert_request(&pinned_evt).unwrap();

    // Insert 200 large unpinned events to grow the live DB size well past 256 KB.
    let filler = "x".repeat(4_096);
    for i in 0..200_i64 {
        let body = serde_json::json!({ "payload": filler, "idx": i }).to_string();
        let evt = redact_http_event(
            sample_http(&format!("req-{i}"), None, 10_000 + i, Some(body)),
            64 * 1024,
        );
        store.insert_request(&evt).unwrap();
    }

    let before = store.stats().unwrap();
    assert!(
        before.live_bytes > 500 * 1024,
        "expected > 500 KB live bytes before prune, got {}",
        before.live_bytes
    );

    let policy = PruningPolicy {
        max_age_ms: DEFAULT_MAX_AGE_MS,
        max_events: 50_000,
        max_live_bytes: 192 * 1024,
        batch_size: 25,
    };
    let report = store.prune(20_000, &policy).unwrap();
    assert!(report.vacuumed);
    assert!(report.deleted_by_size > 0);
    assert!(
        report.live_bytes_after <= 192 * 1024,
        "expected live bytes <= 192 KB after prune, got {}",
        report.live_bytes_after
    );
    assert!(report.live_bytes_after < report.live_bytes_before);

    // Pinned request must still be intact.
    assert!(store.get_request("req-pinned").unwrap().is_some());

    // Pruning again when only pinned rows exceed a tiny threshold must terminate immediately.
    let tiny_policy = PruningPolicy {
        max_age_ms: 1,
        max_events: 0,
        max_live_bytes: 1,
        batch_size: 10,
    };
    let second = store.prune(999_999_999, &tiny_policy).unwrap();
    assert!(store.get_request("req-pinned").unwrap().is_some());
    assert_eq!(second.deleted_by_size, 0);
}

#[test]
fn pruning_enforces_age_and_event_count_limits() {
    let store = SqliteStore::open_in_memory().unwrap();
    let now_ms = 100_000_000_i64;

    // 2 expired events (> 24h old)
    for i in 0..2_i64 {
        let evt = redact_http_event(
            sample_http(
                &format!("old-{i}"),
                None,
                now_ms - DEFAULT_MAX_AGE_MS - 1_000 - i,
                None,
            ),
            64 * 1024,
        );
        store.insert_request(&evt).unwrap();
    }
    // 5 recent events
    for i in 0..5_i64 {
        let evt = redact_http_event(
            sample_http(&format!("new-{i}"), None, now_ms - 10_000 + i * 100, None),
            64 * 1024,
        );
        store.insert_request(&evt).unwrap();
    }

    let policy = PruningPolicy {
        max_age_ms: DEFAULT_MAX_AGE_MS,
        max_events: 3,
        max_live_bytes: 200 * 1024 * 1024,
        batch_size: 10,
    };
    let report = store.prune(now_ms, &policy).unwrap();
    assert_eq!(report.deleted_by_age, 2);
    assert_eq!(report.deleted_by_count, 2);
    assert_eq!(store.stats().unwrap().request_count, 3);
    // The 3 newest survive.
    assert!(store.get_request("new-2").unwrap().is_some());
    assert!(store.get_request("new-3").unwrap().is_some());
    assert!(store.get_request("new-4").unwrap().is_some());
    assert!(store.get_request("new-0").unwrap().is_none());
}

#[test]
fn tracks_sql_parse_failure_count_and_redacts_query_params() {
    let store = SqliteStore::open_in_memory().unwrap();
    let query = QueryEvent {
        id: "q-1".to_owned(),
        capture_id: None,
        connection_id: "conn-1".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: "SELECT * FROM users WHERE email = $1".to_owned(),
        sql_fingerprint: "fp-1".to_owned(),
        param_count: 1,
        param_types: Some(vec![25]),
        params_redacted: vec!["sensitive@example.com".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: true,
        start_ts_ms: 100,
        end_ts_ms: 120,
        duration_ms: 20,
        traceparent: None,
        meta: IngestMeta::default(),
    };

    let redacted = redact_query_event(query);
    store.insert_query(&redacted).unwrap();

    let stats = store.stats().unwrap();
    assert_eq!(stats.query_count, 1);
    assert_eq!(stats.sql_parse_failure_count, 1);
}

#[test]
fn planted_secret_never_appears_in_sqlite_file_bytes() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("vein.db");
    let store = SqliteStore::open(&db_path).unwrap();

    let planted_bearer = "PLANTED_BEARER_SECRET_9f8e7d6c";
    let planted_pw = "PLANTED_PASSWORD_SECRET_1a2b3c4d";
    let planted_aws = "AKIAIOSFODNN7EXAMPLE";

    let evt = HttpEvent {
        id: "req-secret".to_owned(),
        capture_id: None,
        method: "POST".to_owned(),
        path: "/api/auth".to_owned(),
        normalized_route: "/api/auth".to_owned(),
        query_string: Some(format!("token={planted_bearer}")),
        status: 200,
        start_ts_ms: 100,
        end_ts_ms: 150,
        duration_ms: 50,
        request_headers: vec![(
            "Authorization".to_owned(),
            format!("Bearer {planted_bearer}"),
        )],
        response_headers: vec![("X-Api-Key".to_owned(), planted_aws.to_owned())],
        request_body: Some(format!(
            r#"{{"password":"{planted_pw}","aws":"{planted_aws}"}}"#
        )),
        response_body: Some(format!(r#"{{"secret":"{planted_pw}"}}"#)),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };

    let redacted = redact_http_event(evt, 64 * 1024);
    store.insert_request(&redacted).unwrap();
    // Force WAL checkpoint so all bytes are flushed into vein.db too.
    let _ = store.prune(200, &PruningPolicy::default()).unwrap();
    drop(store);

    let db_bytes = std::fs::read(&db_path).unwrap();
    for secret in [planted_bearer, planted_pw, planted_aws] {
        assert!(
            !db_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "found planted secret `{secret}` in SQLite file bytes!"
        );
    }
}

#[test]
fn delete_oldest_non_pinned_prunes_old_non_pinned_findings_and_preserves_pinned() {
    let store = SqliteStore::open_in_memory().unwrap();

    store
        .create_capture(&Capture {
            id: "cap-pinned".to_owned(),
            label: "pinned".to_owned(),
            started_ts_ms: 100,
            stopped_ts_ms: Some(200),
            status: CaptureStatus::Stopped,
            timeout_s: 300,
            pinned: true,
        })
        .unwrap();

    let mk_finding = |id: &str, capture_id: Option<&str>, route: &str, ts_ms: i64| Finding {
        id: id.to_owned(),
        capture_id: capture_id.map(ToOwned::to_owned),
        rule_id: "mass-write".to_owned(),
        class: RuleClass::Critical,
        method: "POST".to_owned(),
        route: route.to_owned(),
        sql_fingerprint: format!("fp-{id}"),
        attribution: Some(Attribution::Exact),
        summary: "summary".to_owned(),
        why: "why".to_owned(),
        fix_direction: "fix".to_owned(),
        evidence: serde_json::json!({"ok": true}),
        occurrences: 1,
        first_seen_ts_ms: ts_ms,
        last_seen_ts_ms: ts_ms,
    };

    // Pinned finding with the oldest timestamp must survive pruning.
    store
        .upsert_finding(&mk_finding("f-pinned", Some("cap-pinned"), "/pinned", 50))
        .unwrap();
    // Rolling-buffer findings (non-pinned).
    store
        .upsert_finding(&mk_finding("f-old-1", None, "/r1", 100))
        .unwrap();
    store
        .upsert_finding(&mk_finding("f-old-2", None, "/r2", 200))
        .unwrap();
    store
        .upsert_finding(&mk_finding("f-new", None, "/r3", 900))
        .unwrap();
    store
        .upsert_finding(&mk_finding("f-newest", None, "/r4", 1_100))
        .unwrap();

    // Also insert 3 rolling requests so count pruning triggers `delete_oldest_non_pinned`.
    for (id, ts) in [("req-1", 150), ("req-2", 250), ("req-3", 950)] {
        let evt = redact_http_event(sample_http(id, None, ts, None), 64 * 1024);
        store.insert_request(&evt).unwrap();
    }

    let policy = PruningPolicy {
        max_age_ms: DEFAULT_MAX_AGE_MS,
        max_events: 1,
        max_live_bytes: 200 * 1024 * 1024,
        batch_size: 10,
    };
    let report = store.prune(1_200, &policy).unwrap();
    assert!(report.deleted_by_count >= 4);

    // Old rolling findings <= max pruned request ts (250) were pruned; new & pinned survive.
    let rolling = store.list_findings(None).unwrap();
    assert_eq!(rolling.len(), 2);
    assert!(rolling.iter().any(|f| f.id == "f-new"));
    assert!(rolling.iter().any(|f| f.id == "f-newest"));

    let pinned = store.list_findings(Some("cap-pinned")).unwrap();
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].id, "f-pinned");

    // Direct `delete_oldest_non_pinned` call prunes remaining event (req-3) + finding <= 950 (f-new),
    // and a subsequent call with 0 non-pinned events left still prunes `f-newest`.
    let mut conn = store.conn.lock().unwrap();
    let deleted_first = delete_oldest_non_pinned(&mut conn, 1).unwrap();
    assert_eq!(deleted_first, 2); // req-3 (950) + f-new (900)
    let deleted_second = delete_oldest_non_pinned(&mut conn, 1).unwrap();
    assert_eq!(deleted_second, 1); // f-newest (1100) with 0 events remaining
    drop(conn);

    assert!(store.list_findings(None).unwrap().is_empty());
    assert_eq!(store.list_findings(Some("cap-pinned")).unwrap().len(), 1);
}

#[test]
fn redis_events_round_trip_settlement_and_ui_request_detail() {
    let store = SqliteStore::open_in_memory().unwrap();
    let req = sample_http("req-r1", None, 2_000, None);
    store
        .insert_request(&redact_http_event(req, 64 * 1024))
        .unwrap();

    let ev = vein_core::event::RedisEvent {
        id: "red-1".to_owned(),
        capture_id: None,
        connection_id: "redis-1".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        command: "GET".to_owned(),
        key_redacted: Some("user:42".to_owned()),
        key_pattern: Some("user::id".to_owned()),
        payload_bytes: 128,
        has_ttl: false,
        has_count: false,
        is_hit: Some(false),
        error_message: None,
        start_ts_ms: 1_992,
        end_ts_ms: 1_995,
        duration_ms: 3,
    };
    store.insert_redis_event(&ev).unwrap();
    assert_eq!(
        store.unsettled_redis_bounds(3_000, 100).unwrap(),
        Some((1_992, 1_995))
    );

    store
        .apply_redis_settlement(&[(
            "red-1".to_owned(),
            Some("req-r1".to_owned()),
            Attribution::Likely,
        )])
        .unwrap();
    assert_eq!(store.unsettled_redis_bounds(3_000, 100).unwrap(), None);

    let detail = store.get_ui_request_detail("req-r1").unwrap().unwrap();
    assert_eq!(detail.redis_events.len(), 1);
    assert_eq!(detail.redis_events[0].command, "GET");
    assert_eq!(detail.redis_events[0].is_hit, Some(false));
}

#[test]
fn mysql_and_postgres_queries_persist_together_with_optional_dialect_tag() {
    let store = SqliteStore::open_in_memory().unwrap();
    let pg_query = QueryEvent {
        id: "q-pg-1".to_owned(),
        capture_id: None,
        connection_id: "pg-conn".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: "select id from users where id = $1".to_owned(),
        sql_fingerprint: "fp-pg".to_owned(),
        param_count: 1,
        param_types: None,
        params_redacted: vec!["[REDACTED]".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 1_000,
        end_ts_ms: 1_005,
        duration_ms: 5,
        traceparent: None,
        meta: IngestMeta::default(),
    };
    let mysql_query = QueryEvent {
        id: "q-mysql-1".to_owned(),
        capture_id: None,
        connection_id: "mysql-conn".to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        sql_normalized: "select `id` from `orders` where `id` = ?".to_owned(),
        sql_fingerprint: "fp-mysql".to_owned(),
        param_count: 1,
        param_types: None,
        params_redacted: vec!["$?".to_owned()],
        command_tag: Some("SELECT 2".to_owned()),
        rows_affected: Some(2),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 1_010,
        end_ts_ms: 1_015,
        duration_ms: 5,
        traceparent: None,
        meta: IngestMeta {
            db_dialect: Some("mysql".to_owned()),
            ..IngestMeta::default()
        },
    };

    store.insert_query(&redact_query_event(pg_query)).unwrap();
    store
        .insert_query(&redact_query_event(mysql_query))
        .unwrap();

    let window = store.load_settlement_window(0, 2_000, 50).unwrap();
    let loaded_pg = window
        .queries
        .iter()
        .find(|q| q.event.id == "q-pg-1")
        .unwrap();
    let loaded_mysql = window
        .queries
        .iter()
        .find(|q| q.event.id == "q-mysql-1")
        .unwrap();
    assert_eq!(loaded_pg.event.meta.db_dialect, None);
    assert_eq!(loaded_mysql.event.meta.db_dialect.as_deref(), Some("mysql"));
}
