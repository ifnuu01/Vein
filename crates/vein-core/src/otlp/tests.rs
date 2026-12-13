use super::*;
use crate::event::{Attribution, CaptureStatus, IngestMeta, RuleClass, TxState};

fn mk_capture() -> Capture {
    Capture {
        id: "cap-100".to_owned(),
        label: "checkout-flow".to_owned(),
        started_ts_ms: 1_700_000_000_000,
        stopped_ts_ms: Some(1_700_000_010_000),
        status: CaptureStatus::Stopped,
        timeout_s: 300,
        pinned: false,
    }
}

fn mk_http(id: &str, method: &str, path: &str, traceparent: Option<&str>) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: Some("cap-100".to_owned()),
        method: method.to_owned(),
        path: path.to_owned(),
        normalized_route: "/api/orders".to_owned(),
        query_string: Some("token=super-secret-query-token".to_owned()),
        status: 201,
        start_ts_ms: 1_700_000_001_000,
        end_ts_ms: 1_700_000_001_050,
        duration_ms: 50,
        request_headers: vec![(
            "authorization".to_owned(),
            "Bearer top-secret-jwt".to_owned(),
        )],
        response_headers: vec![("set-cookie".to_owned(), "sid=top-secret-cookie".to_owned())],
        request_body: Some(r#"{"password":"hunter2-secret"}"#.to_owned()),
        response_body: Some(r#"{"apiKey":"sk_live_9876543210abcdef"}"#.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: traceparent.map(ToOwned::to_owned),
    }
}

fn mk_query(id: &str, request_id: Option<&str>, attribution: Attribution, sql: &str) -> QueryEvent {
    QueryEvent {
        id: id.to_owned(),
        capture_id: Some("cap-100".to_owned()),
        connection_id: "conn-1".to_owned(),
        request_id: request_id.map(ToOwned::to_owned),
        attribution,
        sql_normalized: sql.to_owned(),
        sql_fingerprint: "fp-orders".to_owned(),
        param_count: 1,
        param_types: Some(vec![23]),
        params_redacted: vec!["raw-secret-param-value".to_owned()],
        command_tag: Some("SELECT 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: None,
        parse_failed: false,
        start_ts_ms: 1_700_000_001_010,
        end_ts_ms: 1_700_000_001_025,
        duration_ms: 15,
        traceparent: None,
        meta: IngestMeta::default(),
    }
}

fn mk_finding(rule_id: &str, request_id: Option<&str>, summary: &str) -> Finding {
    Finding {
        id: format!("f-{rule_id}"),
        capture_id: Some("cap-100".to_owned()),
        rule_id: rule_id.to_owned(),
        class: RuleClass::Critical,
        method: "POST".to_owned(),
        route: "/api/orders".to_owned(),
        sql_fingerprint: "fp-orders".to_owned(),
        attribution: Some(Attribution::Exact),
        summary: summary.to_owned(),
        why: "why".to_owned(),
        fix_direction: "fix".to_owned(),
        evidence: match request_id {
            Some(rid) => json!({ "request_id": rid, "secret": "raw-evidence-secret" }),
            None => json!({ "secret": "raw-evidence-secret" }),
        },
        occurrences: 1,
        first_seen_ts_ms: 1_700_000_001_000,
        last_seen_ts_ms: 1_700_000_001_040,
    }
}

fn attr_str<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    span["attributes"].as_array()?.iter().find_map(|a| {
        (a["key"] == key)
            .then(|| a["value"]["stringValue"].as_str())
            .flatten()
    })
}

#[test]
fn otlp_reuses_valid_w3c_traceparent_and_links_child_db_spans_and_findings() {
    let cap = mk_capture();
    let req_with_tp = mk_http(
        "req-1",
        "POST",
        "/api/orders",
        Some("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01"),
    );
    let req_without_tp = mk_http("req-2", "GET", "/api/orders", None);
    let qry_child = mk_query(
        "qry-1",
        Some("req-1"),
        Attribution::Exact,
        "SELECT id FROM orders WHERE id = $1",
    );
    let qry_bg = mk_query(
        "qry-bg",
        None,
        Attribution::Background,
        "DELETE FROM sessions WHERE expired_at < $1",
    );
    let finding = mk_finding("mass-write", Some("req-1"), "Mass write on `/api/orders`");

    let out = export_otlp_traces_json(
        &cap,
        &[req_with_tp, req_without_tp],
        &[qry_child, qry_bg],
        &[finding],
    );

    let resource_spans = out["resourceSpans"].as_array().unwrap();
    assert_eq!(resource_spans.len(), 1);
    let res_attrs = resource_spans[0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    assert!(
        res_attrs
            .iter()
            .any(|a| { a["key"] == "service.name" && a["value"]["stringValue"] == "vein" })
    );
    assert!(
        res_attrs
            .iter()
            .any(|a| { a["key"] == "vein.capture.id" && a["value"]["stringValue"] == "cap-100" })
    );
    assert!(res_attrs.iter().any(|a| {
        a["key"] == "vein.capture.label" && a["value"]["stringValue"] == "checkout-flow"
    }));

    let spans = resource_spans[0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 4);

    let http1 = &spans[0];
    assert_eq!(http1["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(http1["spanId"], "00f067aa0ba902b7");
    assert_eq!(http1["kind"], 2);
    assert_eq!(http1["startTimeUnixNano"], "1700000001000000000");
    assert_eq!(http1["endTimeUnixNano"], "1700000001050000000");
    assert_eq!(attr_str(http1, "http.request.method"), Some("POST"));
    assert_eq!(attr_str(http1, "url.path"), Some("/api/orders"));
    assert_eq!(
        http1["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == "http.response.status_code")
            .unwrap()["value"]["intValue"],
        201
    );

    let events = http1["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["name"], "finding.mass-write");

    let http2 = &spans[1];
    let tid2 = http2["traceId"].as_str().unwrap();
    let sid2 = http2["spanId"].as_str().unwrap();
    assert_eq!(tid2.len(), 32);
    assert_eq!(sid2.len(), 16);
    assert!(tid2.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(sid2.bytes().all(|b| b.is_ascii_hexdigit()));

    // Deterministic IDs across repeated calls.
    let out_again = export_otlp_traces_json(
        &cap,
        &[mk_http("req-2", "GET", "/api/orders", None)],
        &[],
        &[],
    );
    let http2_again = &out_again["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(http2_again["traceId"], http2["traceId"]);
    assert_eq!(http2_again["spanId"], http2["spanId"]);

    let db_child = &spans[2];
    assert_eq!(db_child["kind"], 3);
    assert_eq!(db_child["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(db_child["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(attr_str(db_child, "db.system"), Some("postgresql"));
    assert_eq!(
        attr_str(db_child, "db.statement"),
        Some("SELECT id FROM orders WHERE id = $1")
    );
    assert_eq!(attr_str(db_child, "vein.attribution"), Some("exact"));

    let db_bg = &spans[3];
    assert_eq!(db_bg["kind"], 3);
    assert!(db_bg.get("parentSpanId").is_none());
    assert_eq!(db_bg["traceId"].as_str().unwrap().len(), 32);
    assert_eq!(db_bg["spanId"].as_str().unwrap().len(), 16);
    assert_eq!(attr_str(db_bg, "vein.attribution"), Some("background"));
}

#[test]
fn otlp_never_leaks_raw_credentials_or_params() {
    let cap = mk_capture();
    let mut req = mk_http(
        "req-sec",
        "POST",
        "/api/cb?token=raw-inline-token&ok=1",
        Some("invalid-traceparent"),
    );
    req.normalized_route = "/api/cb".to_owned();
    let qry = mk_query(
        "qry-sec",
        Some("req-sec"),
        Attribution::Exact,
        "SELECT * FROM users WHERE key = 'sk_live_1234567890abcd'",
    );
    let finding = mk_finding(
        "sensitive-leak",
        Some("req-sec"),
        "Leaked token sk_live_1234567890abcd in response",
    );

    let serialized = export_otlp_traces_json(&cap, &[req], &[qry], &[finding]).to_string();
    for forbidden in [
        "super-secret-query-token",
        "top-secret-jwt",
        "top-secret-cookie",
        "hunter2-secret",
        "sk_live_9876543210abcdef",
        "sk_live_1234567890abcd",
        "raw-secret-param-value",
        "raw-evidence-secret",
        "raw-inline-token",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "OTLP output leaked `{forbidden}`: {serialized}"
        );
    }
}
