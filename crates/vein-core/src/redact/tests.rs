use super::patterns::{
    AWS_RE, GITHUB_RE, JWT_RE, RAW_JSON_BARE_KV_RE, RAW_JSON_QUOTED_KV_RE, SLACK_RE, STRIPE_RE,
};
use super::*;
use crate::event::IngestMeta;

#[test]
fn all_redaction_regexes_compile() {
    assert!(JWT_RE.is_some());
    assert!(STRIPE_RE.is_some());
    assert!(AWS_RE.is_some());
    assert!(SLACK_RE.is_some());
    assert!(GITHUB_RE.is_some());
    assert!(RAW_JSON_QUOTED_KV_RE.is_some());
    assert!(RAW_JSON_BARE_KV_RE.is_some());
}

#[test]
fn redacts_sensitive_headers_case_insensitively_and_keeps_keys() {
    let input = vec![
        (
            "authorization".to_owned(),
            "Bearer top-secret-val".to_owned(),
        ),
        ("COOKIE".to_owned(), "sid=abc123".to_owned()),
        ("Set-Cookie".to_owned(), "sid=xyz789; HttpOnly".to_owned()),
        (
            "Proxy-Authorization".to_owned(),
            "Basic dXNlcjpwYXNz".to_owned(),
        ),
        ("x-api-key".to_owned(), "my-api-key-val".to_owned()),
        ("X-Custom-Token".to_owned(), "tok-999".to_owned()),
        ("X-Webhook-Secret".to_owned(), "whsec-111".to_owned()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Accept".to_owned(), "*/*".to_owned()),
    ];

    let (out, report) = headers(RedactionTarget::RequestHeader, &input);
    assert_eq!(out[0], ("authorization".to_owned(), REDACTED.to_owned()));
    assert_eq!(out[1], ("COOKIE".to_owned(), REDACTED.to_owned()));
    assert_eq!(out[2], ("Set-Cookie".to_owned(), REDACTED.to_owned()));
    assert_eq!(
        out[3],
        ("Proxy-Authorization".to_owned(), REDACTED.to_owned())
    );
    assert_eq!(out[4], ("x-api-key".to_owned(), REDACTED.to_owned()));
    assert_eq!(out[5], ("X-Custom-Token".to_owned(), REDACTED.to_owned()));
    assert_eq!(out[6], ("X-Webhook-Secret".to_owned(), REDACTED.to_owned()));
    assert_eq!(
        out[7],
        ("Content-Type".to_owned(), "application/json".to_owned())
    );
    assert_eq!(out[8], ("Accept".to_owned(), "*/*".to_owned()));

    assert_eq!(report.len(), 7);
    let serialized_report = serde_json::to_string(&report).unwrap();
    assert!(!serialized_report.contains("top-secret-val"));
    assert!(!serialized_report.contains("abc123"));
    assert!(!serialized_report.contains("whsec-111"));
}

#[test]
fn redacts_json_sensitive_field_names_positive_and_negative() {
    let body = r#"{
        "user": {
            "password": "p1",
            "passwordHash": "p2",
            "password_hash": "p3",
            "clientSecret": "s1",
            "access_token": "t1",
            "apiKey": "k1",
            "private_key": "pk1",
            "ssn": "123-45-6789",
            "creditCard": "4111-1111",
            "discard": "keep-discard",
            "wildcard": "keep-wildcard",
            "postcard": "keep-postcard",
            "name": "Alice"
        },
        "items": [{"token": "item-tok", "title": "Widget"}]
    }"#;

    let (out, report) = json_body(RedactionTarget::ResponseBody, body, 64 * 1024);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["user"]["password"], REDACTED);
    assert_eq!(v["user"]["passwordHash"], REDACTED);
    assert_eq!(v["user"]["password_hash"], REDACTED);
    assert_eq!(v["user"]["clientSecret"], REDACTED);
    assert_eq!(v["user"]["access_token"], REDACTED);
    assert_eq!(v["user"]["apiKey"], REDACTED);
    assert_eq!(v["user"]["private_key"], REDACTED);
    assert_eq!(v["user"]["ssn"], REDACTED);
    assert_eq!(v["user"]["creditCard"], REDACTED);
    assert_eq!(v["items"][0]["token"], REDACTED);

    // Negative cases: non-sensitive fields preserved
    assert_eq!(v["user"]["discard"], "keep-discard");
    assert_eq!(v["user"]["wildcard"], "keep-wildcard");
    assert_eq!(v["user"]["postcard"], "keep-postcard");
    assert_eq!(v["user"]["name"], "Alice");
    assert_eq!(v["items"][0]["title"], "Widget");

    assert_eq!(report.len(), 10);
    assert!(report.hits.iter().any(|h| h.location == "user.password"));
    assert!(report.hits.iter().any(|h| h.location == "items[].token"));
    let report_json = serde_json::to_string(&report).unwrap();
    for leaked in [
        "p1",
        "p2",
        "p3",
        "s1",
        "t1",
        "k1",
        "pk1",
        "123-45-6789",
        "4111-1111",
        "item-tok",
    ] {
        assert!(!report_json.contains(leaked), "report leaked {leaked}");
    }
}

#[test]
fn redacts_value_patterns_positive_and_negative() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let stripe_live = "sk_live_51H7abcDEF123456";
    let stripe_test = "sk_test_99Xyz987654";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let slack_bot = "xoxb-1234567890-abcdef";
    let slack_user = "xoxp-9876543210-fedcba";
    let github = "ghp_1234567890abcdef1234567890";

    let body = serde_json::json!({
        "a": jwt,
        "b": stripe_live,
        "c": stripe_test,
        "d": aws,
        "e": slack_bot,
        "f": slack_user,
        "g": github,
        "safe_note": "hello world AKIA123 short sk_other_123 xoxc-12345 gho_12345"
    })
    .to_string();

    let (out, report) = json_body(RedactionTarget::ResponseBody, &body, 64 * 1024);
    for secret in [
        jwt,
        stripe_live,
        stripe_test,
        aws,
        slack_bot,
        slack_user,
        github,
    ] {
        assert!(!out.contains(secret), "output still contained secret");
    }
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["safe_note"],
        "hello world AKIA123 short sk_other_123 xoxc-12345 gho_12345"
    );
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.pattern == RedactionPattern::Jwt)
    );
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.pattern == RedactionPattern::StripeKey)
    );
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.pattern == RedactionPattern::AwsAccessKey)
    );
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.pattern == RedactionPattern::SlackToken)
    );
    assert!(
        report
            .hits
            .iter()
            .any(|h| h.pattern == RedactionPattern::GithubToken)
    );
}

#[test]
fn redacts_invalid_or_truncated_json_without_failing() {
    let truncated =
        r#"{"user":"alice","password":"super-secret-value","note":"AKIAIOSFODNN7EXAMPLE","cut"#;
    let (out, report) = json_body(RedactionTarget::RequestBody, truncated, 64 * 1024);
    assert!(!out.contains("super-secret-value"));
    assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(out.contains("\"password\""));
    assert!(out.contains(REDACTED));
    assert!(report.len() >= 2);
}

#[test]
fn redacts_sql_params_and_query_string() {
    let (params, p_report) = sql_params(&["alice@example.com".to_owned(), "hunter2".to_owned()]);
    assert_eq!(params, vec![REDACTED.to_owned(), REDACTED.to_owned()]);
    assert_eq!(p_report.len(), 2);

    let (qs, q_report) = query_string("page=1&access_token=tok_secret&q=hello");
    assert_eq!(qs, "page=1&access_token=[REDACTED]&q=hello");
    assert_eq!(q_report.len(), 1);
    assert_eq!(q_report.hits[0].location, "access_token");
}

#[test]
fn redact_http_event_scrubs_all_surfaces() {
    let event = HttpEvent {
        id: "req-1".to_owned(),
        capture_id: None,
        method: "POST".to_owned(),
        path: "/api/login".to_owned(),
        normalized_route: "/api/login".to_owned(),
        query_string: Some("token=secret_qs_tok".to_owned()),
        status: 200,
        start_ts_ms: 1000,
        end_ts_ms: 1050,
        duration_ms: 50,
        request_headers: vec![("Authorization".to_owned(), "Bearer secret_hdr".to_owned())],
        response_headers: vec![("Set-Cookie".to_owned(), "sid=secret_cookie".to_owned())],
        request_body: Some(r#"{"password":"secret_req_pw"}"#.to_owned()),
        response_body: Some(r#"{"token":"secret_resp_tok"}"#.to_owned()),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };

    let redacted = redact_http_event(event, 64 * 1024);
    let serialized = serde_json::to_string(redacted.event()).unwrap();
    for s in [
        "secret_qs_tok",
        "secret_hdr",
        "secret_cookie",
        "secret_req_pw",
        "secret_resp_tok",
    ] {
        assert!(!serialized.contains(s), "event still contained {s}");
    }
    assert_eq!(redacted.report().len(), 5);
}

#[test]
fn redact_url_credentials_scrubs_passwords_and_tokens_across_schemes() {
    assert_eq!(
        redact_url_credentials("postgres://user:secret@localhost:5432/db"),
        "postgres://user:[REDACTED]@localhost:5432/db"
    );
    assert_eq!(
        redact_url_credentials(
            "postgresql://admin:p%40ss%3Aw%2Frd@db.internal:5432/app?sslmode=require"
        ),
        "postgresql://admin:[REDACTED]@db.internal:5432/app?sslmode=require"
    );
    assert_eq!(
        redact_url_credentials("postgres://user@ep-xxx.neon.tech:5432/db"),
        "postgres://user@ep-xxx.neon.tech:5432/db"
    );
    assert_eq!(
        redact_url_credentials("http://svc:topsecret@127.0.0.1:3000/api?token=abc&ok=1"),
        "http://svc:[REDACTED]@127.0.0.1:3000/api?token=[REDACTED]&ok=1"
    );
    assert_eq!(
        redact_url_credentials("https://example.com:8443/@alice?secret=shh"),
        "https://example.com:8443/@alice?secret=[REDACTED]"
    );
}

#[test]
fn redact_fe_origin_masks_pii_strips_query_and_truncates_utf8() {
    use crate::event::FeOrigin;

    let origin = FeOrigin {
        id: "fe-1".to_owned(),
        trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
        capture_id: Some("cap-1".to_owned()),
        page: "https://user:supersecret@app.local:3000/checkout?token=tok_123&email=a@b.c#sec"
            .to_owned(),
        action: "click".to_owned(),
        element: "button Pay for alice.smith@example.com card 4111222233334444 now".to_owned(),
        component: Some("CheckoutForm".to_owned()),
        call_site: Some("src/Checkout.tsx:42".to_owned()),
        dom_effect: Some("é".repeat(50)),
        ts_ms: 1_700_000_000_000,
    };

    let redacted = redact_fe_origin(origin);
    assert_eq!(
        redacted.page,
        "https://user:[REDACTED]@app.local:3000/checkout"
    );
    assert!(!redacted.page.contains("supersecret"));
    assert!(!redacted.page.contains("tok_123"));
    assert!(!redacted.page.contains("a@b.c"));
    assert!(!redacted.element.contains("alice.smith@example.com"));
    assert!(!redacted.element.contains("4111222233334444"));
    assert!(redacted.element.contains("[email]"));
    assert!(redacted.element.chars().count() <= 40);

    let dom = redacted.dom_effect.as_deref().unwrap();
    assert_eq!(dom.chars().count(), 40);
    assert_eq!(dom, "é".repeat(40));

    // Digit sequence masking + trace_id preserved intact even when containing 8+ digits.
    let origin_digits = FeOrigin {
        id: "fe-2".to_owned(),
        trace_id: "12345678901234567890123456789012".to_owned(),
        capture_id: None,
        page: "/users/987654321".to_owned(),
        action: "submit".to_owned(),
        element: "input 12345678 a@b.c".to_owned(),
        component: None,
        call_site: None,
        dom_effect: Some("updated 123456789 rows".to_owned()),
        ts_ms: 1_700_000_000_001,
    };
    let redacted_digits = redact_fe_origin(origin_digits);
    assert_eq!(redacted_digits.trace_id, "12345678901234567890123456789012");
    assert_eq!(redacted_digits.page, "/users/[digits]");
    assert_eq!(redacted_digits.element, "input [digits] [email]");
    assert_eq!(
        redacted_digits.dom_effect.as_deref(),
        Some("updated [digits] rows")
    );
}
