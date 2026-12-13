use super::*;
use crate::event::{IngestMeta, RedactionPattern, RedactionReport, RedactionTarget};

fn sample_request(id: &str, method: &str, route: &str, status: u16, dur: u64) -> HttpEvent {
    HttpEvent {
        id: id.to_owned(),
        capture_id: None,
        method: method.to_owned(),
        path: route.to_owned(),
        normalized_route: route.to_owned(),
        query_string: None,
        status,
        start_ts_ms: 1000,
        end_ts_ms: 1000 + i64::try_from(dur).unwrap_or(0),
        duration_ms: dur,
        request_headers: vec![],
        response_headers: vec![],
        request_body: None,
        response_body: None,
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    }
}

#[test]
fn builds_catalog_security_matrix_and_openapi_3_1() {
    let mut req1 = sample_request("r1", "post", "/api/orders/:id", 201, 40);
    req1.request_meta.json_key_paths = vec!["api_key".to_owned(), "shipping".to_owned()];
    req1.response_meta.json_key_paths = vec![
        "id".to_owned(),
        "customer.email".to_owned(),
        "items[].vendor_cost".to_owned(),
    ];
    let mut report = RedactionReport::new();
    report.push(
        RedactionTarget::RequestBody,
        "api_key",
        RedactionPattern::SensitiveFieldName,
    );
    req1.request_meta.redaction_report = report;

    let mut req2 = sample_request("r2", "POST", "/api/orders/:id", 400, 20);
    req2.response_meta.json_key_paths = vec!["error".to_owned()];

    let finding = Finding {
        id: "f1".to_owned(),
        capture_id: None,
        rule_id: "client-field-leak".to_owned(),
        class: RuleClass::Critical,
        method: "POST".to_owned(),
        route: "/api/orders/:id".to_owned(),
        sql_fingerprint: String::new(),
        attribution: None,
        summary: "Leaked vendor_cost".to_owned(),
        why: "Sensitive field".to_owned(),
        fix_direction: "Strip field".to_owned(),
        evidence: json!({}),
        occurrences: 1,
        first_seen_ts_ms: 1000,
        last_seen_ts_ms: 1000,
    };

    let catalog = build_api_catalog(&[req1, req2], &[finding]);
    assert_eq!(catalog.total_endpoints, 1);
    let ep = &catalog.endpoints[0];
    assert_eq!(ep.method, "POST");
    assert_eq!(ep.route, "/api/orders/:id");
    assert_eq!(ep.count, 2);
    assert_eq!(ep.statuses, vec![201, 400]);
    assert!((ep.avg_duration_ms - 30.0).abs() < f64::EPSILON);
    assert_eq!(ep.request_keys, vec!["api_key", "shipping"]);
    assert_eq!(
        ep.response_keys,
        vec!["customer.email", "error", "id", "items[].vendor_cost"]
    );

    let row = &catalog.security_matrix[0];
    assert_eq!(row.endpoint, "POST /api/orders/:id");
    assert_eq!(row.redaction_hits, 1);
    assert_eq!(
        row.sensitive_fields,
        vec!["api_key", "customer.email", "items[].vendor_cost"]
    );
    assert_eq!(row.security_findings, vec!["client-field-leak"]);

    let openapi = to_openapi_json(&catalog);
    assert_eq!(openapi["openapi"], "3.1.0");
    assert!(openapi["info"]["title"].is_string());
    let op = &openapi["paths"]["/api/orders/{id}"]["post"];
    assert!(
        op["requestBody"]["content"]["application/json"]["schema"]["properties"]["api_key"]
            .is_object()
    );
    assert!(
        op["responses"]["201"]["content"]["application/json"]["schema"]["properties"]["items"]
            ["items"]["properties"]["vendor_cost"]
            .is_object()
    );
    assert!(op["responses"]["400"].is_object());
}
