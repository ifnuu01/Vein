//! Unit tests for the streaming JSON metadata scanner.

use vein_http::{JsonStreamScanner, MAX_FIELD_SIZES, MAX_UNIQUE_PATHS};

#[test]
fn collects_nested_array_key_paths_like_lines_vendor_cost() {
    let payload = r#"{
        "id": 42,
        "lines": [
            {"sku": "A1", "vendorCost": 12.5, "tags": [{"name": "vip"}]},
            {"sku": "B2", "vendorCost": 8.0, "nested": [[1, {"margin": 4.2}]]}
        ]
    }"#;

    let mut scanner = JsonStreamScanner::new();
    for chunk in payload.as_bytes().chunks(7) {
        scanner.feed(chunk);
    }
    let meta = scanner.finish();

    for expected in [
        "id",
        "lines",
        "lines[].sku",
        "lines[].vendorCost",
        "lines[].tags",
        "lines[].tags[].name",
        "lines[].nested",
        "lines[].nested[][].margin",
    ] {
        assert!(
            meta.json_key_paths.contains(&expected.to_owned()),
            "missing path `{expected}` in {:?}",
            meta.json_key_paths
        );
    }
}

#[test]
fn two_mb_array_reports_largest_field_and_top_20_cap() {
    let mut payload = String::with_capacity(2_300_000);
    payload.push_str(r#"{"meta":{"count":2000},"items":["#);
    let big_blob = "x".repeat(1_050);
    for i in 0..2_000 {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!(
            r#"{{"id":{i},"small":"ok","hugeBlob":"{big_blob}"}}"#
        ));
    }
    payload.push_str("]}");
    assert!(payload.len() > 2 * 1024 * 1024);

    let mut scanner = JsonStreamScanner::new();
    for chunk in payload.as_bytes().chunks(4096) {
        scanner.feed(chunk);
    }
    let meta = scanner.finish();

    assert_eq!(meta.body_bytes, payload.len() as u64);
    assert!(!meta.scan_truncated);
    assert!(meta.field_sizes.len() <= MAX_FIELD_SIZES);
    assert_eq!(meta.field_sizes[0].path, "items");
    assert!(meta.field_sizes[0].bytes > 2_000_000);
    assert_eq!(meta.field_sizes[1].path, "items[].hugeBlob");
    assert!(meta.field_sizes[1].bytes > 2_000_000);
}

#[test]
fn invalid_and_truncated_json_never_panics() {
    let deep = "[".repeat(500);
    let cases: [&[u8]; 6] = [
        br#"{"a": 1, "b": "#,
        br#"{{{not valid json at all"#,
        br#"{"key": "unterminated string with \"escape"#,
        br#"[1, 2, 3, , ]"#,
        b"\x00\x01\x02\xFF\xFE",
        deep.as_bytes(),
    ];
    for broken in cases {
        let mut scanner = JsonStreamScanner::new();
        scanner.feed(broken);
        let meta = scanner.finish();
        assert_eq!(meta.body_bytes, broken.len() as u64);
    }
}

#[test]
fn stops_at_scan_cap_and_sets_scan_truncated() {
    let mut scanner = JsonStreamScanner::with_max_scan_bytes(1024);
    let blob = "z".repeat(4096);
    let payload = format!(r#"{{"first":"{blob}","afterCap":true}}"#);
    scanner.feed(payload.as_bytes());
    let meta = scanner.finish();

    assert!(meta.scan_truncated);
    assert_eq!(meta.body_bytes, payload.len() as u64);
    assert!(meta.json_key_paths.contains(&"first".to_owned()));
    assert!(!meta.json_key_paths.contains(&"afterCap".to_owned()));
}

#[test]
fn caps_unique_paths_at_1000() {
    let mut payload = String::from("{");
    for i in 0..1_200 {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str(&format!(r#""k{i}":1"#));
    }
    payload.push('}');

    let mut scanner = JsonStreamScanner::new();
    scanner.feed(payload.as_bytes());
    let meta = scanner.finish();

    assert_eq!(meta.json_key_paths.len(), MAX_UNIQUE_PATHS);
    assert_eq!(meta.field_sizes.len(), MAX_FIELD_SIZES);
}
