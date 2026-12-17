#![allow(clippy::unwrap_used, clippy::expect_used)]

use reqwest::StatusCode;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::TcpListener;
use vein_cli::demo::{DemoOptions, start_demo};

#[tokio::test]
async fn demo_sandbox_seeds_before_after_captures_findings_diff_and_cleans_up_tempdir() {
    let demo = start_demo(DemoOptions {
        no_open: true,
        port: Some(0),
    })
    .await
    .expect("start_demo must succeed");

    let temp_path = demo.temp_dir.path().to_path_buf();
    assert!(temp_path.exists());

    let base = format!("http://127.0.0.1:{}", demo.daemon.info.ports.ui);
    let auth = format!("Bearer {}", demo.daemon.info.token);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build http client");

    // Root UI renders cleanly with token query/header.
    let home = client
        .get(format!("{base}/"))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /");
    assert_eq!(home.status(), StatusCode::OK);
    let html = home.text().await.expect("html text");
    assert!(html.contains("<!doctype html") || html.contains("<!DOCTYPE html"));

    // Captures list contains both seeded captures (`before-buggy` and `after-fixed`).
    let caps: Value = client
        .get(format!("{base}/api/captures"))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /api/captures")
        .json()
        .await
        .expect("captures json");
    let cap_arr = caps.as_array().expect("captures must be an array");
    assert!(cap_arr.iter().any(|c| c["id"] == demo.before_capture_id));
    assert!(cap_arr.iter().any(|c| c["id"] == demo.after_capture_id));

    // Before capture findings must include all 4 showcase anti-patterns.
    let before_findings: Value = client
        .get(format!(
            "{base}/api/findings?capture_id={}",
            demo.before_capture_id
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /api/findings before")
        .json()
        .await
        .expect("findings json");
    let bf_arr = before_findings.as_array().expect("findings must be array");
    for expected_rule in [
        "n-plus-one",
        "unparameterized-sql",
        "leading-wildcard-like",
        "client-field-leak",
    ] {
        assert!(
            bf_arr.iter().any(|f| f["rule_id"] == expected_rule),
            "before capture missing `{expected_rule}`, got: {bf_arr:?}"
        );
    }

    // After capture should resolve those issues cleanly.
    let after_findings: Value = client
        .get(format!(
            "{base}/api/findings?capture_id={}",
            demo.after_capture_id
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /api/findings after")
        .json()
        .await
        .expect("after findings json");
    let af_arr = after_findings
        .as_array()
        .expect("after findings must be array");
    assert!(
        af_arr.len() < bf_arr.len(),
        "expected fewer findings in after capture ({}) vs before ({})",
        af_arr.len(),
        bf_arr.len()
    );

    // Compare endpoint shows resolved delta.
    let diff: Value = client
        .get(format!(
            "{base}/api/compare?before={}&after={}",
            demo.before_capture_id, demo.after_capture_id
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /api/compare")
        .json()
        .await
        .expect("compare json");
    assert!(
        !diff["findings_resolved"]
            .as_array()
            .expect("findings_resolved array")
            .is_empty(),
        "compare response missing resolved entries: {diff:?}"
    );

    // FE origins are present for `before` capture.
    let origins: Value = client
        .get(format!(
            "{base}/api/fe-origins?capture_id={}",
            demo.before_capture_id
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .expect("GET /api/fe-origins")
        .json()
        .await
        .expect("fe-origins json");
    assert!(!origins.as_array().expect("origins array").is_empty());

    // Shutdown + drop TempDir removes temp workspace completely.
    demo.daemon.shutdown().await;
    drop(demo.temp_dir);
    assert!(!temp_path.exists(), "temp demo dir should be cleaned up");
}

#[tokio::test]
async fn demo_fails_cleanly_when_explicit_port_is_occupied() {
    let occupied = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind occupied listener");
    let occupied_port = occupied.local_addr().expect("local addr").port();

    let res = start_demo(DemoOptions {
        no_open: true,
        port: Some(occupied_port),
    })
    .await;
    assert!(res.is_err(), "explicit occupied port must return error");
}
