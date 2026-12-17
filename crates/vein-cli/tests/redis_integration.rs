#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{Router, routing::get};
use reqwest::header::AUTHORIZATION;
use serde_json::Value;
use std::fs;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use vein_cli::daemon::{DaemonOptions, StartOutcome, start_daemon};

fn encode_resp_array(parts: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", parts.len()).into_bytes();
    for p in parts {
        out.extend_from_slice(format!("${}\r\n", p.len()).as_bytes());
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[tokio::test]
async fn live_http_and_redis_proxy_triggers_redis_rules_and_exposes_ui_detail() {
    // 1. Mock upstream Redis server
    let redis_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_up_port = redis_upstream.local_addr().unwrap().port();
    let (redis_shut_tx, mut redis_shut_rx) = watch::channel(false);
    let redis_srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = redis_upstream.accept() => {
                    let Ok((mut s, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let mut dec = vein_redis::RespClientDecoder::new();
                        let mut buf = vec![0_u8; 8192];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            dec.feed(&buf[..n]);
                            while let Ok(Some(cmd)) = dec.next_command() {
                                let reply: &[u8] = match cmd.command.as_str() {
                                    "SET" => b"+OK\r\n",
                                    "GET" => b"$2\r\nok\r\n",
                                    "KEYS" => b"*0\r\n",
                                    _ => b"+OK\r\n",
                                };
                                if s.write_all(reply).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
                _ = redis_shut_rx.changed() => break,
            }
        }
    });

    // 2. Mock upstream HTTP app server
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let redis_port_cell = ArcCell::default();
    let handler_cell = redis_port_cell.clone();

    let app = Router::new().route(
        "/api/cache-demo",
        get(move || {
            let cell = handler_cell.clone();
            async move {
                let proxy_port = cell.get().expect("redis proxy port must be initialized");
                let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
                let mut batch = Vec::new();
                for i in 0..6 {
                    batch.extend_from_slice(&encode_resp_array(&["GET", &format!("user:{i}")]));
                }
                batch.extend_from_slice(&encode_resp_array(&["SET", "cache:k", "secret_val"]));
                batch.extend_from_slice(&encode_resp_array(&["KEYS", "*"]));
                stream.write_all(&batch).await.unwrap();
                stream.flush().await.unwrap();

                let mut sdec = vein_redis::RespServerDecoder::new();
                let mut rbuf = vec![0_u8; 4096];
                let mut seen = 0_usize;
                while seen < 8 {
                    let n = stream.read(&mut rbuf).await.unwrap();
                    assert!(n > 0);
                    sdec.feed(&rbuf[..n]);
                    while sdec.next_response().unwrap().is_some() {
                        seen += 1;
                    }
                }
                axum::Json(serde_json::json!({ "ok": true }))
            }
        }),
    );
    let (http_shut_tx, mut http_shut_rx) = watch::channel(false);
    let http_srv_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, app)
            .with_graceful_shutdown(async move {
                let _ = http_shut_rx.changed().await;
            })
            .await;
    });

    // 3. Configure vein.yml and start Vein daemon with Redis enabled
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    fs::write(
        ws.path().join("vein.yml"),
        format!(
            "upstream:\n  app: http://127.0.0.1:{app_port}\nredis:\n  enabled: true\n  listen: 0\n  upstream: redis://127.0.0.1:{redis_up_port}\n"
        ),
    )
    .unwrap();

    let StartOutcome::Started { daemon, .. } = start_daemon(DaemonOptions {
        start_dir: ws.path().to_path_buf(),
        global_vein_dir: Some(global_ca.path().to_path_buf()),
        home_dir_override: Some(global_ca.path().to_path_buf()),
        http_port: Some(0),
        pg_port: Some(0),
        ui_port: Some(0),
        insecure_upstream: false,
    })
    .await
    .unwrap() else {
        panic!("expected daemon start");
    };

    let redis_proxy_port = daemon.info.ports.redis.expect("redis proxy port assigned");
    redis_port_cell.set(redis_proxy_port);

    // 4. Hit HTTP proxy route -> triggers 8 Redis commands through Vein Redis proxy
    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://127.0.0.1:{}/api/cache-demo",
            daemon.info.ports.http
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Allow proxy event task to flush into SQLite before explicit settlement flush
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    daemon.settlement.flush().await.unwrap();

    let auth = format!("Bearer {}", daemon.info.token);
    let ui_base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);

    // Verify GET /api/requests/:id returns correlated redis_events
    let reqs_json: Value = client
        .get(format!("{ui_base}/api/requests"))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let req_id = reqs_json["items"][0]["id"].as_str().unwrap().to_owned();

    let detail_json: Value = client
        .get(format!("{ui_base}/api/requests/{req_id}"))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let redis_events = detail_json["redis_events"].as_array().unwrap();
    assert_eq!(redis_events.len(), 8);
    assert!(!detail_json.to_string().contains("secret_val"));

    // Verify findings contain all 3 triggered Redis rules
    let findings_json: Value = client
        .get(format!("{ui_base}/api/findings"))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rule_ids: Vec<&str> = findings_json
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule_id"].as_str())
        .collect();
    assert!(
        rule_ids.contains(&"redis-n-plus-one"),
        "missing n+1: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"redis-missing-ttl"),
        "missing ttl: {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"redis-keys-scan-blocking"),
        "missing keys/scan: {rule_ids:?}"
    );

    daemon.shutdown().await;
    let _ = http_shut_tx.send(true);
    let _ = redis_shut_tx.send(true);
    let _ = http_srv_task.await;
    let _ = redis_srv_task.await;
}

#[derive(Clone, Default)]
struct ArcCell {
    inner: std::sync::Arc<std::sync::Mutex<Option<u16>>>,
}

impl ArcCell {
    fn set(&self, val: u16) {
        if let Ok(mut g) = self.inner.lock() {
            *g = Some(val);
        }
    }
    fn get(&self) -> Option<u16> {
        self.inner.lock().ok().and_then(|g| *g)
    }
}
