#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{Router, routing::get};
use reqwest::header::AUTHORIZATION;
use serde_json::Value;
use std::fs;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use vein_cli::daemon::{DaemonOptions, StartOutcome, start_daemon};

const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

fn frame_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(seq);
    out.extend_from_slice(payload);
    out
}

fn server_greeting(caps: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x0A);
    p.extend_from_slice(b"8.0.36-VeinTest\0");
    p.extend_from_slice(&1_u32.to_le_bytes());
    p.extend_from_slice(b"abcdefgh");
    p.push(0x00);
    p.extend_from_slice(&((caps & 0xffff) as u16).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&0x0002_u16.to_le_bytes());
    p.extend_from_slice(&(((caps >> 16) & 0xffff) as u16).to_le_bytes());
    p.push(21);
    p.extend_from_slice(&[0_u8; 10]);
    p.extend_from_slice(b"abcdefghijkl\0");
    frame_packet(0, &p)
}

fn client_handshake(caps: u32, password: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(16 * 1024 * 1024_u32).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0_u8; 23]);
    p.extend_from_slice(b"appuser\0");
    p.push(password.len() as u8);
    p.extend_from_slice(password.as_bytes());
    p.extend_from_slice(b"shop\0");
    frame_packet(1, &p)
}

fn ok_packet(seq: u8, header: u8, status_flags: u16) -> Vec<u8> {
    let mut p = vec![header, 0x00, 0x00];
    p.extend_from_slice(&status_flags.to_le_bytes());
    p.extend_from_slice(&0_u16.to_le_bytes());
    frame_packet(seq, &p)
}

fn col_def(seq: u8, name: &str) -> Vec<u8> {
    let mut p = vec![0x03];
    p.extend_from_slice(b"def\0\0\0");
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p.extend_from_slice(&[
        0x0C, 0x21, 0x00, 0x40, 0x00, 0x00, 0x00, 0xFD, 0x00, 0x00, 0x1F, 0x00, 0x00,
    ]);
    frame_packet(seq, &p)
}

fn text_row(seq: u8, val: &str) -> Vec<u8> {
    let mut p = vec![val.len() as u8];
    p.extend_from_slice(val.as_bytes());
    frame_packet(seq, &p)
}

async fn read_packet(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0_u8; 4];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await.ok()?;
    Some((hdr[3], body))
}

#[tokio::test]
async fn live_http_and_mysql_proxy_fires_sql_rules_and_redacts_sqlite() {
    // 1. Mock MySQL upstream server
    let mysql_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mysql_up_port = mysql_upstream.local_addr().unwrap().port();
    let (mysql_shut_tx, mut mysql_shut_rx) = watch::channel(false);
    let mysql_srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = mysql_upstream.accept() => {
                    let Ok((mut s, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let caps = CLIENT_PROTOCOL_41 | CLIENT_DEPRECATE_EOF;
                        if s.write_all(&server_greeting(caps)).await.is_err() {
                            return;
                        }
                        if read_packet(&mut s).await.is_none() {
                            return;
                        }
                        if s.write_all(&ok_packet(2, 0x00, 0x0002)).await.is_err() {
                            return;
                        }
                        while let Some((_seq, pkt)) = read_packet(&mut s).await {
                            if pkt.first() != Some(&0x03) {
                                break;
                            }
                            let _ = s.write_all(&frame_packet(1, &[0x01])).await;
                            let _ = s.write_all(&col_def(2, "note")).await;
                            let _ = s.write_all(&text_row(3, "cell_payload_secret_99")).await;
                            let _ = s.write_all(&ok_packet(4, 0xFE, 0x0002)).await;
                        }
                    });
                }
                _ = mysql_shut_rx.changed() => break,
            }
        }
    });

    // 2. Mock HTTP upstream driving 6 repeated unparameterized SELECT * queries through Vein MySQL proxy
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let mysql_port_cell = ArcCell::default();
    let handler_cell = mysql_port_cell.clone();

    let app = Router::new().route(
        "/api/orders",
        get(move || {
            let cell = handler_cell.clone();
            async move {
                let proxy_port = cell.get().expect("mysql proxy port must be initialized");
                let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
                let _greeting = read_packet(&mut stream).await.unwrap();
                let caps = CLIENT_PROTOCOL_41 | CLIENT_DEPRECATE_EOF;
                stream
                    .write_all(&client_handshake(caps, "mysql_pw_never_persist_42"))
                    .await
                    .unwrap();
                let _auth_ok = read_packet(&mut stream).await.unwrap();

                for i in 1..=6 {
                    let sql = format!(
                        "SELECT * FROM `order_items` WHERE `order_id` = {i} AND `note` = 'secret_order_note_{i}'"
                    );
                    let mut cmd = vec![0x03];
                    cmd.extend_from_slice(sql.as_bytes());
                    stream.write_all(&frame_packet(0, &cmd)).await.unwrap();
                    for _ in 0..4 {
                        let _ = read_packet(&mut stream).await.unwrap();
                    }
                }
                let _ = stream.write_all(&frame_packet(0, &[0x01])).await;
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

    // 3. Configure vein.yml and start Vein daemon with MySQL enabled
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    fs::write(
        ws.path().join("vein.yml"),
        format!(
            "upstream:\n  app: http://127.0.0.1:{app_port}\nrules:\n  strict: true\nmysql:\n  enabled: true\n  listen: 0\n  upstream: mysql://appuser:mysql_pw_never_persist_42@127.0.0.1:{mysql_up_port}/shop\n"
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

    let mysql_proxy_port = daemon.info.ports.mysql.expect("mysql proxy port assigned");
    mysql_port_cell.set(mysql_proxy_port);

    // 4. Send HTTP request with query param through Vein HTTP proxy -> drives 6 MySQL queries
    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "http://127.0.0.1:{}/api/orders?filter=recent",
            daemon.info.ports.http
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    daemon.settlement.flush().await.unwrap();

    let auth = format!("Bearer {}", daemon.info.token);
    let ui_base = format!("http://127.0.0.1:{}", daemon.info.ports.ui);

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
    let queries = detail_json["queries"].as_array().unwrap();
    assert_eq!(queries.len(), 6);
    assert_eq!(queries[0]["meta"]["db_dialect"].as_str(), Some("mysql"));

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
    for expected in ["n-plus-one", "select-star", "unparameterized-sql"] {
        assert!(
            rule_ids.contains(&expected),
            "expected rule `{expected}` in {rule_ids:?}"
        );
    }

    let db_path = ws.path().join(".vein").join("vein.db");
    daemon.shutdown().await;
    let _ = http_shut_tx.send(true);
    let _ = mysql_shut_tx.send(true);
    let _ = http_srv_task.await;
    let _ = mysql_srv_task.await;

    let db_bytes = fs::read(db_path).unwrap();
    for secret in [
        "mysql_pw_never_persist_42",
        "secret_order_note_",
        "cell_payload_secret_99",
    ] {
        assert!(
            !db_bytes
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "found redacted secret `{secret}` in SQLite database bytes!"
        );
    }
}

#[derive(Clone, Default)]
struct ArcCell {
    inner: Arc<Mutex<Option<u16>>>,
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
