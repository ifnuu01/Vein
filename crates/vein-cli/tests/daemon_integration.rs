//! End-to-end integration tests for TKT-VEIN-01 daemon, workspace isolation,
//! token authentication, stale PID replacement, CLI behavior, and disk-level
//! redaction guarantees.

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vein_cli::daemon::{
    DaemonInfo, DaemonOptions, DaemonPorts, DaemonStatusResponse, StartOutcome, start_daemon,
    stop_daemon,
};
use vein_core::event::{Attribution, EventSink, HttpEvent, IngestMeta, QueryEvent, TxState};
use vein_store::{PruningPolicy, SqliteStore, Store};

fn test_options(start_dir: &std::path::Path, global_dir: &std::path::Path) -> DaemonOptions {
    DaemonOptions {
        start_dir: start_dir.to_path_buf(),
        global_vein_dir: Some(global_dir.to_path_buf()),
        home_dir_override: Some(global_dir.to_path_buf()),
        http_port: None,
        pg_port: None,
        ui_port: None,
        insecure_upstream: false,
    }
}

#[tokio::test]
async fn two_concurrent_workspaces_get_different_ports_dbs_and_workspace_ids() {
    let ws_a = tempdir().unwrap();
    let ws_b = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    // Start both requesting the exact same preferred ports to force fallback.
    let mut opts_a = test_options(ws_a.path(), global_ca.path());
    opts_a.http_port = Some(0);
    opts_a.pg_port = Some(0);
    opts_a.ui_port = Some(0);

    let StartOutcome::Started { daemon: d_a, .. } = start_daemon(opts_a).await.unwrap() else {
        panic!("expected workspace A daemon to start");
    };

    // Request workspace A's exact allocated ports for workspace B so B must fall back.
    let mut opts_b = test_options(ws_b.path(), global_ca.path());
    opts_b.http_port = Some(d_a.info.ports.http);
    opts_b.pg_port = Some(d_a.info.ports.pg);
    opts_b.ui_port = Some(d_a.info.ports.ui);

    let StartOutcome::Started { daemon: d_b, .. } = start_daemon(opts_b).await.unwrap() else {
        panic!("expected workspace B daemon to start");
    };

    assert_ne!(d_a.info.workspace_id, d_b.info.workspace_id);
    assert_ne!(d_a.workspace.db_path(), d_b.workspace.db_path());
    assert_ne!(d_a.info.ports.http, d_b.info.ports.http);
    assert_ne!(d_a.info.ports.pg, d_b.info.ports.pg);
    assert_ne!(d_a.info.ports.ui, d_b.info.ports.ui);

    assert!(d_a.workspace.db_path().is_file());
    assert!(d_b.workspace.db_path().is_file());
    assert!(d_a.workspace.daemon_json_path().is_file());
    assert!(d_b.workspace.daemon_json_path().is_file());
    assert!(global_ca.path().join("ca.pem").is_file());
    assert!(global_ca.path().join("ca.key").is_file());

    let daemon_json_a = d_a.workspace.daemon_json_path();
    let daemon_json_b = d_b.workspace.daemon_json_path();

    d_a.shutdown().await;
    d_b.shutdown().await;

    assert!(!daemon_json_a.exists());
    assert!(!daemon_json_b.exists());
}

#[tokio::test]
async fn starting_twice_in_same_workspace_exits_zero_and_status_reports_live_daemon() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    fs::write(
        ws.path().join("vein.yml"),
        "upstream:\n  app: http://127.0.0.1:3000\n  postgres: postgres://user@localhost:5432/app\n  tls: auto\n",
    )
    .unwrap();

    let mut opts = test_options(ws.path(), global_ca.path());
    opts.http_port = Some(0);
    opts.pg_port = Some(0);
    opts.ui_port = Some(0);

    let StartOutcome::Started { daemon, .. } = start_daemon(opts.clone()).await.unwrap() else {
        panic!("expected first daemon start to succeed");
    };

    // In-process second start returns AlreadyRunning.
    let second = start_daemon(opts).await.unwrap();
    match second {
        StartOutcome::AlreadyRunning(existing) => {
            assert_eq!(existing.ports, daemon.info.ports);
            assert_eq!(existing.pid, daemon.info.pid);
        }
        StartOutcome::Started { daemon: extra, .. } => {
            extra.shutdown().await;
            panic!("expected AlreadyRunning on second start");
        }
    }

    // CLI binary `vein start` in the same workspace prints "already running on ports ..." and exits 0.
    let bin = env!("CARGO_BIN_EXE_vein");
    let start_out = Command::new(bin)
        .arg("start")
        .current_dir(ws.path())
        .output()
        .unwrap();
    assert!(
        start_out.status.success(),
        "expected exit 0 on second `vein start`"
    );
    let stdout = String::from_utf8_lossy(&start_out.stdout);
    assert!(
        stdout.contains("already running on ports"),
        "unexpected stdout: {stdout}"
    );

    // CLI binary `vein status` reports daemon state, ports, upstreams, rolling buffer, and SQL parse failures.
    let status_out = Command::new(bin)
        .arg("status")
        .current_dir(ws.path())
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_text.contains("daemon: running"));
    assert!(status_text.contains(&daemon.info.ports.http.to_string()));
    assert!(status_text.contains("http://127.0.0.1:3000"));
    assert!(status_text.contains("rolling_buffer:"));
    assert!(status_text.contains("sql_parse_failures:"));

    daemon.shutdown().await;
}

#[tokio::test]
async fn stale_daemon_json_with_dead_pid_is_replaced_with_notice() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    let vein_dir = ws.path().join(".vein");
    fs::create_dir_all(&vein_dir).unwrap();

    // Pick a dead PID guaranteed not to exist (max u32 - 1 is unused on Windows/Linux/macOS).
    let dead_pid = u32::MAX - 1;
    let stale = DaemonInfo {
        version: "0.1.0".to_owned(),
        pid: dead_pid,
        token: "old-token".to_owned(),
        workspace_id: "deadbeef12345678".to_owned(),
        ports: DaemonPorts {
            http: 14710,
            pg: 15433,
            ui: 14711,
            mysql: None,
            redis: None,
        },
        started_at: "2025-01-01T00:00:00Z".to_owned(),
    };
    fs::write(
        vein_dir.join("daemon.json"),
        serde_json::to_vec_pretty(&stale).unwrap(),
    )
    .unwrap();

    let mut opts = test_options(ws.path(), global_ca.path());
    opts.http_port = Some(0);
    opts.pg_port = Some(0);
    opts.ui_port = Some(0);

    let StartOutcome::Started {
        daemon,
        stale_notice,
    } = start_daemon(opts).await.unwrap()
    else {
        panic!("expected stale daemon.json to be replaced");
    };

    let notice = stale_notice.expect("expected stale notice");
    assert!(notice.contains("stale daemon.json"));
    assert_eq!(daemon.info.pid, std::process::id());

    daemon.shutdown().await;
}

#[tokio::test]
async fn http_api_enforces_token_auth_and_supports_stop_and_flush() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    let mut opts = test_options(ws.path(), global_ca.path());
    opts.http_port = Some(0);
    opts.pg_port = Some(0);
    opts.ui_port = Some(0);

    let StartOutcome::Started { daemon, .. } = start_daemon(opts).await.unwrap() else {
        panic!("expected daemon to start");
    };

    let ui_port = daemon.info.ports.ui;
    let token = daemon.info.token.clone();
    let ws_id = daemon.info.workspace_id.clone();
    let daemon_json = daemon.workspace.daemon_json_path();

    let client = reqwest::Client::new();
    let status_url = format!("http://127.0.0.1:{ui_port}/api/status");

    // 1. No token -> 401
    let resp = client.get(&status_url).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Wrong header token -> 401
    let resp = client
        .get(&status_url)
        .header(AUTHORIZATION, "Bearer wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Wrong query token -> 401
    let resp = client
        .get(format!("{status_url}?token=wrong-token"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid Bearer header -> 200
    let resp = client
        .get(&status_url)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let parsed: DaemonStatusResponse = resp.json().await.unwrap();
    assert_eq!(parsed.workspace_id, ws_id);

    // 5. Valid `?token=` -> 200 and sets per-workspace HttpOnly SameSite=Strict cookie
    let resp = client
        .get(format!("{status_url}?token={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(SET_COOKIE)
        .expect("expected Set-Cookie header")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains(&format!("vein_{ws_id}={token}")));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));

    // 6. Valid cookie auth -> 200
    let resp = client
        .get(&status_url)
        .header(COOKIE, format!("vein_{ws_id}={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 7. Explicit flush endpoint -> 200
    let resp = client
        .post(format!("http://127.0.0.1:{ui_port}/api/flush"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 8. `stop_daemon` triggers graceful shutdown and removes `daemon.json`.
    let daemon_task = tokio::spawn(async move {
        (*daemon).run_until_signal().await;
    });
    let stop_result = stop_daemon(ws.path()).await.unwrap();
    assert_eq!(
        stop_result,
        vein_cli::daemon::StopOutcome::Stopped(std::process::id())
    );
    daemon_task.await.unwrap();
    assert!(!daemon_json.exists());
}

#[tokio::test]
async fn planted_secrets_written_via_event_sink_never_appear_in_sqlite_files() {
    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();

    let mut opts = test_options(ws.path(), global_ca.path());
    opts.http_port = Some(0);
    opts.pg_port = Some(0);
    opts.ui_port = Some(0);

    let StartOutcome::Started { daemon, .. } = start_daemon(opts).await.unwrap() else {
        panic!("expected daemon to start");
    };

    let secrets = [
        "PLANTED_BEARER_TOKEN_112233",
        "PLANTED_COOKIE_VALUE_445566",
        "PLANTED_CUSTOM_SECRET_778899",
        "PLANTED_QUERY_TOKEN_aabbcc",
        "PLANTED_PASSWORD_ddeeff",
        "sk_live_PLANTEDSTRIPE998877",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-1234567890-PLANTEDSLACK",
        "ghp_PlantedGithubToken1234567890",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwbGFudGVkIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "PLANTED_TRUNCATED_SECRET_zz99",
        "PLANTED_SQL_BIND_PARAM_qwerty",
    ];

    let http_event = HttpEvent {
        id: "req-planted".to_owned(),
        capture_id: None,
        method: "POST".to_owned(),
        path: "/api/secrets".to_owned(),
        normalized_route: "/api/secrets".to_owned(),
        query_string: Some(format!("token={}&page=1", secrets[3])),
        status: 200,
        start_ts_ms: 1_000,
        end_ts_ms: 1_040,
        duration_ms: 40,
        request_headers: vec![
            ("authorization".to_owned(), format!("Bearer {}", secrets[0])),
            ("COOKIE".to_owned(), format!("sid={}", secrets[1])),
            ("X-My-Secret".to_owned(), secrets[2].to_owned()),
        ],
        response_headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        request_body: Some(
            serde_json::json!({
                "password": secrets[4],
                "stripe": secrets[5],
                "aws": secrets[6],
                "slack": secrets[7],
                "gh": secrets[8],
                "jwt": secrets[9]
            })
            .to_string(),
        ),
        response_body: Some(format!(r#"{{"token":"{}","partial":"#, secrets[10])),
        request_meta: IngestMeta::default(),
        response_meta: IngestMeta::default(),
        traceparent: None,
    };

    let query_event = QueryEvent {
        id: "qry-planted".to_owned(),
        capture_id: None,
        connection_id: "conn-1".to_owned(),
        request_id: Some("req-planted".to_owned()),
        attribution: Attribution::Exact,
        sql_normalized: "INSERT INTO secrets (val) VALUES ($1)".to_owned(),
        sql_fingerprint: "fp-insert-secrets".to_owned(),
        param_count: 1,
        param_types: Some(vec![25]),
        params_redacted: vec![secrets[11].to_owned()],
        command_tag: Some("INSERT 0 1".to_owned()),
        rows_affected: Some(1),
        tx_state: TxState::Idle,
        error_message: Some(format!("leak check: {}", secrets[6])),
        parse_failed: false,
        start_ts_ms: 1_010,
        end_ts_ms: 1_020,
        duration_ms: 10,
        traceparent: None,
        meta: IngestMeta::default(),
    };

    daemon.sink.record_http(http_event).await.unwrap();
    daemon.sink.record_query(query_event).await.unwrap();

    // Flush WAL into the primary SQLite database file and shut down cleanly.
    let db_path = daemon.workspace.db_path();
    let _ = daemon
        .store
        .prune(2_000, &PruningPolicy::default())
        .unwrap();
    daemon.shutdown().await;

    // Grep raw bytes of `.vein/vein.db` (and any sidecar WAL/SHM files) for every planted secret.
    for path in [
        db_path.clone(),
        db_path.with_extension("db-wal"),
        db_path.with_extension("db-shm"),
    ] {
        if !path.is_file() {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        for secret in secrets {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "planted secret `{secret}` leaked into `{}`!",
                path.display()
            );
        }
    }

    // Confirm the stored event kept its header keys and populated RedactionReport.
    let reopened = SqliteStore::open(&db_path).unwrap();
    let stored = reopened.get_request("req-planted").unwrap().unwrap();
    assert_eq!(
        stored.request_headers[0],
        ("authorization".to_owned(), "[REDACTED]".to_owned())
    );
    assert!(!stored.request_meta.redaction_report.is_empty());
    assert!(!stored.response_meta.redaction_report.is_empty());
}

fn pg_frame_tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = i32::try_from(4 + body.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_frame_startup() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608_u32.to_be_bytes());
    body.extend_from_slice(b"user\0app\0database\0db\0\0");
    let len = i32::try_from(4 + body.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

#[tokio::test]
async fn daemon_pg_proxy_records_queries_and_parse_failures_in_status() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr: SocketAddr = mock_listener.local_addr().unwrap();

    let mock_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = mock_listener.accept().await else {
            return;
        };
        // Expect SSLRequest -> 'N', then StartupMessage
        let mut ssl_pkt = [0_u8; 8];
        stream.read_exact(&mut ssl_pkt).await.unwrap();
        stream.write_all(b"N").await.unwrap();

        let mut len_buf = [0_u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = usize::try_from(i32::from_be_bytes(len_buf)).unwrap();
        let mut startup_rest = vec![0_u8; len - 4];
        stream.read_exact(&mut startup_rest).await.unwrap();

        let mut greeting = Vec::new();
        greeting.extend_from_slice(&pg_frame_tagged(b'R', &0_i32.to_be_bytes()));
        greeting.extend_from_slice(&pg_frame_tagged(b'Z', b"I"));
        stream.write_all(&greeting).await.unwrap();

        for _ in 0..2 {
            let mut hdr = [0_u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let qlen =
                usize::try_from(i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap();
            let mut body = vec![0_u8; qlen - 4];
            stream.read_exact(&mut body).await.unwrap();

            let mut resp = Vec::new();
            resp.extend_from_slice(&pg_frame_tagged(b'C', b"SELECT 1\0"));
            resp.extend_from_slice(&pg_frame_tagged(b'Z', b"I"));
            stream.write_all(&resp).await.unwrap();
        }
    });

    let ws = tempdir().unwrap();
    let global_ca = tempdir().unwrap();
    fs::write(
        ws.path().join("vein.yml"),
        format!(
            "upstream:\n  postgres: postgres://app@{}/db\n  tls: auto\n",
            mock_addr
        ),
    )
    .unwrap();

    let mut opts = test_options(ws.path(), global_ca.path());
    opts.http_port = Some(0);
    opts.pg_port = Some(0);
    opts.ui_port = Some(0);

    let StartOutcome::Started { daemon, .. } = start_daemon(opts).await.unwrap() else {
        panic!("expected daemon to start");
    };

    let mut client = TcpStream::connect(("127.0.0.1", daemon.info.ports.pg))
        .await
        .unwrap();
    // Send SSLRequest -> expect 'N'
    let mut ssl_req = Vec::new();
    ssl_req.extend_from_slice(&8_i32.to_be_bytes());
    ssl_req.extend_from_slice(&80_877_103_u32.to_be_bytes());
    client.write_all(&ssl_req).await.unwrap();
    let mut ssl_reply = [0_u8; 1];
    client.read_exact(&mut ssl_reply).await.unwrap();
    assert_eq!(ssl_reply[0], b'N');

    client.write_all(&pg_frame_startup()).await.unwrap();
    // Read AuthOk + ReadyForQuery
    let mut scratch = [0_u8; 64];
    let _ = client.read(&mut scratch).await.unwrap();

    // 1. Valid SQL query
    client
        .write_all(&pg_frame_tagged(b'Q', b"SELECT 1\0"))
        .await
        .unwrap();
    let _ = client.read(&mut scratch).await.unwrap();

    // 2. Unparseable SQL query (increments SqlAnalyzer parse_failure_count)
    client
        .write_all(&pg_frame_tagged(b'Q', b"SELECT FROM WHERE ???\0"))
        .await
        .unwrap();
    let _ = client.read(&mut scratch).await.unwrap();
    drop(client);

    // Wait briefly for DaemonEventSink to persist into SQLite.
    for _ in 0..40 {
        if daemon.store.stats().unwrap().query_count >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let resp = reqwest::Client::new()
        .get(format!(
            "http://127.0.0.1:{}/api/status",
            daemon.info.ports.ui
        ))
        .header(AUTHORIZATION, format!("Bearer {}", daemon.info.token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let status: DaemonStatusResponse = resp.json().await.unwrap();
    assert!(
        status.sql_parse_failure_count >= 1,
        "expected parse failure count >= 1, got {}",
        status.sql_parse_failure_count
    );

    // Verify CLI `--insecure-upstream` flag is exposed on `vein start --help`.
    let bin = env!("CARGO_BIN_EXE_vein");
    let help = Command::new(bin)
        .args(["start", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--insecure-upstream"));

    daemon.shutdown().await;
    mock_task.await.unwrap();
}
