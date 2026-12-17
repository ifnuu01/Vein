#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use vein_core::event::{
    ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, RedisEvent, SinkError, TxState,
};
use vein_core::sql::SqlAnalyzer;
use vein_mysql::handshake::{CLIENT_DEPRECATE_EOF, CLIENT_PROTOCOL_41, SERVER_STATUS_IN_TRANS};
use vein_mysql::packet::MAX_PACKET_PAYLOAD;
use vein_mysql::{MysqlProxyConfig, MysqlSession, spawn_mysql_proxy};

#[derive(Default)]
struct RecordingSink {
    queries: Mutex<Vec<QueryEvent>>,
    states: Mutex<Vec<ConnectionStateEvent>>,
}

#[async_trait]
impl EventSink for RecordingSink {
    async fn record_http(&self, _event: HttpEvent) -> Result<(), SinkError> {
        Ok(())
    }

    async fn record_query(&self, event: QueryEvent) -> Result<(), SinkError> {
        self.queries.lock().unwrap().push(event);
        Ok(())
    }

    async fn record_connection_state(&self, event: ConnectionStateEvent) -> Result<(), SinkError> {
        self.states.lock().unwrap().push(event);
        Ok(())
    }

    async fn record_redis(&self, _event: RedisEvent) -> Result<(), SinkError> {
        Ok(())
    }
}

fn frame_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= MAX_PACKET_PAYLOAD);
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(seq);
    out.extend_from_slice(payload);
    out
}

fn build_server_greeting(caps: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x0A); // protocol v10
    p.extend_from_slice(b"8.0.36-VeinMock\0");
    p.extend_from_slice(&42_u32.to_le_bytes()); // conn id
    p.extend_from_slice(b"12345678"); // scramble 1
    p.push(0x00); // filler
    let cap_low = (caps & 0xffff) as u16;
    let cap_high = ((caps >> 16) & 0xffff) as u16;
    p.extend_from_slice(&cap_low.to_le_bytes());
    p.push(45); // utf8mb4
    p.extend_from_slice(&0x0002_u16.to_le_bytes()); // autocommit status
    p.extend_from_slice(&cap_high.to_le_bytes());
    p.push(21);
    p.extend_from_slice(&[0_u8; 10]);
    p.extend_from_slice(b"123456789012\0");
    frame_packet(0, &p)
}

fn build_client_handshake(caps: u32, secret_pw: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(16 * 1024 * 1024_u32).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0_u8; 23]);
    p.extend_from_slice(b"root\0");
    p.push(secret_pw.len() as u8);
    p.extend_from_slice(secret_pw.as_bytes());
    p.extend_from_slice(b"app\0");
    frame_packet(1, &p)
}

fn build_ok(seq: u8, header: u8, affected_rows: u8, status_flags: u16) -> Vec<u8> {
    let mut p = vec![header, affected_rows, 0x00];
    p.extend_from_slice(&status_flags.to_le_bytes());
    p.extend_from_slice(&0_u16.to_le_bytes()); // warnings
    frame_packet(seq, &p)
}

fn build_eof(seq: u8, status_flags: u16) -> Vec<u8> {
    let mut p = vec![0xFE, 0x00, 0x00];
    p.extend_from_slice(&status_flags.to_le_bytes());
    frame_packet(seq, &p)
}

fn build_col_def(seq: u8, name: &str) -> Vec<u8> {
    let mut p = vec![0x03];
    p.extend_from_slice(b"def");
    p.push(0x00);
    p.push(0x00);
    p.push(0x00);
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p.extend_from_slice(&[
        0x0C, 0x21, 0x00, 0x40, 0x00, 0x00, 0x00, 0xFD, 0x00, 0x00, 0x1F, 0x00, 0x00,
    ]);
    frame_packet(seq, &p)
}

fn build_text_row(seq: u8, col1: &str, col2: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(col1.len() as u8);
    p.extend_from_slice(col1.as_bytes());
    p.push(col2.len() as u8);
    p.extend_from_slice(col2.as_bytes());
    frame_packet(seq, &p)
}

async fn read_one_packet(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0_u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await.unwrap();
    (hdr[3], body)
}

async fn wait_for_queries(sink: &RecordingSink, expected: usize) -> Vec<QueryEvent> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let len = sink.queries.lock().unwrap().len();
        if len >= expected {
            return sink.queries.lock().unwrap().clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {expected} queries (got {len})"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test]
async fn proxies_com_query_deprecate_eof_off_and_redacts_secrets_and_cells() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr: SocketAddr = upstream_listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut srv, _) = upstream_listener.accept().await.unwrap();
        let caps = CLIENT_PROTOCOL_41; // deprecate_eof OFF
        srv.write_all(&build_server_greeting(caps)).await.unwrap();
        let (_seq, _hs) = read_one_packet(&mut srv).await;
        srv.write_all(&build_ok(2, 0x00, 0, 0x0002)).await.unwrap();

        let (_seq, cmd) = read_one_packet(&mut srv).await;
        assert_eq!(cmd[0], 0x03);
        srv.write_all(&frame_packet(1, &[0x02])).await.unwrap(); // 2 columns
        srv.write_all(&build_col_def(2, "id")).await.unwrap();
        srv.write_all(&build_col_def(3, "email")).await.unwrap();
        srv.write_all(&build_eof(4, 0x0002)).await.unwrap();
        srv.write_all(&build_text_row(5, "1", "cell_secret_row_value_1"))
            .await
            .unwrap();
        srv.write_all(&build_text_row(6, "2", "cell_secret_row_value_2"))
            .await
            .unwrap();
        srv.write_all(&build_text_row(7, "3", "cell_secret_row_value_3"))
            .await
            .unwrap();
        srv.write_all(&build_eof(8, 0x0002)).await.unwrap();

        let (_seq, ping) = read_one_packet(&mut srv).await;
        assert_eq!(ping, vec![0x0E]);
        srv.write_all(&build_ok(1, 0x00, 0, 0x0002)).await.unwrap();
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = spawn_mysql_proxy(
        proxy_listener,
        MysqlProxyConfig {
            upstream_mysql: Some(format!("mysql://{upstream_addr}/app")),
            capture_id: Some("cap-mysql-1".to_owned()),
            event_channel_capacity: 64,
        },
        sink_dyn,
        shutdown_rx,
    )
    .await
    .unwrap();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    let _greeting = read_one_packet(&mut client).await;
    client
        .write_all(&build_client_handshake(
            CLIENT_PROTOCOL_41,
            "super_secret_mysql_pw_999",
        ))
        .await
        .unwrap();
    let (_seq, auth_ok) = read_one_packet(&mut client).await;
    assert_eq!(auth_ok[0], 0x00);

    let mut q = vec![0x03];
    q.extend_from_slice(br"SELECT `id`, `email` FROM `users` WHERE `email` = 'alice@secret.test'");
    client.write_all(&frame_packet(0, &q)).await.unwrap();

    let (_seq, col_count) = read_one_packet(&mut client).await;
    assert_eq!(col_count, vec![0x02]);
    for _ in 0..7 {
        let _ = read_one_packet(&mut client).await;
    }

    // COM_PING must produce 0 QueryEvents.
    client.write_all(&frame_packet(0, &[0x0E])).await.unwrap();
    let (_seq, ping_ok) = read_one_packet(&mut client).await;
    assert_eq!(ping_ok[0], 0x00);

    let queries = wait_for_queries(&sink, 1).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(sink.queries.lock().unwrap().len(), 1);

    let ev = &queries[0];
    assert_eq!(ev.rows_affected, Some(3));
    assert_eq!(ev.command_tag.as_deref(), Some("SELECT 3"));
    assert_eq!(ev.meta.db_dialect.as_deref(), Some("mysql"));
    assert!(!ev.parse_failed);
    assert_eq!(
        ev.meta.sql_facts.as_ref().unwrap().tables,
        vec!["users".to_owned()]
    );

    let serialized = serde_json::to_string(ev).unwrap();
    assert!(!serialized.contains("super_secret_mysql_pw_999"));
    assert!(!serialized.contains("alice@secret.test"));
    assert!(!serialized.contains("cell_secret_row_value"));

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    server_task.await.unwrap();
}

#[tokio::test]
async fn supports_deprecate_eof_tx_state_prepared_stmts_and_err_packets() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr: SocketAddr = upstream_listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut srv, _) = upstream_listener.accept().await.unwrap();
        let caps = CLIENT_PROTOCOL_41 | CLIENT_DEPRECATE_EOF;
        srv.write_all(&build_server_greeting(caps)).await.unwrap();
        let _ = read_one_packet(&mut srv).await;
        srv.write_all(&build_ok(2, 0x00, 0, 0x0002)).await.unwrap();

        // 1) COM_STMT_PREPARE with 1 param and 1 col, deprecate_eof ON (no EOF packets).
        let (_seq, prep) = read_one_packet(&mut srv).await;
        assert_eq!(prep[0], 0x16);
        let mut prep_ok = vec![0x00];
        prep_ok.extend_from_slice(&42_u32.to_le_bytes()); // stmt_id = 42
        prep_ok.extend_from_slice(&1_u16.to_le_bytes()); // num_columns = 1
        prep_ok.extend_from_slice(&1_u16.to_le_bytes()); // num_params = 1
        prep_ok.push(0x00);
        prep_ok.extend_from_slice(&0_u16.to_le_bytes());
        srv.write_all(&frame_packet(1, &prep_ok)).await.unwrap();
        srv.write_all(&build_col_def(2, "?")).await.unwrap();
        srv.write_all(&build_col_def(3, "id")).await.unwrap();

        // 2) COM_STMT_EXECUTE returns 4 rows + 0xFE OK terminator with IN_TRANS bit.
        let (_seq, exec1) = read_one_packet(&mut srv).await;
        assert_eq!(exec1[0], 0x17);
        srv.write_all(&frame_packet(1, &[0x01])).await.unwrap(); // 1 column
        srv.write_all(&build_col_def(2, "id")).await.unwrap();
        for seq in 3..=6_u8 {
            srv.write_all(&frame_packet(seq, &[0x00, 0x00, 1, 0, 0, 0]))
                .await
                .unwrap();
        }
        srv.write_all(&build_ok(7, 0xFE, 0, SERVER_STATUS_IN_TRANS))
            .await
            .unwrap();

        // 3) COM_STMT_CLOSE (no server response).
        let (_seq, close_pkt) = read_one_packet(&mut srv).await;
        assert_eq!(close_pkt[0], 0x19);

        // 4) COM_QUERY returning ERR packet.
        let (_seq, bad_q) = read_one_packet(&mut srv).await;
        assert_eq!(bad_q[0], 0x03);
        let mut err_pkt = vec![0xFF];
        err_pkt.extend_from_slice(&1064_u16.to_le_bytes());
        err_pkt.extend_from_slice(b"#42000You have an error in your SQL syntax");
        srv.write_all(&frame_packet(1, &err_pkt)).await.unwrap();
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = spawn_mysql_proxy(
        proxy_listener,
        MysqlProxyConfig {
            upstream_mysql: Some(format!("mariadb://{upstream_addr}/app")),
            capture_id: None,
            event_channel_capacity: 64,
        },
        sink_dyn,
        shutdown_rx,
    )
    .await
    .unwrap();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    let _ = read_one_packet(&mut client).await;
    client
        .write_all(&build_client_handshake(
            CLIENT_PROTOCOL_41 | CLIENT_DEPRECATE_EOF,
            "pw",
        ))
        .await
        .unwrap();
    let _ = read_one_packet(&mut client).await;

    // Prepare
    let mut prep = vec![0x16];
    prep.extend_from_slice(b"SELECT id FROM orders WHERE user_id = ?");
    client.write_all(&frame_packet(0, &prep)).await.unwrap();
    for _ in 0..3 {
        let _ = read_one_packet(&mut client).await;
    }

    // Execute stmt_id=42 with binary secret bytes that must never be stored
    let mut exec = vec![0x17];
    exec.extend_from_slice(&42_u32.to_le_bytes());
    exec.push(0x00);
    exec.extend_from_slice(&1_u32.to_le_bytes());
    exec.extend_from_slice(b"bin_param_secret");
    client.write_all(&frame_packet(0, &exec)).await.unwrap();
    for _ in 0..7 {
        let _ = read_one_packet(&mut client).await;
    }

    // Close stmt_id=42
    let mut close = vec![0x19];
    close.extend_from_slice(&42_u32.to_le_bytes());
    client.write_all(&frame_packet(0, &close)).await.unwrap();

    // Query with ERR
    let mut bad_q = vec![0x03];
    bad_q.extend_from_slice(b"SELEC broken");
    client.write_all(&frame_packet(0, &bad_q)).await.unwrap();
    let _ = read_one_packet(&mut client).await;

    let queries = wait_for_queries(&sink, 2).await;
    assert_eq!(queries[0].rows_affected, Some(4));
    assert_eq!(queries[0].param_count, 1);
    assert_eq!(queries[0].params_redacted, vec!["$?".to_owned()]);
    assert_eq!(queries[0].tx_state, TxState::InTransaction);
    assert!(
        queries[0]
            .sql_normalized
            .contains("select id from orders where user_id = ?")
    );
    assert!(
        !serde_json::to_string(&queries[0])
            .unwrap()
            .contains("bin_param_secret")
    );

    assert_eq!(queries[1].rows_affected, None);
    assert!(
        queries[1]
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("1064") && m.contains("42000"))
    );
    assert!(
        !sink.states.lock().unwrap().is_empty(),
        "expected ConnectionStateEvent on IN_TRANS transition"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.task).await;
    server_task.await.unwrap();
}

#[test]
fn multi_packet_16mb_row_counts_as_single_row_in_bounded_memory() {
    let analyzer = Arc::new(SqlAnalyzer::new());
    let mut session = MysqlSession::new("mysql-large-row", None, analyzer);

    let caps = CLIENT_PROTOCOL_41 | CLIENT_DEPRECATE_EOF;
    session.on_server_bytes(&build_server_greeting(caps), 10);
    session.on_client_bytes(&build_client_handshake(caps, "pw"), 11);
    session.on_server_bytes(&build_ok(2, 0x00, 0, 0x0002), 12);

    let mut q = vec![0x03];
    q.extend_from_slice(b"SELECT blob_col FROM artifacts WHERE id = 1");
    session.on_client_bytes(&frame_packet(0, &q), 20);

    session.on_server_bytes(&frame_packet(1, &[0x01]), 21);
    session.on_server_bytes(&build_col_def(2, "blob_col"), 22);

    // Feed a 0xFFFFFF segment followed by a 10-byte continuation segment in streaming chunks (O(1) RAM).
    let hdr_full = [0xff, 0xff, 0xff, 3_u8];
    session.on_server_bytes(&hdr_full[..2], 23); // split header across reads
    session.on_server_bytes(&hdr_full[2..], 24);

    let zeros = vec![b'x'; 64 * 1024];
    let mut remaining = MAX_PACKET_PAYLOAD;
    while remaining > 0 {
        let take = remaining.min(zeros.len());
        session.on_server_bytes(&zeros[..take], 25);
        remaining -= take;
    }

    // Continuation segment completes the single row.
    session.on_server_bytes(&frame_packet(4, b"tail_bytes"), 26);
    let evs = session.on_server_bytes(&build_ok(5, 0xFE, 0, 0x0002), 27);

    assert_eq!(evs.queries.len(), 1);
    assert_eq!(
        evs.queries[0].rows_affected,
        Some(1),
        "multi-packet 16MB+ row must count as 1 row, not 2"
    );
}
