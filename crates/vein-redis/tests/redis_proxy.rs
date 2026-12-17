#![allow(clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use vein_core::event::{
    ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, RedisEvent, SinkError,
};
use vein_redis::{DEFAULT_EVENT_CHANNEL_CAPACITY, RedisProxyConfig, spawn_redis_proxy};

#[derive(Default)]
struct RecordingSink {
    redis: Mutex<Vec<RedisEvent>>,
}

impl RecordingSink {
    fn events(&self) -> Vec<RedisEvent> {
        self.redis.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl EventSink for RecordingSink {
    async fn record_http(&self, _event: HttpEvent) -> Result<(), SinkError> {
        Ok(())
    }
    async fn record_query(&self, _event: QueryEvent) -> Result<(), SinkError> {
        Ok(())
    }
    async fn record_connection_state(&self, _event: ConnectionStateEvent) -> Result<(), SinkError> {
        Ok(())
    }
    async fn record_redis(&self, event: RedisEvent) -> Result<(), SinkError> {
        self.redis.lock().unwrap().push(event);
        Ok(())
    }
}

struct MockRedisServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockRedisServer {
    async fn start(
        handler: fn(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                tokio::spawn(handler(stream));
                            }
                            Err(_) => break,
                        }
                    }
                    _ = shutdown_rx.changed() => break,
                }
            }
        });
        Self {
            addr,
            shutdown_tx,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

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
async fn proxies_resp2_resp3_pipeline_large_blob_redaction_and_pubsub() {
    let upstream = MockRedisServer::start(|mut stream| {
        Box::pin(async move {
            use vein_redis::RespClientDecoder;
            let mut dec = RespClientDecoder::new();
            let mut buf = vec![0_u8; 64 * 1024];
            let mut conn_mode_pubsub = false;

            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if conn_mode_pubsub {
                    continue;
                }
                dec.feed(&buf[..n]);
                while let Ok(Some(cmd)) = dec.next_command() {
                    if cmd.command == "SUBSCRIBE" {
                        let _ = stream
                            .write_all(b"*3\r\n$9\r\nsubscribe\r\n$4\r\nch:1\r\n:1\r\n*3\r\n$7\r\nmessage\r\n$4\r\nch:1\r\n$5\r\nhello\r\n")
                            .await;
                        conn_mode_pubsub = true;
                        break;
                    }
                    let reply: Vec<u8> = match cmd.command.as_str() {
                        "AUTH" | "PING" | "SET" => b"+OK\r\n".to_vec(),
                        "HELLO" => b"%2\r\n$6\r\nserver\r\n$5\r\nredis\r\n$5\r\nproto\r\n:3\r\n".to_vec(),
                        "GET" => match cmd.key_redacted.as_deref() {
                            Some("miss:key") => b"$-1\r\n".to_vec(),
                            Some("big:blob") => {
                                let blob = vec![b'A'; 5 * 1024 * 1024];
                                let mut r = format!("${}\r\n", blob.len()).into_bytes();
                                r.extend_from_slice(&blob);
                                r.extend_from_slice(b"\r\n");
                                r
                            }
                            _ => b"$2\r\nok\r\n".to_vec(),
                        },
                        "KEYS" => b"*1\r\n$3\r\nk:1\r\n".to_vec(),
                        "SCAN" => b"*2\r\n$1\r\n0\r\n*0\r\n".to_vec(),
                        _ => b"_\r\n".to_vec(),
                    };
                    if stream.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            }
        })
    })
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = Arc::new(RecordingSink::default());
    let (shut_tx, shut_rx) = watch::channel(false);
    let proxy = spawn_redis_proxy(
        listener,
        RedisProxyConfig {
            upstream_redis: Some(format!("redis://127.0.0.1:{}", upstream.addr.port())),
            capture_id: Some("cap-red".to_owned()),
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
        },
        Arc::clone(&sink) as Arc<dyn EventSink>,
        shut_rx,
    )
    .await
    .unwrap();

    // Connection 1: AUTH + HELLO 3 + SET (no TTL & secret) + SET with EX + GET hit/miss + pipelined x10 GET + big 5MB blob + KEYS/SCAN
    {
        let mut client = TcpStream::connect(proxy.local_addr).await.unwrap();
        let mut batch = Vec::new();
        batch.extend_from_slice(&encode_resp_array(&["AUTH", "supersecretpassword"]));
        batch.extend_from_slice(&encode_resp_array(&["HELLO", "3"]));
        batch.extend_from_slice(&encode_resp_array(&[
            "SET",
            "secret:key",
            "TOP_SECRET_VALUE_999",
        ]));
        batch.extend_from_slice(&encode_resp_array(&["SET", "cache:1", "val", "EX", "60"]));
        batch.extend_from_slice(&encode_resp_array(&["GET", "miss:key"]));
        for i in 0..10 {
            batch.extend_from_slice(&encode_resp_array(&["GET", &format!("user:{i}")]));
        }
        batch.extend_from_slice(&encode_resp_array(&["GET", "big:blob"]));
        batch.extend_from_slice(&encode_resp_array(&["KEYS", "*"]));
        batch.extend_from_slice(&encode_resp_array(&["SCAN", "0", "COUNT", "50"]));
        client.write_all(&batch).await.unwrap();
        client.flush().await.unwrap();

        // Drain all responses using RespServerDecoder to confirm exact wire validity including 5MB blob.
        let mut sdec = vein_redis::RespServerDecoder::new();
        let mut resp_count = 0_usize;
        let mut rbuf = vec![0_u8; 64 * 1024];
        while resp_count < 18 {
            let n = client.read(&mut rbuf).await.unwrap();
            assert!(n > 0, "unexpected EOF after {resp_count} replies");
            sdec.feed(&rbuf[..n]);
            while sdec.next_response().unwrap().is_some() {
                resp_count += 1;
            }
        }
    }

    // Connection 2: PUBSUB streaming must not hang.
    {
        let mut sub = TcpStream::connect(proxy.local_addr).await.unwrap();
        sub.write_all(&encode_resp_array(&["SUBSCRIBE", "ch:1"]))
            .await
            .unwrap();
        sub.flush().await.unwrap();

        let mut buf = vec![0_u8; 1024];
        let n = sub.read(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("subscribe"));
    }

    let _ = shut_tx.send(true);
    let _ = proxy.task.await;
    upstream.stop().await;

    let events = sink.events();
    assert!(
        events.len() >= 19,
        "expected >= 19 events, got {}",
        events.len()
    );

    // Redact-on-Write checks
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(!serialized.contains("supersecretpassword"));
    assert!(!serialized.contains("TOP_SECRET_VALUE_999"));

    // Verify AUTH has no key stored
    let auth_ev = events.iter().find(|e| e.command == "AUTH").unwrap();
    assert_eq!(auth_ev.key_redacted, None);

    // Verify SET ttl flags
    let sets: Vec<&RedisEvent> = events.iter().filter(|e| e.command == "SET").collect();
    assert_eq!(sets.len(), 2);
    assert!(!sets[0].has_ttl);
    assert!(sets[1].has_ttl);

    // Verify miss tracking
    let miss = events
        .iter()
        .find(|e| e.command == "GET" && e.key_redacted.as_deref() == Some("miss:key"))
        .unwrap();
    assert_eq!(miss.is_hit, Some(false));

    // Verify pipelined 10 GET user:{i} normalized to user::id and recorded as hits
    let user_gets: Vec<&RedisEvent> = events
        .iter()
        .filter(|e| e.command == "GET" && e.key_pattern.as_deref() == Some("user::id"))
        .collect();
    assert_eq!(user_gets.len(), 10);
    assert!(user_gets.iter().all(|e| e.is_hit == Some(true)));

    // Verify 5MB blob recorded accurate payload_bytes
    let big = events
        .iter()
        .find(|e| e.command == "GET" && e.key_redacted.as_deref() == Some("big:blob"))
        .unwrap();
    assert!(big.payload_bytes >= 5 * 1024 * 1024);

    // Verify SCAN count flag
    let scan = events.iter().find(|e| e.command == "SCAN").unwrap();
    assert!(scan.has_count);
}
