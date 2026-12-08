//! End-to-end integration tests for `vein-http` against local test HTTP/WebSocket/SSE servers.

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::Path;
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use vein_core::event::{ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, SinkError};
use vein_http::{
    HttpProxyHandle, PROXY_ERROR_HEADER, ProxyConfig, UPSTREAM_UNREACHABLE_CODE, spawn_proxy,
};

#[derive(Default)]
struct MemorySink {
    events: Mutex<Vec<HttpEvent>>,
}

impl MemorySink {
    fn events(&self) -> Vec<HttpEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn wait_for_len(&self, expected: usize) -> Vec<HttpEvent> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let current = self.events();
            if current.len() >= expected {
                return current;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {expected} events, got {}",
                current.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[async_trait]
impl EventSink for MemorySink {
    async fn record_http(&self, event: HttpEvent) -> Result<(), SinkError> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
        Ok(())
    }

    async fn record_query(&self, _event: QueryEvent) -> Result<(), SinkError> {
        Ok(())
    }

    async fn record_connection_state(&self, _event: ConnectionStateEvent) -> Result<(), SinkError> {
        Ok(())
    }
}

async fn spawn_test_upstream() -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let app = Router::new()
        .route("/api/ping", get(|| async { "pong" }))
        .route(
            "/api/orders/{id}",
            get(|Path(id): Path<String>, headers: HeaderMap| async move {
                let host = headers
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let origin = headers
                    .get("origin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let xff = headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let xfhost = headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();

                let payload = json!({
                    "orderId": id,
                    "seenHost": host,
                    "seenOrigin": origin,
                    "seenXff": xff,
                    "seenXfHost": xfhost,
                    "user": { "password": "super-secret-password" },
                    "lines": [{ "sku": "SKU-1", "vendorCost": 42.50 }]
                });

                let mut resp = Response::new(Body::from(payload.to_string()));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp.headers_mut().insert(
                    SET_COOKIE,
                    HeaderValue::from_static("sid=secret-session-cookie; HttpOnly"),
                );
                resp
            })
            .post(
                |Path(id): Path<String>, headers: HeaderMap, body: String| async move {
                    let origin = headers
                        .get("origin")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let xfhost = headers
                        .get("x-forwarded-host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or_else(|_| json!({ "raw": body }));
                    Json(json!({
                        "id": id,
                        "origin": origin,
                        "xfhost": xfhost,
                        "echo": parsed
                    }))
                },
            ),
        )
        .route(
            "/redirect/upstream",
            get(move || async move {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::FOUND;
                if let Ok(loc) =
                    HeaderValue::from_str(&format!("http://127.0.0.1:{port}/dashboard?ok=1"))
                {
                    resp.headers_mut().insert(LOCATION, loc);
                }
                resp
            }),
        )
        .route(
            "/redirect/external",
            get(|| async {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::FOUND;
                resp.headers_mut().insert(
                    LOCATION,
                    HeaderValue::from_static("https://accounts.example.com/oauth"),
                );
                resp
            }),
        )
        .route(
            "/redirect/relative",
            get(|| async {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::FOUND;
                resp.headers_mut()
                    .insert(LOCATION, HeaderValue::from_static("/login"));
                resp
            }),
        )
        .route(
            "/api/gzip",
            get(|| async {
                let raw = r#"{"ok":true,"lines":[{"vendorCost":18.25}]}"#;
                let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                let _ = encoder.write_all(raw.as_bytes());
                let compressed = encoder.finish().unwrap_or_default();

                let mut resp = Response::new(Body::from(compressed));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp.headers_mut()
                    .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                resp
            }),
        )
        .route(
            "/api/brotli",
            get(|| async {
                let raw = r#"{"ok":true,"lines":[{"vendorCost":29.99}]}"#;
                let mut compressed = Vec::new();
                {
                    let mut encoder = brotli::CompressorWriter::new(&mut compressed, 4096, 4, 22);
                    let _ = encoder.write_all(raw.as_bytes());
                }

                let mut resp = Response::new(Body::from(compressed));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp.headers_mut()
                    .insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
                resp
            }),
        )
        .route(
            "/api/large-chunked",
            get(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from(r#"{"pad":""#))).await;
                    let chunk = Bytes::from("a".repeat(16 * 1024));
                    for _ in 0..5 {
                        let _ = tx.send(Ok(chunk.clone())).await;
                    }
                    let _ = tx
                        .send(Ok(Bytes::from(r#"","vendorCost":555,"tail":"done"}"#)))
                        .await;
                });
                let mut resp = Response::new(Body::new(ChannelBody { rx }));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp
            }),
        )
        .route(
            "/events",
            get(|| async {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from("data: first\n\n"))).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let _ = tx.send(Ok(Bytes::from("data: second\n\n"))).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let _ = tx.send(Ok(Bytes::from("data: third\n\n"))).await;
                });
                let mut resp = Response::new(Body::new(ChannelBody { rx }));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
                resp
            }),
        )
        .route(
            "/_next/static/chunks/app.js",
            get(|| async { "console.log(1)" }),
        )
        .route("/assets/style.css", get(|| async { "body{}" }))
        .route("/@vite/client", get(|| async { "// vite" }))
        .route("/__vite_ping", get(|| async { "ok" }))
        .route("/favicon.ico", get(|| async { "ico" }));

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok((port, handle))
}

struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Some(Ok(bytes))) => {
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes))))
            }
            std::task::Poll::Ready(Some(Err(err))) => std::task::Poll::Ready(Some(Err(err))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
        }
    }
}

async fn start_proxy_for(
    upstream_app: Option<String>,
    route_rules: Vec<String>,
) -> Result<(HttpProxyHandle, Arc<MemorySink>, watch::Sender<bool>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let sink = Arc::new(MemorySink::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let cfg = ProxyConfig {
        upstream_app,
        route_rules,
        ..ProxyConfig::default()
    };

    let handle = spawn_proxy(
        listener,
        cfg,
        Arc::clone(&sink) as Arc<dyn EventSink>,
        shutdown_rx,
    )
    .map_err(|e| e.to_string())?;

    Ok((handle, sink, shutdown_tx))
}

#[tokio::test]
async fn proxies_get_post_json_next_action_and_redacts_secrets() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    let client = reqwest::Client::new();

    // 1. GET with sensitive header, query token, Origin, and traceparent
    let resp = client
        .get(format!(
            "http://127.0.0.1:{proxy_port}/api/orders/12345?token=secret-qs-val&page=2"
        ))
        .header("authorization", "Bearer top-secret-bearer")
        .header("origin", format!("http://127.0.0.1:{proxy_port}"))
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    // Client receives unredacted response from upstream.
    assert_eq!(body["orderId"], "12345");
    assert_eq!(body["seenHost"], format!("127.0.0.1:{upstream_port}"));
    assert_eq!(
        body["seenOrigin"],
        format!("http://127.0.0.1:{upstream_port}")
    );
    assert_eq!(body["seenXff"], "127.0.0.1");
    assert_eq!(body["seenXfHost"], format!("127.0.0.1:{proxy_port}"));
    assert_eq!(body["user"]["password"], "super-secret-password");

    // 2. POST Next.js Server Action (`Next-Action` header)
    let action_resp = client
        .post(format!(
            "http://127.0.0.1:{proxy_port}/api/orders/550e8400-e29b-41d4-a716-446655440000"
        ))
        .header("next-action", "a1b2c3d4e5f6")
        .header("origin", format!("http://127.0.0.1:{proxy_port}"))
        .json(&json!({"amount": 99, "apiKey": "sk_test_123456789"}))
        .send()
        .await
        .unwrap();

    assert_eq!(action_resp.status(), StatusCode::OK);
    let action_json: serde_json::Value = action_resp.json().await.unwrap();
    // For Next-Action, Origin stays aligned with X-Forwarded-Host so Next.js CSRF check passes.
    assert_eq!(
        action_json["origin"],
        format!("http://127.0.0.1:{proxy_port}")
    );
    assert_eq!(action_json["xfhost"], format!("127.0.0.1:{proxy_port}"));

    let events = sink.wait_for_len(2).await;

    // Verify GET event
    let get_ev = &events[0];
    assert_eq!(get_ev.method, "GET");
    assert_eq!(get_ev.path, "/api/orders/12345");
    assert_eq!(get_ev.normalized_route, "/api/orders/:id");
    assert_eq!(
        get_ev.query_string.as_deref(),
        Some("token=[REDACTED]&page=2")
    );
    assert_eq!(get_ev.status, 200);
    assert!(get_ev.end_ts_ms >= get_ev.start_ts_ms);
    assert_eq!(
        get_ev.traceparent.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert!(
        get_ev
            .request_headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "[REDACTED]")
    );
    assert!(
        get_ev
            .response_headers
            .iter()
            .any(|(k, v)| k == "set-cookie" && v == "[REDACTED]")
    );
    assert!(
        get_ev
            .response_headers
            .iter()
            .any(|(k, v)| k == "content-type" && v.contains("application/json"))
    );
    assert!(
        get_ev
            .response_meta
            .json_key_paths
            .contains(&"lines[].vendorCost".to_owned())
    );
    let stored_resp_body = get_ev.response_body.as_deref().unwrap();
    assert!(!stored_resp_body.contains("super-secret-password"));
    assert!(!stored_resp_body.contains("secret-session-cookie"));

    // Verify POST Next-Action event
    let post_ev = &events[1];
    assert_eq!(post_ev.method, "POST");
    assert_eq!(post_ev.normalized_route, "POST /api/orders/:id [action]");
    assert!(
        post_ev
            .request_meta
            .json_key_paths
            .contains(&"amount".to_owned())
    );
    assert!(
        post_ev
            .request_meta
            .json_key_paths
            .contains(&"apiKey".to_owned())
    );
    assert!(
        !post_ev
            .request_body
            .as_deref()
            .unwrap()
            .contains("sk_test_123456789")
    );

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn rewrites_redirect_location_headers_for_upstream_only() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, _sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let r1 = client
        .get(format!("http://127.0.0.1:{proxy_port}/redirect/upstream"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FOUND);
    assert_eq!(
        r1.headers().get(LOCATION).unwrap().to_str().unwrap(),
        format!("http://127.0.0.1:{proxy_port}/dashboard?ok=1")
    );

    let r2 = client
        .get(format!("http://127.0.0.1:{proxy_port}/redirect/external"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r2.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "https://accounts.example.com/oauth"
    );

    let r3 = client
        .get(format!("http://127.0.0.1:{proxy_port}/redirect/relative"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r3.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "/login"
    );

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn handles_gzip_brotli_and_large_chunked_responses_forwarding_raw_bytes() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    // Disable automatic decompression in reqwest so we verify raw compressed bytes are forwarded untouched.
    let client = reqwest::Client::builder().no_gzip().build().unwrap();

    // 1. Gzip
    let gz_resp = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/gzip"))
        .send()
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(gz_resp.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    let gz_bytes = gz_resp.bytes().await.unwrap();
    // Verify gzip magic header (0x1f 0x8b) reached the client untouched.
    assert_eq!(&gz_bytes[..2], &[0x1f, 0x8b]);

    // 2. Brotli
    let br_resp = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/brotli"))
        .send()
        .await
        .unwrap();
    assert_eq!(br_resp.status(), StatusCode::OK);
    assert_eq!(br_resp.headers().get(CONTENT_ENCODING).unwrap(), "br");
    let br_bytes = br_resp.bytes().await.unwrap();
    assert!(!br_bytes.is_empty());

    // 3. Large chunked JSON (> 80 KB) with `vendorCost` past the 64 KB preview cut
    let large_resp = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/large-chunked"))
        .send()
        .await
        .unwrap();
    assert_eq!(large_resp.status(), StatusCode::OK);
    let large_text = large_resp.text().await.unwrap();
    assert!(large_text.len() > 80 * 1024);
    assert!(large_text.contains(r#""vendorCost":555"#));

    let events = sink.wait_for_len(3).await;

    // Gzip event has decompressed preview and JSON paths
    assert!(
        events[0]
            .response_meta
            .json_key_paths
            .contains(&"lines[].vendorCost".to_owned())
    );
    assert!(
        events[0]
            .response_body
            .as_deref()
            .unwrap()
            .contains("vendorCost")
    );

    // Brotli event has decompressed preview and JSON paths
    assert!(
        events[1]
            .response_meta
            .json_key_paths
            .contains(&"lines[].vendorCost".to_owned())
    );
    assert!(
        events[1]
            .response_body
            .as_deref()
            .unwrap()
            .contains("vendorCost")
    );

    // Large chunked event preview is capped at 64 KB, yet scanner still caught `vendorCost` at > 80 KB!
    let large_ev = &events[2];
    assert!(large_ev.response_body.as_deref().unwrap().len() <= 64 * 1024);
    assert!(
        large_ev
            .response_meta
            .json_key_paths
            .contains(&"vendorCost".to_owned())
    );
    assert_eq!(large_ev.response_meta.body_bytes, large_text.len() as u64);

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn streams_sse_without_delay_and_does_not_block_concurrent_requests() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    // Connect raw TCP to read SSE chunks incrementally and measure exact arrival time.
    let mut sse_stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    sse_stream
        .write_all(
            format!(
                "GET /events HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let t0 = Instant::now();
    let mut reader = BufReader::new(sse_stream);
    let mut first_event_seen = false;
    let mut line = String::new();
    while reader.read_line(&mut line).await.unwrap() > 0 {
        if line.contains("data: first") {
            first_event_seen = true;
            break;
        }
        line.clear();
    }
    let first_chunk_latency = t0.elapsed();
    assert!(first_event_seen, "expected first SSE chunk");
    assert!(
        first_chunk_latency < Duration::from_millis(250),
        "SSE first chunk was buffered/delayed: {first_chunk_latency:?}"
    );

    // While SSE is still open (600ms total), fire a concurrent request and confirm it records immediately.
    let client = reqwest::Client::new();
    let ping_resp = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(ping_resp.text().await.unwrap(), "pong");

    let events_mid_stream = sink.wait_for_len(1).await;
    assert_eq!(events_mid_stream[0].path, "/api/ping");

    // Finish reading remaining SSE stream and confirm SSE event is recorded too.
    let mut rest = String::new();
    reader.read_to_string(&mut rest).await.unwrap();
    assert!(rest.contains("data: second"));
    assert!(rest.contains("data: third"));

    let all_events = sink.wait_for_len(2).await;
    assert!(all_events.iter().any(|ev| ev.path == "/events"));

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn passes_websocket_upgrade_through_untouched_echo_and_hmr_noise() {
    // Minimal raw HTTP/1.1 WebSocket echo upstream server.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = ws_listener.local_addr().unwrap().port();

    let _ws_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                assert!(req_str.to_ascii_lowercase().contains("upgrade: websocket"));

                let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                            Upgrade: websocket\r\n\
                            Connection: Upgrade\r\n\
                            Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                if sock.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }

                // Echo raw tunnel bytes back untouched.
                let mut frame_buf = [0_u8; 256];
                while let Ok(read_n) = sock.read(&mut frame_buf).await {
                    if read_n == 0 {
                        break;
                    }
                    if sock.write_all(&frame_buf[..read_n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (proxy, sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{ws_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    // 1. Application WebSocket (/ws/echo) -> echoed untouched + recorded as 101
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    let handshake = format!(
        "GET /ws/echo HTTP/1.1\r\n\
         Host: 127.0.0.1:{proxy_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(handshake.as_bytes()).await.unwrap();

    let mut hdr_buf = vec![0_u8; 1024];
    let n = client.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "unexpected handshake: {hdr_str}"
    );
    assert!(
        hdr_str
            .to_ascii_lowercase()
            .contains("sec-websocket-accept:")
            && hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        "missing Sec-WebSocket-Accept in: {hdr_str}"
    );

    let payload = b"hello-over-vein-ws-tunnel";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);
    drop(client);

    // 2. Next.js HMR WebSocket (/_next/webpack-hmr) -> passes through AND counted as noise
    let mut hmr = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .unwrap();
    let hmr_handshake = format!(
        "GET /_next/webpack-hmr HTTP/1.1\r\n\
         Host: 127.0.0.1:{proxy_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    hmr.write_all(hmr_handshake.as_bytes()).await.unwrap();
    let n = hmr.read(&mut hdr_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 101"));
    drop(hmr);

    let events = sink.wait_for_len(1).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].path, "/ws/echo");
    assert_eq!(events[0].status, 101);
    assert_eq!(proxy.metrics.snapshot().noise_filtered, 1);

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn returns_502_and_records_upstream_unreachable_when_upstream_is_down() {
    // Bind and immediately drop a listener to guarantee a closed loopback port.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let upstream_url = format!("http://127.0.0.1:{closed_port}");
    let (proxy, sink, shutdown_tx) = start_proxy_for(Some(upstream_url.clone()), vec![])
        .await
        .unwrap();
    let proxy_port = proxy.local_addr.port();

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/orders/77"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        resp.headers()
            .get(PROXY_ERROR_HEADER)
            .unwrap()
            .to_str()
            .unwrap(),
        UPSTREAM_UNREACHABLE_CODE
    );
    let html = resp.text().await.unwrap();
    assert!(html.contains(&upstream_url));
    assert!(html.contains(UPSTREAM_UNREACHABLE_CODE));
    assert!(html.contains("vein.yml"));

    let events = sink.wait_for_len(1).await;
    assert_eq!(events[0].status, 502);
    assert_eq!(events[0].normalized_route, "/api/orders/:id");
    assert!(
        events[0]
            .response_headers
            .iter()
            .any(|(k, v)| k == PROXY_ERROR_HEADER && v == UPSTREAM_UNREACHABLE_CODE)
    );

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn filters_dev_server_noise_transparently_and_counts_without_storing() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    let client = reqwest::Client::new();
    for path in [
        "/_next/static/chunks/app.js",
        "/assets/style.css",
        "/@vite/client",
        "/__vite_ping",
        "/favicon.ico",
    ] {
        let resp = client
            .get(format!("http://127.0.0.1:{proxy_port}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "noise path {path} failed");
        assert!(!resp.text().await.unwrap().is_empty());
    }

    // One real request to confirm recording still works.
    let ping = client
        .get(format!("http://127.0.0.1:{proxy_port}/api/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(ping.text().await.unwrap(), "pong");

    let events = sink.wait_for_len(1).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].path, "/api/ping");
    assert_eq!(proxy.metrics.snapshot().noise_filtered, 5);

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}

#[tokio::test]
async fn localhost_proxy_overhead_is_under_1ms_p50() {
    let (upstream_port, _upstream) = spawn_test_upstream().await.unwrap();
    let (proxy, _sink, shutdown_tx) =
        start_proxy_for(Some(format!("http://127.0.0.1:{upstream_port}")), vec![])
            .await
            .unwrap();
    let proxy_port = proxy.local_addr.port();

    let direct_url = format!("http://127.0.0.1:{upstream_port}/api/ping");
    let proxy_url = format!("http://127.0.0.1:{proxy_port}/api/ping");

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(4)
        .tcp_nodelay(true)
        .build()
        .unwrap();

    // Warm up keep-alive connections.
    for _ in 0..20 {
        let _ = client
            .get(&direct_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let _ = client
            .get(&proxy_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
    }

    let sample_count = 100;
    let mut direct_samples = Vec::with_capacity(sample_count);
    let mut proxy_samples = Vec::with_capacity(sample_count);

    for _ in 0..sample_count {
        let t0 = Instant::now();
        let r = client.get(&direct_url).send().await.unwrap();
        let _ = r.bytes().await.unwrap();
        direct_samples.push(t0.elapsed());

        let t1 = Instant::now();
        let r = client.get(&proxy_url).send().await.unwrap();
        let _ = r.bytes().await.unwrap();
        proxy_samples.push(t1.elapsed());
    }

    direct_samples.sort();
    proxy_samples.sort();

    let direct_p50 = direct_samples[sample_count / 2];
    let proxy_p50 = proxy_samples[sample_count / 2];
    let overhead_p50 = proxy_p50.saturating_sub(direct_p50);

    // Note: in debug builds we assert a generous bound only if unoptimized, and strictly < 1 ms in release;
    // empirically hyper keep-alive on localhost is well under 1 ms even in debug builds.
    let max_overhead = if cfg!(debug_assertions) {
        Duration::from_millis(2)
    } else {
        Duration::from_millis(1)
    };
    assert!(
        overhead_p50 < max_overhead,
        "proxy p50 overhead too high: direct_p50={direct_p50:?}, proxy_p50={proxy_p50:?}, overhead={overhead_p50:?}"
    );

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
}
