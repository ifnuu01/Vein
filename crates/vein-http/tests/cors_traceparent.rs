//! Integration tests verifying CORS `traceparent` handling on `OPTIONS` preflight.

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::options;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use vein_core::event::{ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, SinkError};
use vein_http::{ProxyConfig, spawn_proxy};

struct NoopSink;

#[async_trait]
impl EventSink for NoopSink {
    async fn record_http(&self, _event: HttpEvent) -> Result<(), SinkError> {
        Ok(())
    }

    async fn record_query(&self, _event: QueryEvent) -> Result<(), SinkError> {
        Ok(())
    }

    async fn record_connection_state(&self, _event: ConnectionStateEvent) -> Result<(), SinkError> {
        Ok(())
    }
}

async fn spawn_cors_upstream() -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let app = Router::new()
        .route(
            "/api/with-allow-headers",
            options(|| async {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::NO_CONTENT;
                resp.headers_mut()
                    .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
                resp.headers_mut().insert(
                    ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static("Content-Type, Authorization"),
                );
                resp
            }),
        )
        .route(
            "/api/origin-only",
            options(|| async {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("http://localhost:3000"),
                );
                resp
            }),
        )
        .route(
            "/api/no-cors",
            options(|| async {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::NO_CONTENT;
                resp
            }),
        );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((port, task))
}

#[tokio::test]
async fn options_preflight_includes_traceparent_in_allow_headers() {
    let (upstream_port, upstream_task) = spawn_cors_upstream().await.unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let config = ProxyConfig {
        upstream_app: Some(format!("http://127.0.0.1:{upstream_port}")),
        ..ProxyConfig::default()
    };
    let proxy = spawn_proxy(proxy_listener, config, Arc::new(NoopSink), shutdown_rx).unwrap();
    let base = format!("http://127.0.0.1:{}", proxy.local_addr.port());
    let client = reqwest::Client::new();

    // 1. Upstream has Access-Control-Allow-Headers without traceparent -> proxy appends it.
    let resp1 = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{base}/api/with-allow-headers"),
        )
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "Content-Type, TraceParent")
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        resp1
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap()
            .to_str()
            .unwrap(),
        "Content-Type, Authorization, traceparent"
    );

    // 2. Upstream has Access-Control-Allow-Origin only -> proxy sets traceparent.
    let resp2 = client
        .request(reqwest::Method::OPTIONS, format!("{base}/api/origin-only"))
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "traceparent")
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(
        resp2
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap()
            .to_str()
            .unwrap(),
        "traceparent"
    );

    // 3. Upstream has neither Allow-Origin nor Allow-Headers -> proxy leaves absent.
    let resp3 = client
        .request(reqwest::Method::OPTIONS, format!("{base}/api/no-cors"))
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "traceparent")
        .send()
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::NO_CONTENT);
    assert!(resp3.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).is_none());

    let _ = shutdown_tx.send(true);
    proxy.task.await.unwrap();
    upstream_task.abort();
}
