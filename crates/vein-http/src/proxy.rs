//! HTTP/1.1 reverse proxy with keep-alive pooling, streaming body inspection,
//! WebSocket passthrough, SSE support, route normalization, noise filtering,
//! and graceful 502 error handling.

use crate::body::{ProxyBody, RequestCaptureSlot, TapRequestBody};
use crate::capture::{BodyCapture, CapturedBody};
use crate::channel::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, EventChannelSender, ProxyMetrics, spawn_event_channel,
};
use crate::headers::{
    ForwardKind, PROXY_ERROR_HEADER, ResponseUpgradeMode, UPSTREAM_UNREACHABLE_CODE,
    UpstreamHeaderContext, UpstreamParseError, UpstreamTarget, build_client_response_headers,
    build_upstream_headers, capture_headers, extract_proxy_host, is_websocket_upgrade,
    render_upstream_unreachable_html,
};
use crate::websocket::handle_websocket_upgrade;
use chrono::Utc;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngCore;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::config::DEFAULT_MAX_BODY_BYTES;
use vein_core::event::{EventSink, HttpEvent, IngestMeta};
use vein_core::redact::redact_http_event;
use vein_core::route::{NoiseFilter, normalize_request_route};

/// Timeout applied when opening a TCP connection to `upstream.app`.
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Controls whether the proxy redacts events before pushing to [`EventSink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RedactionMode {
    /// Redact headers, query strings, and body previews inside `vein-http` before emitting.
    /// Safe default for standalone proxy users and tests.
    #[default]
    RedactOnEmit,
    /// Delegate redaction to the downstream [`EventSink`] (e.g. `DaemonEventSink`, which
    /// calls `redact_http_event` at the SQLite persistence boundary) to avoid duplicate
    /// `RedactionReport` hits.
    DelegatedToSink,
}

/// Configuration for [`spawn_proxy`].
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Upstream HTTP application URL (e.g. `Some("http://127.0.0.1:3000")`).
    pub upstream_app: Option<String>,
    /// Route normalization override patterns from `vein.yml` (`routes.normalize`).
    pub route_rules: Vec<String>,
    /// Maximum preview bytes captured per direction (default 64 KB).
    pub max_body_bytes: usize,
    /// Noise filter configuration (architecture v0.1 section 6 defaults).
    pub noise_filter: NoiseFilter,
    /// Soft capacity of the bounded event channel before dropping oldest body previews.
    pub event_channel_capacity: usize,
    /// Whether `vein-http` redacts events on emit or delegates to `EventSink`.
    pub redaction_mode: RedactionMode,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            upstream_app: None,
            route_rules: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            noise_filter: NoiseFilter::default(),
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            redaction_mode: RedactionMode::RedactOnEmit,
        }
    }
}

/// Handle returned by [`spawn_proxy`], exposing proxy metrics and the server task.
pub struct HttpProxyHandle {
    pub local_addr: SocketAddr,
    pub metrics: Arc<ProxyMetrics>,
    pub task: JoinHandle<()>,
}

type UpstreamClient = Client<HttpConnector, TapRequestBody<Incoming>>;
type PassthroughClient = Client<HttpConnector, Incoming>;

pub(crate) struct ProxyState {
    pub upstream: Option<UpstreamTarget>,
    pub upstream_raw: Option<String>,
    pub upstream_parse_error: Option<String>,
    pub proxy_port: u16,
    pub route_rules: Vec<String>,
    pub max_body_bytes: usize,
    pub noise_filter: NoiseFilter,
    pub redaction_mode: RedactionMode,
    pub inspected_client: UpstreamClient,
    pub passthrough_client: PassthroughClient,
    pub event_tx: EventChannelSender,
    pub metrics: Arc<ProxyMetrics>,
}

/// Spawns the HTTP/1.1 reverse proxy on an already-bound [`TcpListener`].
///
/// The listener stops accepting connections when `shutdown` becomes `true` (or its sender
/// drops), then flushes all queued events through `sink` before the returned task exits.
pub fn spawn_proxy(
    listener: TcpListener,
    config: ProxyConfig,
    sink: Arc<dyn EventSink>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<HttpProxyHandle, UpstreamParseError> {
    let local_addr = listener
        .local_addr()
        .map_err(|err| UpstreamParseError::InvalidUrl {
            url: "<listener>".to_owned(),
            reason: err.to_string(),
        })?;

    let (upstream, upstream_parse_error) = match config.upstream_app.as_deref() {
        Some(raw) => match UpstreamTarget::parse(raw) {
            Ok(target) => (Some(target), None),
            Err(err) => (None, Some(err.to_string())),
        },
        None => (None, None),
    };

    let metrics = Arc::new(ProxyMetrics::new());
    let (event_tx, event_worker) =
        spawn_event_channel(sink, config.event_channel_capacity, Arc::clone(&metrics));

    let state = Arc::new(ProxyState {
        upstream,
        upstream_raw: config.upstream_app,
        upstream_parse_error,
        proxy_port: local_addr.port(),
        route_rules: config.route_rules,
        max_body_bytes: config.max_body_bytes,
        noise_filter: config.noise_filter,
        redaction_mode: config.redaction_mode,
        inspected_client: build_http_client(),
        passthrough_client: build_http_client(),
        event_tx,
        metrics: Arc::clone(&metrics),
    });

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req| {
                            let req_state = Arc::clone(&conn_state);
                            async move {
                                Ok::<Response<ProxyBody>, Infallible>(
                                    handle_request(req, peer_addr, req_state).await,
                                )
                            }
                        });

                        let conn = server_http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, service)
                            .with_upgrades();

                        if let Err(err) = conn.await {
                            tracing::debug!(error = %err, "HTTP proxy connection closed");
                        }
                    });
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        state.event_tx.close();
        let _ = event_worker.await;
    });

    Ok(HttpProxyHandle {
        local_addr,
        metrics,
        task,
    })
}

fn build_http_client<B>() -> Client<HttpConnector, B>
where
    B: http_body::Body + Send + 'static,
    B::Data: Send,
{
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.set_connect_timeout(Some(UPSTREAM_CONNECT_TIMEOUT));
    connector.enforce_http(false);

    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(32)
        .build(connector)
}

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<ProxyState>,
) -> Response<ProxyBody> {
    let start_instant = Instant::now();
    let start_ts_ms = Utc::now().timestamp_millis();

    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let query_string = req.uri().query().map(str::to_owned);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();

    let has_next_action = req.headers().contains_key("next-action");
    let normalized_route =
        normalize_request_route(&method, &raw_path, &state.route_rules, has_next_action);
    let is_noise = state.noise_filter.is_noise(&raw_path);
    let is_ws = is_websocket_upgrade(req.headers());
    let proxy_host = extract_proxy_host(req.headers(), state.proxy_port);
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let meta = RequestMeta {
        method,
        raw_path,
        normalized_route,
        query_string,
        start_ts_ms,
        start_instant,
        traceparent,
        is_noise,
    };

    if meta.is_noise {
        state.metrics.inc_noise_filtered();
    }

    let Some(upstream) = state.upstream.as_ref() else {
        let reason = state
            .upstream_parse_error
            .as_deref()
            .unwrap_or("upstream.app is not configured");
        let req_headers = if meta.is_noise {
            Vec::new()
        } else {
            capture_headers(req.headers())
        };
        return respond_upstream_unreachable(&state, meta, req_headers, reason);
    };

    if is_ws {
        return handle_websocket_upgrade(
            req,
            upstream,
            peer_addr,
            &proxy_host,
            &path_and_query,
            &state,
            meta,
        )
        .await;
    }

    let forward_kind = if has_next_action {
        ForwardKind::NextServerAction
    } else {
        ForwardKind::Standard
    };

    if meta.is_noise {
        return forward_noise_request(
            req,
            upstream,
            peer_addr,
            &proxy_host,
            &path_and_query,
            forward_kind,
            &state,
        )
        .await;
    }

    let recorded_req_headers = capture_headers(req.headers());
    let req_ct = header_str(req.headers(), CONTENT_TYPE);
    let req_ce = header_str(req.headers(), CONTENT_ENCODING);
    let req_slot = RequestCaptureSlot::new(BodyCapture::new(
        req_ct.as_deref(),
        req_ce.as_deref(),
        state.max_body_bytes,
    ));

    let (parts, incoming_body) = req.into_parts();
    let upstream_uri = match upstream.build_uri(&path_and_query) {
        Ok(uri) => uri,
        Err(err) => {
            return respond_upstream_unreachable(
                &state,
                meta,
                recorded_req_headers,
                &err.to_string(),
            );
        }
    };

    let upstream_headers = build_upstream_headers(
        &parts.headers,
        upstream,
        UpstreamHeaderContext {
            peer_addr,
            proxy_host: &proxy_host,
            proxy_port: state.proxy_port,
            kind: forward_kind,
        },
    );

    let mut upstream_req = Request::new(TapRequestBody::new(incoming_body, req_slot.clone()));
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = upstream_uri;
    *upstream_req.headers_mut() = upstream_headers;

    let upstream_resp = match state.inspected_client.request(upstream_req).await {
        Ok(resp) => resp,
        Err(err) => {
            return respond_upstream_unreachable(
                &state,
                meta,
                recorded_req_headers,
                &err.to_string(),
            );
        }
    };

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let status = resp_parts.status.as_u16();
    let client_headers = build_client_response_headers(
        &resp_parts.headers,
        upstream,
        &proxy_host,
        ResponseUpgradeMode::StripHopByHop,
    );
    let recorded_resp_headers = capture_headers(&client_headers);

    let resp_ct = header_str(&resp_parts.headers, CONTENT_TYPE);
    let resp_ce = header_str(&resp_parts.headers, CONTENT_ENCODING);
    let resp_capture =
        BodyCapture::new(resp_ct.as_deref(), resp_ce.as_deref(), state.max_body_bytes);

    let event_tx = state.event_tx.clone();
    let redaction_mode = state.redaction_mode;
    let max_body_bytes = state.max_body_bytes;

    let on_finish = Box::new(move |captured_resp: CapturedBody| {
        let captured_req = req_slot.finalize();
        let duration_ms = elapsed_ms(meta.start_instant);
        let end_ts_ms = compute_end_ts(meta.start_ts_ms, duration_ms);

        let event = HttpEvent {
            id: generate_event_id(),
            capture_id: None,
            method: meta.method,
            path: meta.raw_path,
            normalized_route: meta.normalized_route,
            query_string: meta.query_string,
            status,
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            request_headers: recorded_req_headers,
            response_headers: recorded_resp_headers,
            request_body: captured_req.preview,
            response_body: captured_resp.preview,
            request_meta: captured_req.meta,
            response_meta: captured_resp.meta,
            traceparent: meta.traceparent,
        };

        emit_with_redaction(&event_tx, event, redaction_mode, max_body_bytes);
    });

    let mut client_resp = Response::new(ProxyBody::inspected(resp_body, resp_capture, on_finish));
    *client_resp.status_mut() = resp_parts.status;
    *client_resp.headers_mut() = client_headers;
    client_resp
}

async fn forward_noise_request(
    req: Request<Incoming>,
    upstream: &UpstreamTarget,
    peer_addr: SocketAddr,
    proxy_host: &str,
    path_and_query: &str,
    forward_kind: ForwardKind,
    state: &ProxyState,
) -> Response<ProxyBody> {
    let (parts, incoming_body) = req.into_parts();
    let Ok(upstream_uri) = upstream.build_uri(path_and_query) else {
        return build_502_response(state.upstream_raw.as_deref(), "invalid upstream URI").0;
    };

    let upstream_headers = build_upstream_headers(
        &parts.headers,
        upstream,
        UpstreamHeaderContext {
            peer_addr,
            proxy_host,
            proxy_port: state.proxy_port,
            kind: forward_kind,
        },
    );

    let mut upstream_req = Request::new(incoming_body);
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = upstream_uri;
    *upstream_req.headers_mut() = upstream_headers;

    match state.passthrough_client.request(upstream_req).await {
        Ok(resp) => {
            let (resp_parts, body) = resp.into_parts();
            let client_headers = build_client_response_headers(
                &resp_parts.headers,
                upstream,
                proxy_host,
                ResponseUpgradeMode::StripHopByHop,
            );
            let mut client_resp = Response::new(ProxyBody::passthrough(body));
            *client_resp.status_mut() = resp_parts.status;
            *client_resp.headers_mut() = client_headers;
            client_resp
        }
        Err(err) => build_502_response(state.upstream_raw.as_deref(), &err.to_string()).0,
    }
}

pub(crate) struct RequestMeta {
    pub method: String,
    pub raw_path: String,
    pub normalized_route: String,
    pub query_string: Option<String>,
    pub start_ts_ms: i64,
    pub start_instant: Instant,
    pub traceparent: Option<String>,
    pub is_noise: bool,
}

pub(crate) fn respond_upstream_unreachable(
    state: &ProxyState,
    meta: RequestMeta,
    request_headers: Vec<(String, String)>,
    reason: &str,
) -> Response<ProxyBody> {
    let (resp, html) = build_502_response(state.upstream_raw.as_deref(), reason);

    if !meta.is_noise {
        let duration_ms = elapsed_ms(meta.start_instant);
        let end_ts_ms = compute_end_ts(meta.start_ts_ms, duration_ms);
        let body_len = u64::try_from(html.len()).unwrap_or(u64::MAX);
        let event = HttpEvent {
            id: generate_event_id(),
            capture_id: None,
            method: meta.method,
            path: meta.raw_path,
            normalized_route: meta.normalized_route,
            query_string: meta.query_string,
            status: StatusCode::BAD_GATEWAY.as_u16(),
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            request_headers,
            response_headers: capture_headers(resp.headers()),
            request_body: None,
            response_body: Some(html),
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta {
                body_bytes: body_len,
                ..IngestMeta::default()
            },
            traceparent: meta.traceparent,
        };
        emit_with_redaction(
            &state.event_tx,
            event,
            state.redaction_mode,
            state.max_body_bytes,
        );
    }

    resp
}

fn build_502_response(upstream_raw: Option<&str>, reason: &str) -> (Response<ProxyBody>, String) {
    let html = render_upstream_unreachable_html(upstream_raw, reason);
    let mut resp = Response::new(ProxyBody::full(html.clone()));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        PROXY_ERROR_HEADER,
        HeaderValue::from_static(UPSTREAM_UNREACHABLE_CODE),
    );
    (resp, html)
}

pub(crate) fn emit_with_redaction(
    tx: &EventChannelSender,
    event: HttpEvent,
    mode: RedactionMode,
    max_body_bytes: usize,
) {
    let outbound = match mode {
        RedactionMode::RedactOnEmit => redact_http_event(event, max_body_bytes).into_event(),
        RedactionMode::DelegatedToSink => event,
    };
    tx.emit(outbound);
}

fn header_str(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

pub(crate) fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn compute_end_ts(start_ts_ms: i64, duration_ms: u64) -> i64 {
    start_ts_ms.saturating_add(i64::try_from(duration_ms).unwrap_or(i64::MAX))
}

pub(crate) fn generate_event_id() -> String {
    let mut bytes = [0_u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(28);
    hex.push_str("req_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
