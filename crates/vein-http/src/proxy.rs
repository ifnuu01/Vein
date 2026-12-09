//! HTTP/1.1 reverse proxy with keep-alive pooling, streaming body inspection,
//! WebSocket passthrough, SSE support, route normalization, noise filtering,
//! and graceful 502 error handling.

mod handler;

pub(crate) use handler::respond_upstream_unreachable;

use crate::body::{ProxyBody, TapRequestBody};
use crate::channel::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, EventChannelSender, ProxyMetrics, spawn_event_channel,
};
use crate::headers::{UpstreamParseError, UpstreamTarget};
use handler::handle_request;
use http::Response;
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
use vein_core::event::{EventSink, HttpEvent};
use vein_core::redact::redact_http_event;
use vein_core::route::NoiseFilter;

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
