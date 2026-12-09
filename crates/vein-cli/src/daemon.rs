//! Per-workspace Vein daemon lifecycle, token-protected HTTP API, pruning task,
//! and redacted [`EventSink`] implementation.

use crate::ca::{CaError, ensure_global_ca};
use crate::capture::{CaptureManager, spawn_capture_watchdog};
use crate::mcp::mcp_and_query_routes;
use crate::ports::{BoundListeners, PortError, bind_all};
use crate::settlement::{
    RuleEngineObserver, SettlementError, SettlementHandle, SettlementOptions, SettlementReport,
    spawn_settlement_loop_with_options,
};
use crate::workspace::{
    Workspace, WorkspaceError, atomic_write, default_global_vein_dir, random_hex,
};
use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::config::TlsMode;
use vein_core::correlate::CorrelationConfig;
use vein_core::event::{
    Capture, ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, SinkError,
};
use vein_core::redact::{redact_http_event, redact_query_event, redact_url_credentials};
use vein_core::sql::SqlAnalyzer;
use vein_store::{PruningPolicy, SqliteStore, Store, StoreError};

const API_BODY_LIMIT_BYTES: usize = 1024 * 1024;

/// Pruning cadence for rolling-buffer retention (60 seconds).
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// HTTP client timeout when talking to the local daemon API.
pub const DAEMON_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Errors emitted while starting, inspecting, or stopping a daemon.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Ca(#[from] CaError),
    #[error(transparent)]
    Ports(#[from] PortError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("daemon I/O error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("daemon metadata JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("daemon HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("daemon stop request returned HTTP {0}")]
    StopRejected(u16),
}

/// Ports allocated by a running daemon (all strictly bound to `127.0.0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonPorts {
    pub http: u16,
    pub pg: u16,
    pub ui: u16,
}

/// Metadata persisted to `.vein/daemon.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub version: String,
    pub pid: u32,
    pub token: String,
    pub workspace_id: String,
    pub ports: DaemonPorts,
    pub started_at: String,
}

/// JSON payload returned by `GET /api/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusResponse {
    pub version: String,
    pub pid: u32,
    pub workspace_id: String,
    pub ports: DaemonPorts,
    pub started_at: String,
    pub upstream_app: Option<String>,
    pub upstream_postgres: Option<String>,
    pub upstream_tls: TlsMode,
    #[serde(default)]
    pub active_capture: Option<Capture>,
    pub rolling_buffer_events: u64,
    pub rolling_buffer_live_bytes: u64,
    pub sql_parse_failure_count: u64,
}

/// Options for starting a Vein daemon.
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    pub start_dir: PathBuf,
    pub global_vein_dir: Option<PathBuf>,
    pub home_dir_override: Option<PathBuf>,
    pub http_port: Option<u16>,
    pub pg_port: Option<u16>,
    pub ui_port: Option<u16>,
    pub insecure_upstream: bool,
}

/// Result of attempting to start the daemon in a workspace.
pub enum StartOutcome {
    /// A live daemon is already running for this workspace.
    AlreadyRunning(DaemonInfo),
    /// A new daemon was started and is actively listening.
    Started {
        daemon: Box<RunningDaemon>,
        stale_notice: Option<String>,
    },
}

/// Result of calling [`stop_daemon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopOutcome {
    NotRunning,
    RemovedStale(u32),
    Stopped(u32),
}

/// Redacting [`EventSink`] that scrubs every event before persisting to SQLite.
pub struct DaemonEventSink {
    store: Arc<dyn Store>,
    captures: Arc<CaptureManager>,
    max_body_bytes: usize,
}

impl DaemonEventSink {
    #[must_use]
    pub fn new(
        store: Arc<dyn Store>,
        captures: Arc<CaptureManager>,
        max_body_bytes: usize,
    ) -> Self {
        Self {
            store,
            captures,
            max_body_bytes,
        }
    }
}

#[async_trait]
impl EventSink for DaemonEventSink {
    async fn record_http(&self, mut event: HttpEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        let max_body_bytes = self.max_body_bytes;
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let redacted = redact_http_event(event, max_body_bytes);
            store.insert_request(&redacted)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }

    async fn record_query(&self, mut event: QueryEvent) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.end_ts_ms);
            }
            let redacted = redact_query_event(event);
            store.insert_query(&redacted)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }

    async fn record_connection_state(
        &self,
        mut event: ConnectionStateEvent,
    ) -> Result<(), SinkError> {
        let store = Arc::clone(&self.store);
        let captures = Arc::clone(&self.captures);
        tokio::task::spawn_blocking(move || {
            if event.capture_id.is_none() {
                event.capture_id = captures.resolve_for_ingest_sync(event.ts_ms);
            }
            store.insert_connection_state(&event)
        })
        .await
        .map_err(|err| SinkError::Storage(err.to_string()))?
        .map_err(|err| SinkError::Storage(err.to_string()))
    }
}

/// Handle to an active in-process Vein daemon.
pub struct RunningDaemon {
    pub info: DaemonInfo,
    pub workspace: Workspace,
    pub store: Arc<SqliteStore>,
    pub captures: Arc<CaptureManager>,
    pub sink: Arc<DaemonEventSink>,
    pub settlement: SettlementHandle,
    pub pg_analyzer: Arc<SqlAnalyzer>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningDaemon {
    /// Blocks until either `POST /api/stop` or an OS termination signal (Ctrl-C / SIGTERM) arrives,
    /// then shuts down cleanly and removes `.vein/daemon.json`.
    pub async fn run_until_signal(self) {
        let mut rx = self.shutdown_rx.clone();
        tokio::select! {
            _ = wait_for_termination_signal() => {}
            _ = async {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {}
        }
        self.shutdown().await;
    }

    /// Triggers graceful shutdown, waits for background tasks, and cleans up `.vein/daemon.json`.
    pub async fn shutdown(self) {
        self.captures.stop_active_on_shutdown().await;
        let _ = self.settlement.flush().await;
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        remove_daemon_json_if_owned(&self.workspace.daemon_json_path(), self.info.pid);
    }
}

#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) info: DaemonInfo,
    pub(crate) workspace: Workspace,
    pub(crate) store: Arc<dyn Store>,
    pub(crate) captures: Arc<CaptureManager>,
    pub(crate) settlement: SettlementHandle,
    pub(crate) pg_analyzer: Arc<SqlAnalyzer>,
    shutdown_tx: watch::Sender<bool>,
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

/// Starts a per-workspace Vein daemon or reports that one is already running.
pub async fn start_daemon(options: DaemonOptions) -> Result<StartOutcome, DaemonError> {
    let workspace = match options.home_dir_override.as_deref() {
        Some(home) => Workspace::discover_or_init_with_home(&options.start_dir, Some(home))?,
        None => Workspace::discover_or_init(&options.start_dir)?,
    };

    let daemon_json_path = workspace.daemon_json_path();
    let mut stale_notice = None;

    if daemon_json_path.is_file() {
        match read_daemon_json(&daemon_json_path) {
            Ok(existing) => {
                if is_pid_alive(existing.pid) {
                    return Ok(StartOutcome::AlreadyRunning(existing));
                }
                stale_notice = Some(format!(
                    "Notice: replacing stale daemon.json (pid {} is no longer running)",
                    existing.pid
                ));
                let _ = fs::remove_file(&daemon_json_path);
            }
            Err(_) => {
                stale_notice =
                    Some("Notice: replacing unreadable daemon.json from previous run".to_owned());
                let _ = fs::remove_file(&daemon_json_path);
            }
        }
    }

    // Ensure global CA exists once (never installed into OS trust store).
    let global_dir = match options.global_vein_dir {
        Some(dir) => dir,
        None => default_global_vein_dir()?,
    };
    let global_dir_for_err = global_dir.clone();
    let ca = tokio::task::spawn_blocking(move || ensure_global_ca(&global_dir))
        .await
        .map_err(|err| DaemonError::Io {
            path: global_dir_for_err,
            source: std::io::Error::other(err.to_string()),
        })??;

    // Open SQLite store with INCREMENTAL auto_vacuum + WAL mode.
    let db_path = workspace.db_path();
    let startup_ts_ms = Utc::now().timestamp_millis();
    let store = Arc::new(
        tokio::task::spawn_blocking(move || {
            let s = SqliteStore::open(&db_path)?;
            let _ = s.mark_stale_active_captures_stopped(startup_ts_ms)?;
            Ok::<_, StoreError>(s)
        })
        .await
        .map_err(|err| DaemonError::Io {
            path: workspace.db_path(),
            source: std::io::Error::other(err.to_string()),
        })??,
    );

    let preferred_http = options.http_port.or(workspace.config.ports.http);
    let preferred_pg = options.pg_port.or(workspace.config.ports.pg);
    let preferred_ui = options.ui_port.or(workspace.config.ports.ui);
    let BoundListeners {
        http: http_listener,
        http_port,
        pg: pg_listener,
        pg_port,
        ui: ui_listener,
        ui_port,
    } = bind_all(preferred_http, preferred_pg, preferred_ui).await?;

    let info = DaemonInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        token: random_hex(32),
        workspace_id: workspace.id.clone(),
        ports: DaemonPorts {
            http: http_port,
            pg: pg_port,
            ui: ui_port,
        },
        started_at: Utc::now().to_rfc3339(),
    };

    write_daemon_json(&daemon_json_path, &info)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let store_dyn: Arc<dyn Store> = Arc::clone(&store) as Arc<dyn Store>;
    let captures = Arc::new(CaptureManager::new(Arc::clone(&store_dyn)));
    let capture_watchdog = spawn_capture_watchdog(Arc::clone(&captures), shutdown_rx.clone());
    let sink = Arc::new(DaemonEventSink::new(
        Arc::clone(&store_dyn),
        Arc::clone(&captures),
        workspace.config.limits.max_body_bytes,
    ));

    let observer = Arc::new(RuleEngineObserver::new(
        Arc::clone(&store_dyn),
        workspace.config.clone(),
    ));
    let settlement_options = SettlementOptions {
        correlation: CorrelationConfig::from_vein_config(&workspace.config),
        observer: Some(observer),
    };
    let (settlement, settlement_task) = spawn_settlement_loop_with_options(
        Arc::clone(&store_dyn),
        settlement_options,
        shutdown_rx.clone(),
    );
    let prune_task = spawn_pruning_loop(Arc::clone(&store_dyn), shutdown_rx.clone());

    // Wire HTTP reverse proxy (TKT-VEIN-02) and PostgreSQL TLS/wire proxy (TKT-VEIN-03b).
    let http_proxy_config = vein_http::ProxyConfig {
        upstream_app: workspace.config.upstream.app.clone(),
        route_rules: workspace.config.routes.normalize.clone(),
        max_body_bytes: workspace.config.limits.max_body_bytes,
        noise_filter: vein_core::route::NoiseFilter::from(&workspace.config.noise),
        event_channel_capacity: vein_http::DEFAULT_EVENT_CHANNEL_CAPACITY,
        redaction_mode: vein_http::RedactionMode::DelegatedToSink,
    };
    let http_sink: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
    let http_handle = vein_http::spawn_proxy(
        http_listener,
        http_proxy_config,
        http_sink,
        shutdown_rx.clone(),
    )
    .map_err(|err| DaemonError::Io {
        path: workspace.vein_dir.clone(),
        source: std::io::Error::other(err.to_string()),
    })?;
    let http_task = http_handle.task;

    let upstream_verify = if options.insecure_upstream {
        tracing::warn!(
            "WARNING: --insecure-upstream is enabled; upstream PostgreSQL TLS certificate verification is disabled"
        );
        vein_pg::UpstreamTlsVerification::InsecureSkipVerify
    } else {
        vein_pg::UpstreamTlsVerification::WebpkiRoots
    };
    let pg_proxy_config = vein_pg::PgProxyConfig {
        upstream_postgres: workspace.config.upstream.postgres.clone(),
        tls_mode: workspace.config.upstream.tls,
        upstream_verify,
        client_tls: vein_pg::ClientTlsConfig::CaFiles {
            cert_path: ca.cert_path,
            key_path: ca.key_path,
        },
        event_channel_capacity: vein_pg::DEFAULT_EVENT_CHANNEL_CAPACITY,
        redaction_mode: vein_pg::RedactionMode::DelegatedToSink,
        capture_id: None,
    };
    let pg_sink: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
    let pg_handle =
        vein_pg::spawn_proxy(pg_listener, pg_proxy_config, pg_sink, shutdown_rx.clone())
            .await
            .map_err(|err| DaemonError::Io {
                path: workspace.vein_dir.clone(),
                source: std::io::Error::other(err.to_string()),
            })?;
    let pg_analyzer = Arc::clone(&pg_handle.analyzer);
    let pg_task = pg_handle.task;

    let api_state = ApiState {
        info: info.clone(),
        workspace: workspace.clone(),
        store: Arc::clone(&store_dyn),
        captures: Arc::clone(&captures),
        settlement: settlement.clone(),
        pg_analyzer: Arc::clone(&pg_analyzer),
        shutdown_tx: shutdown_tx.clone(),
    };
    let ui_task = spawn_api_server(ui_listener, api_state, shutdown_rx.clone());

    Ok(StartOutcome::Started {
        daemon: Box::new(RunningDaemon {
            info,
            workspace,
            store,
            captures,
            sink,
            settlement,
            pg_analyzer,
            shutdown_tx,
            shutdown_rx,
            tasks: vec![
                ui_task,
                http_task,
                pg_task,
                settlement_task,
                prune_task,
                capture_watchdog,
            ],
        }),
        stale_notice,
    })
}

/// Sends a graceful stop command to the running daemon in `start_dir`'s workspace.
pub async fn stop_daemon(start_dir: &Path) -> Result<StopOutcome, DaemonError> {
    let Some(vein_dir) = Workspace::find_existing(start_dir) else {
        return Ok(StopOutcome::NotRunning);
    };
    let daemon_json_path = vein_dir.join("daemon.json");
    if !daemon_json_path.is_file() {
        return Ok(StopOutcome::NotRunning);
    }

    let info = read_daemon_json(&daemon_json_path)?;
    if !is_pid_alive(info.pid) {
        let _ = fs::remove_file(&daemon_json_path);
        return Ok(StopOutcome::RemovedStale(info.pid));
    }

    let client = reqwest::Client::builder()
        .timeout(DAEMON_HTTP_TIMEOUT)
        .build()?;
    let url = format!("http://127.0.0.1:{}/api/stop", info.ports.ui);
    let resp = client
        .post(&url)
        .header(AUTHORIZATION, format!("Bearer {}", info.token))
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(DaemonError::StopRejected(resp.status().as_u16()));
    }

    // Wait briefly for the daemon to remove `daemon.json`.
    for _ in 0..50 {
        if !daemon_json_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(StopOutcome::Stopped(info.pid))
}

/// Reads and parses `.vein/daemon.json`.
pub fn read_daemon_json(path: &Path) -> Result<DaemonInfo, DaemonError> {
    let raw = fs::read_to_string(path).map_err(|source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// Checks whether a process with `pid` is currently alive on the host OS.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut sys = System::new();
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(target).is_some()
}

fn write_daemon_json(path: &Path, info: &DaemonInfo) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec_pretty(info)?;
    atomic_write(path, &bytes).map_err(|source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

fn remove_daemon_json_if_owned(path: &Path, expected_pid: u32) {
    if let Ok(existing) = read_daemon_json(path)
        && existing.pid == expected_pid
    {
        let _ = fs::remove_file(path);
    }
}

fn spawn_api_server(
    listener: TcpListener,
    state: ApiState,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let app = Router::new()
        .route("/api/status", get(handle_status))
        .route("/api/stop", post(handle_stop))
        .route("/api/flush", post(handle_flush))
        .merge(mcp_and_query_routes())
        .layer(DefaultBodyLimit::max(API_BODY_LIMIT_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state);

    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        });
        let _ = server.await;
    })
}

async fn auth_middleware(
    State(state): State<ApiState>,
    Query(query): Query<TokenQuery>,
    request: Request,
    next: Next,
) -> Response {
    let cookie_name = format!("vein_{}", state.info.workspace_id);
    let mut came_from_query = false;

    let provided = extract_bearer_token(request.headers())
        .or_else(|| extract_header_token(request.headers()))
        .or_else(|| extract_cookie_token(request.headers(), &cookie_name))
        .or_else(|| {
            came_from_query = query.token.is_some();
            query.token.clone()
        });

    let Some(candidate) = provided else {
        return unauthorized_response();
    };

    if !constant_time_eq(candidate.as_bytes(), state.info.token.as_bytes()) {
        return unauthorized_response();
    }

    let mut response = next.run(request).await;
    if came_from_query {
        let cookie_val = format!(
            "{cookie_name}={}; HttpOnly; SameSite=Strict; Path=/",
            state.info.token
        );
        if let Ok(hdr) = HeaderValue::from_str(&cookie_val) {
            response.headers_mut().append(SET_COOKIE, hdr);
        }
    }
    response
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    Some(token.trim().to_owned())
}

fn extract_header_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get("x-vein-token")?.to_str().ok()?;
    Some(raw.trim().to_owned())
}

fn extract_cookie_token(headers: &axum::http::HeaderMap, cookie_name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == cookie_name
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn handle_status(State(state): State<ApiState>) -> Response {
    let active_capture = match state.captures.active_capture().await {
        Ok(cap) => cap,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "internal server error" })),
            )
                .into_response();
        }
    };
    let store = Arc::clone(&state.store);
    let stats_res = tokio::task::spawn_blocking(move || store.stats()).await;
    let stats = match stats_res {
        Ok(Ok(s)) => s,
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "internal server error" })),
            )
                .into_response();
        }
    };

    Json(DaemonStatusResponse {
        version: state.info.version.clone(),
        pid: state.info.pid,
        workspace_id: state.info.workspace_id.clone(),
        ports: state.info.ports,
        started_at: state.info.started_at.clone(),
        upstream_app: state
            .workspace
            .config
            .upstream
            .app
            .as_deref()
            .map(redact_url_credentials),
        upstream_postgres: state
            .workspace
            .config
            .upstream
            .postgres
            .as_deref()
            .map(redact_url_credentials),
        upstream_tls: state.workspace.config.upstream.tls,
        active_capture,
        rolling_buffer_events: stats.rolling_event_count,
        rolling_buffer_live_bytes: stats.live_bytes,
        sql_parse_failure_count: stats
            .sql_parse_failure_count
            .max(state.pg_analyzer.parse_failure_count()),
    })
    .into_response()
}

async fn handle_stop(State(state): State<ApiState>) -> Response {
    let _ = state.shutdown_tx.send(true);
    Json(serde_json::json!({ "status": "stopping" })).into_response()
}

async fn handle_flush(State(state): State<ApiState>) -> Response {
    match state.settlement.flush().await {
        Ok(report) => Json::<SettlementReport>(report).into_response(),
        Err(SettlementError::Closed | SettlementError::Timeout(_)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "settlement unavailable" })),
        )
            .into_response(),
    }
}

fn spawn_pruning_loop(
    store: Arc<dyn Store>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PRUNE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so startup does not prune unnecessarily.
        ticker.tick().await;

        let policy = PruningPolicy::default();
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let store_clone = Arc::clone(&store);
                    let now_ms = Utc::now().timestamp_millis();
                    let _ = tokio::task::spawn_blocking(move || store_clone.prune(now_ms, &policy)).await;
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
