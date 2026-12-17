//! Per-workspace Vein daemon lifecycle, token-protected HTTP API, pruning task,
//! and redacted [`EventSink`] implementation.

mod api;
mod process;
mod sink;

pub use process::{is_pid_alive, read_daemon_json};
pub use sink::DaemonEventSink;

use crate::ca::{CaError, ensure_global_ca};
use crate::capture::{CaptureManager, spawn_capture_watchdog};
use crate::ports::{BoundListeners, PortError, bind_all, bind_loopback_or_fallback};
use crate::settlement::{
    RuleEngineObserver, SettlementHandle, SettlementOptions, spawn_settlement_loop_with_options,
};
use crate::ui_server::UiBroadcaster;
use crate::workspace::{Workspace, WorkspaceError, random_hex};
use api::spawn_api_server;
use chrono::Utc;
use process::{
    StartupPrep, StopPrep, inspect_stop_sync, prepare_startup_sync, remove_daemon_json_if_owned,
    wait_for_termination_signal, write_daemon_json,
};
use reqwest::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use sink::spawn_pruning_loop;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::config::TlsMode;
use vein_core::correlate::CorrelationConfig;
use vein_core::event::{Capture, EventSink};
use vein_core::sql::SqlAnalyzer;
use vein_store::{SqliteStore, Store, StoreError};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mysql: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis: Option<u16>,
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

/// Handle to an active in-process Vein daemon.
pub struct RunningDaemon {
    pub info: DaemonInfo,
    pub workspace: Workspace,
    pub store: Arc<SqliteStore>,
    pub captures: Arc<CaptureManager>,
    pub sink: Arc<DaemonEventSink>,
    pub settlement: SettlementHandle,
    pub pg_analyzer: Arc<SqlAnalyzer>,
    pub broadcaster: Arc<UiBroadcaster>,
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
        remove_daemon_json_if_owned(&self.workspace.daemon_json_path(), self.info.pid).await;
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
    pub(crate) mysql_analyzer: Option<Arc<SqlAnalyzer>>,
    pub(crate) broadcaster: Arc<UiBroadcaster>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
}

/// Starts a per-workspace Vein daemon or reports that one is already running.
pub async fn start_daemon(options: DaemonOptions) -> Result<StartOutcome, DaemonError> {
    start_daemon_with_overrides(options, None, None).await
}

/// Starts a per-workspace Vein daemon with optional runtime overrides for HTTP and PostgreSQL upstreams.
pub async fn start_daemon_with_overrides(
    options: DaemonOptions,
    upstream_app: Option<String>,
    upstream_postgres: Option<String>,
) -> Result<StartOutcome, DaemonError> {
    let start_dir_for_err = options.start_dir.clone();
    let prep = tokio::task::spawn_blocking(move || {
        prepare_startup_sync(
            &options.start_dir,
            options.home_dir_override.as_deref(),
            options.global_vein_dir,
        )
    })
    .await
    .map_err(|err| DaemonError::Io {
        path: start_dir_for_err,
        source: std::io::Error::other(err.to_string()),
    })??;

    let (mut workspace, stale_notice, global_dir) = match prep {
        StartupPrep::AlreadyRunning(existing) => {
            return Ok(StartOutcome::AlreadyRunning(existing));
        }
        StartupPrep::Ready {
            workspace,
            stale_notice,
            global_dir,
        } => (*workspace, stale_notice, global_dir),
    };

    if let Some(app_url) = upstream_app {
        workspace.config.upstream.app = Some(app_url);
    }
    if let Some(pg_url) = upstream_postgres {
        workspace.config.upstream.postgres = Some(pg_url);
    }

    let daemon_json_path = workspace.daemon_json_path();

    // Ensure global CA exists once (never installed into OS trust store).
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

    let mysql_enabled = workspace.config.mysql.enabled || workspace.config.mysql.upstream.is_some();
    let (mysql_listener, mysql_port) = if mysql_enabled {
        let (listener, port) =
            bind_loopback_or_fallback(workspace.config.mysql.listen.unwrap_or(3307)).await?;
        (Some(listener), Some(port))
    } else {
        (None, None)
    };

    let redis_enabled = workspace.config.redis.enabled || workspace.config.redis.upstream.is_some();
    let (redis_listener, redis_port) = if redis_enabled {
        let (listener, port) =
            bind_loopback_or_fallback(workspace.config.redis.listen.unwrap_or(6389)).await?;
        (Some(listener), Some(port))
    } else {
        (None, None)
    };

    let info = DaemonInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        token: random_hex(32),
        workspace_id: workspace.id.clone(),
        ports: DaemonPorts {
            http: http_port,
            pg: pg_port,
            ui: ui_port,
            mysql: mysql_port,
            redis: redis_port,
        },
        started_at: Utc::now().to_rfc3339(),
    };

    let daemon_json_path_for_write = daemon_json_path.clone();
    let info_for_write = info.clone();
    tokio::task::spawn_blocking(move || {
        write_daemon_json(&daemon_json_path_for_write, &info_for_write)
    })
    .await
    .map_err(|err| DaemonError::Io {
        path: daemon_json_path,
        source: std::io::Error::other(err.to_string()),
    })??;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let broadcaster = Arc::new(UiBroadcaster::new());
    let store_dyn: Arc<dyn Store> = Arc::clone(&store) as Arc<dyn Store>;
    let captures = Arc::new(CaptureManager::new(Arc::clone(&store_dyn)));
    let capture_watchdog = spawn_capture_watchdog(Arc::clone(&captures), shutdown_rx.clone());
    let sink = Arc::new(DaemonEventSink::with_broadcaster(
        Arc::clone(&store_dyn),
        Arc::clone(&captures),
        workspace.config.limits.max_body_bytes,
        Arc::clone(&broadcaster),
    ));

    let observer = Arc::new(RuleEngineObserver::with_broadcaster(
        Arc::clone(&store_dyn),
        workspace.config.clone(),
        Arc::clone(&broadcaster),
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
        strip_channel_binding: workspace.config.pg.strip_channel_binding,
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

    let mut tasks = vec![
        http_task,
        pg_task,
        settlement_task,
        prune_task,
        capture_watchdog,
    ];

    let mut mysql_analyzer: Option<Arc<SqlAnalyzer>> = None;
    if let Some(mysql_tcp_listener) = mysql_listener {
        let mysql_config = vein_mysql::MysqlProxyConfig {
            upstream_mysql: workspace.config.mysql.upstream.clone(),
            capture_id: None,
            event_channel_capacity: vein_mysql::DEFAULT_EVENT_CHANNEL_CAPACITY,
        };
        let mysql_sink: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
        let mysql_handle = vein_mysql::spawn_mysql_proxy(
            mysql_tcp_listener,
            mysql_config,
            mysql_sink,
            shutdown_rx.clone(),
        )
        .await
        .map_err(|err| DaemonError::Io {
            path: workspace.vein_dir.clone(),
            source: std::io::Error::other(err.to_string()),
        })?;
        mysql_analyzer = Some(Arc::clone(&mysql_handle.analyzer));
        tasks.push(mysql_handle.task);
    }

    if let Some(redis_tcp_listener) = redis_listener {
        let redis_config = vein_redis::RedisProxyConfig {
            upstream_redis: workspace.config.redis.upstream.clone(),
            capture_id: None,
            event_channel_capacity: vein_redis::DEFAULT_EVENT_CHANNEL_CAPACITY,
        };
        let redis_sink: Arc<dyn EventSink> = Arc::clone(&sink) as Arc<dyn EventSink>;
        let redis_handle = vein_redis::spawn_redis_proxy(
            redis_tcp_listener,
            redis_config,
            redis_sink,
            shutdown_rx.clone(),
        )
        .await
        .map_err(|err| DaemonError::Io {
            path: workspace.vein_dir.clone(),
            source: std::io::Error::other(err.to_string()),
        })?;
        tasks.push(redis_handle.task);
    }

    let api_state = ApiState {
        info: info.clone(),
        workspace: workspace.clone(),
        store: Arc::clone(&store_dyn),
        captures: Arc::clone(&captures),
        settlement: settlement.clone(),
        pg_analyzer: Arc::clone(&pg_analyzer),
        mysql_analyzer,
        broadcaster: Arc::clone(&broadcaster),
        shutdown_tx: shutdown_tx.clone(),
    };
    let ui_task = spawn_api_server(ui_listener, api_state, shutdown_rx.clone());
    tasks.push(ui_task);

    Ok(StartOutcome::Started {
        daemon: Box::new(RunningDaemon {
            info,
            workspace,
            store,
            captures,
            sink,
            settlement,
            pg_analyzer,
            broadcaster,
            shutdown_tx,
            shutdown_rx,
            tasks,
        }),
        stale_notice,
    })
}

/// Sends a graceful stop command to the running daemon in `start_dir`'s workspace.
pub async fn stop_daemon(start_dir: &Path) -> Result<StopOutcome, DaemonError> {
    let start_dir_owned = start_dir.to_path_buf();
    let start_dir_for_err = start_dir_owned.clone();
    let prep = tokio::task::spawn_blocking(move || inspect_stop_sync(&start_dir_owned))
        .await
        .map_err(|err| DaemonError::Io {
            path: start_dir_for_err,
            source: std::io::Error::other(err.to_string()),
        })??;

    let (info, daemon_json_path) = match prep {
        StopPrep::NotRunning => return Ok(StopOutcome::NotRunning),
        StopPrep::RemovedStale(pid) => return Ok(StopOutcome::RemovedStale(pid)),
        StopPrep::Running {
            info,
            daemon_json_path,
        } => (info, daemon_json_path),
    };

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
        if !matches!(tokio::fs::try_exists(&daemon_json_path).await, Ok(true)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(StopOutcome::Stopped(info.pid))
}
