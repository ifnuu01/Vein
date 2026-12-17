//! `vein status` collection and human-readable formatting.

use crate::daemon::{
    DAEMON_HTTP_TIMEOUT, DaemonError, DaemonInfo, DaemonPorts, DaemonStatusResponse, is_pid_alive,
    read_daemon_json,
};
use crate::workspace::{Workspace, WorkspaceError};
use reqwest::header::AUTHORIZATION;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vein_core::config::{TlsMode, VeinConfig};
use vein_core::event::Capture;
use vein_core::redact::redact_url_credentials;
use vein_store::{SqliteStore, Store, StoreError};

/// Errors produced when inspecting daemon status.
#[derive(Debug, Error)]
pub enum StatusError {
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Daemon(#[from] DaemonError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Lifecycle state reported by `vein status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonRunState {
    Running { pid: u32 },
    Stopped,
    Stale { pid: u32 },
}

/// Complete status snapshot for a Vein workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub state: DaemonRunState,
    pub workspace_id: Option<String>,
    pub vein_dir: Option<PathBuf>,
    pub ports: Option<DaemonPorts>,
    pub upstream_app: Option<String>,
    pub upstream_postgres: Option<String>,
    pub upstream_tls: TlsMode,
    pub active_capture: Option<Capture>,
    pub rolling_buffer_events: u64,
    pub rolling_buffer_live_bytes: u64,
    pub sql_parse_failure_count: u64,
}

enum DiskStatus {
    NoWorkspace(VeinConfig),
    Found {
        vein_dir: PathBuf,
        cfg: VeinConfig,
        workspace_id: Option<String>,
        daemon: Option<(DaemonInfo, bool)>,
    },
}

/// Collects daemon state, ports, upstreams, rolling-buffer size, and SQL parse-failure count.
pub async fn collect_status(start_dir: &Path) -> Result<StatusSnapshot, StatusError> {
    let start_dir_owned = start_dir.to_path_buf();
    let start_dir_for_err = start_dir_owned.clone();
    let disk = tokio::task::spawn_blocking(move || inspect_workspace_sync(&start_dir_owned))
        .await
        .map_err(|err| {
            StatusError::Daemon(DaemonError::Io {
                path: start_dir_for_err,
                source: std::io::Error::other(err.to_string()),
            })
        })??;

    let (vein_dir, cfg, workspace_id, daemon) = match disk {
        DiskStatus::NoWorkspace(cfg) => {
            return Ok(StatusSnapshot {
                state: DaemonRunState::Stopped,
                workspace_id: None,
                vein_dir: None,
                ports: None,
                upstream_app: cfg.upstream.app.as_deref().map(redact_url_credentials),
                upstream_postgres: cfg.upstream.postgres.as_deref().map(redact_url_credentials),
                upstream_tls: cfg.upstream.tls,
                active_capture: None,
                rolling_buffer_events: 0,
                rolling_buffer_live_bytes: 0,
                sql_parse_failure_count: 0,
            });
        }
        DiskStatus::Found {
            vein_dir,
            cfg,
            workspace_id,
            daemon,
        } => (vein_dir, cfg, workspace_id, daemon),
    };

    if let Some((info, alive)) = daemon {
        if alive {
            if let Ok(live) = fetch_live_status(&info.token, info.ports.ui).await {
                return Ok(StatusSnapshot {
                    state: DaemonRunState::Running { pid: live.pid },
                    workspace_id: Some(live.workspace_id),
                    vein_dir: Some(vein_dir),
                    ports: Some(live.ports),
                    upstream_app: live.upstream_app.as_deref().map(redact_url_credentials),
                    upstream_postgres: live
                        .upstream_postgres
                        .as_deref()
                        .map(redact_url_credentials),
                    upstream_tls: live.upstream_tls,
                    active_capture: live.active_capture,
                    rolling_buffer_events: live.rolling_buffer_events,
                    rolling_buffer_live_bytes: live.rolling_buffer_live_bytes,
                    sql_parse_failure_count: live.sql_parse_failure_count,
                });
            }
            let (events, live_bytes, parse_failures) = read_store_stats_offline(&vein_dir).await?;
            return Ok(StatusSnapshot {
                state: DaemonRunState::Running { pid: info.pid },
                workspace_id: Some(info.workspace_id),
                vein_dir: Some(vein_dir),
                ports: Some(info.ports),
                upstream_app: cfg.upstream.app.as_deref().map(redact_url_credentials),
                upstream_postgres: cfg.upstream.postgres.as_deref().map(redact_url_credentials),
                upstream_tls: cfg.upstream.tls,
                active_capture: None,
                rolling_buffer_events: events,
                rolling_buffer_live_bytes: live_bytes,
                sql_parse_failure_count: parse_failures,
            });
        }

        let (events, live_bytes, parse_failures) = read_store_stats_offline(&vein_dir).await?;
        return Ok(StatusSnapshot {
            state: DaemonRunState::Stale { pid: info.pid },
            workspace_id: workspace_id.or(Some(info.workspace_id)),
            vein_dir: Some(vein_dir),
            ports: Some(info.ports),
            upstream_app: cfg.upstream.app.as_deref().map(redact_url_credentials),
            upstream_postgres: cfg.upstream.postgres.as_deref().map(redact_url_credentials),
            upstream_tls: cfg.upstream.tls,
            active_capture: None,
            rolling_buffer_events: events,
            rolling_buffer_live_bytes: live_bytes,
            sql_parse_failure_count: parse_failures,
        });
    }

    let (events, live_bytes, parse_failures) = read_store_stats_offline(&vein_dir).await?;
    Ok(StatusSnapshot {
        state: DaemonRunState::Stopped,
        workspace_id,
        vein_dir: Some(vein_dir),
        ports: None,
        upstream_app: cfg.upstream.app.as_deref().map(redact_url_credentials),
        upstream_postgres: cfg.upstream.postgres.as_deref().map(redact_url_credentials),
        upstream_tls: cfg.upstream.tls,
        active_capture: None,
        rolling_buffer_events: events,
        rolling_buffer_live_bytes: live_bytes,
        sql_parse_failure_count: parse_failures,
    })
}

fn inspect_workspace_sync(start_dir: &Path) -> Result<DiskStatus, StatusError> {
    let Some(vein_dir) = Workspace::find_existing(start_dir) else {
        let (cfg, _) = Workspace::load_config(start_dir)?;
        return Ok(DiskStatus::NoWorkspace(cfg));
    };

    let root_dir = vein_dir
        .parent()
        .map_or_else(|| start_dir.to_path_buf(), Path::to_path_buf);
    let (cfg, _) = Workspace::load_config(&root_dir)?;
    let workspace_id = std::fs::read_to_string(vein_dir.join("id"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let daemon_json_path = vein_dir.join("daemon.json");
    let daemon = if daemon_json_path.is_file() {
        let info = read_daemon_json(&daemon_json_path)?;
        let alive = is_pid_alive(info.pid);
        Some((info, alive))
    } else {
        None
    };

    Ok(DiskStatus::Found {
        vein_dir,
        cfg,
        workspace_id,
        daemon,
    })
}

/// Formats a [`StatusSnapshot`] for stdout.
#[must_use]
pub fn format_status(snapshot: &StatusSnapshot) -> String {
    let state_str = match snapshot.state {
        DaemonRunState::Running { pid } => format!("running (pid {pid})"),
        DaemonRunState::Stopped => "stopped".to_owned(),
        DaemonRunState::Stale { pid } => format!("stale (dead pid {pid})"),
    };
    let ports_str = match snapshot.ports {
        Some(p) => {
            let mut parts = vec![
                format!("http=127.0.0.1:{}", p.http),
                format!("pg=127.0.0.1:{}", p.pg),
                format!("ui=127.0.0.1:{}", p.ui),
            ];
            if let Some(mysql_port) = p.mysql {
                parts.push(format!("mysql=127.0.0.1:{mysql_port}"));
            }
            if let Some(redis_port) = p.redis {
                parts.push(format!("redis=127.0.0.1:{redis_port}"));
            }
            parts.join(", ")
        }
        None => "none".to_owned(),
    };
    let app_str = snapshot
        .upstream_app
        .as_deref()
        .map(redact_url_credentials)
        .unwrap_or_else(|| "(not configured)".to_owned());
    let pg_str = snapshot
        .upstream_postgres
        .as_deref()
        .map(redact_url_credentials)
        .unwrap_or_else(|| "(not configured)".to_owned());
    let ws_id = snapshot.workspace_id.as_deref().unwrap_or("(none)");
    let cap_str = match snapshot.active_capture.as_ref() {
        Some(cap) => format!("{} (`{}`)", cap.id, cap.label),
        None => "none".to_owned(),
    };

    format!(
        "daemon: {state_str}\n\
         workspace_id: {ws_id}\n\
         ports: {ports_str}\n\
         upstreams: app={app_str}, postgres={pg_str}, tls={}\n\
         active_capture: {cap_str}\n\
         rolling_buffer: {} events ({} live bytes)\n\
         sql_parse_failures: {}",
        snapshot.upstream_tls.as_str(),
        snapshot.rolling_buffer_events,
        snapshot.rolling_buffer_live_bytes,
        snapshot.sql_parse_failure_count,
    )
}

async fn fetch_live_status(
    token: &str,
    ui_port: u16,
) -> Result<DaemonStatusResponse, reqwest::Error> {
    let client = reqwest::Client::builder()
        .timeout(DAEMON_HTTP_TIMEOUT)
        .build()?;
    let url = format!("http://127.0.0.1:{ui_port}/api/status");
    let resp = client
        .get(&url)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await?
        .error_for_status()?;
    resp.json::<DaemonStatusResponse>().await
}

async fn read_store_stats_offline(vein_dir: &Path) -> Result<(u64, u64, u64), StoreError> {
    let db_path = vein_dir.join("vein.db");
    tokio::task::spawn_blocking(move || {
        if !db_path.is_file() {
            return Ok((0, 0, 0));
        }
        let store = SqliteStore::open(&db_path)?;
        let stats = store.stats()?;
        Ok((
            stats.rolling_event_count,
            stats.live_bytes,
            stats.sql_parse_failure_count,
        ))
    })
    .await
    .map_err(|_| StoreError::LockPoisoned)?
}
