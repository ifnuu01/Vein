//! CLI subcommands and HTTP/offline helpers for `vein capture`.

use crate::daemon::{DAEMON_HTTP_TIMEOUT, DaemonInfo, is_pid_alive, read_daemon_json};
use crate::workspace::Workspace;
use clap::Subcommand;
use reqwest::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use vein_core::event::Capture;
use vein_mcp::bridge::discover_workspace_root;
use vein_mcp::{DEFAULT_CAPTURE_TIMEOUT_SECS, StartCaptureOutcome};
use vein_store::{CaptureSummary, SqliteStore, Store};

/// HTTP client timeout for CLI capture/query calls (allows 3s daemon flush + SQLite read).
pub const CLI_QUERY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// CLI subcommands under `vein capture`.
#[derive(Debug, Subcommand)]
pub enum CaptureCommand {
    /// Start a named capture window (stops any active capture first with a notice).
    Start {
        /// Human-readable label for the capture window.
        label: String,
        /// Auto-stop timeout in seconds (default 300).
        #[arg(long, default_value_t = DEFAULT_CAPTURE_TIMEOUT_SECS)]
        timeout: u64,
    },
    /// Flush settlement and stop the currently active capture window.
    Stop,
    /// List recorded capture windows.
    List {
        /// Maximum captures to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Pin (or unpin) a capture so rolling-buffer pruning preserves it.
    Pin {
        /// Capture ID to pin or unpin.
        id: String,
        /// Unpin the capture instead of pinning it.
        #[arg(long)]
        unpin: bool,
    },
}

#[derive(Serialize)]
struct PinBody {
    pinned: bool,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    error: String,
}

/// Executes `vein capture <subcommand>` from the CLI.
pub async fn run_capture_command(start_dir: &Path, cmd: CaptureCommand) -> Result<String, String> {
    match cmd {
        CaptureCommand::Start { label, timeout } => {
            let info = require_live_daemon_async(start_dir).await?;
            let client = build_cli_client()?;
            let url = format!("http://127.0.0.1:{}/api/captures/start", info.ports.ui);
            let resp = client
                .post(&url)
                .header(AUTHORIZATION, format!("Bearer {}", info.token))
                .json(&serde_json::json!({ "label": label, "timeout_s": timeout }))
                .send()
                .await
                .map_err(|e| format!("failed to contact daemon: {e}"))?;
            let outcome: StartCaptureOutcome = parse_api_response(resp).await?;
            let mut out = format!(
                "started capture `{}` (label: `{}`, timeout: {}s)",
                outcome.capture.id, outcome.capture.label, outcome.capture.timeout_s
            );
            if let Some(prev) = outcome.stopped_previous {
                out.push_str(&format!(
                    "\nnotice: stopped previous active capture `{}` (`{}`)",
                    prev.capture_id, prev.label
                ));
            }
            Ok(out)
        }
        CaptureCommand::Stop => {
            let info = require_live_daemon_async(start_dir).await?;
            let client = build_cli_client()?;
            let url = format!("http://127.0.0.1:{}/api/captures/stop", info.ports.ui);
            let resp = client
                .post(&url)
                .header(AUTHORIZATION, format!("Bearer {}", info.token))
                .send()
                .await
                .map_err(|e| format!("failed to contact daemon: {e}"))?;
            let summary: CaptureSummary = parse_api_response(resp).await?;
            Ok(format_capture_summary(&summary))
        }
        CaptureCommand::List { limit, json } => {
            let bounded_limit = limit.clamp(1, 200);
            let captures = if let Some(info) = resolve_live_daemon_async(start_dir).await {
                let client = build_cli_client()?;
                let url = format!(
                    "http://127.0.0.1:{}/api/captures?limit={bounded_limit}",
                    info.ports.ui
                );
                let resp = client
                    .get(&url)
                    .header(AUTHORIZATION, format!("Bearer {}", info.token))
                    .send()
                    .await
                    .map_err(|e| format!("failed to contact daemon: {e}"))?;
                parse_api_response::<Vec<Capture>>(resp).await?
            } else {
                list_captures_offline(start_dir, bounded_limit).await?
            };

            if json {
                serde_json::to_string_pretty(&captures).map_err(|e| e.to_string())
            } else {
                Ok(format_capture_list(&captures))
            }
        }
        CaptureCommand::Pin { id, unpin } => {
            let pinned = !unpin;
            let updated = if let Some(info) = resolve_live_daemon_async(start_dir).await {
                let client = build_cli_client()?;
                let url = format!("http://127.0.0.1:{}/api/captures/{id}/pin", info.ports.ui);
                let resp = client
                    .post(&url)
                    .header(AUTHORIZATION, format!("Bearer {}", info.token))
                    .json(&PinBody { pinned })
                    .send()
                    .await
                    .map_err(|e| format!("failed to contact daemon: {e}"))?;
                parse_api_response::<Capture>(resp).await?
            } else {
                pin_capture_offline(start_dir, id, pinned).await?
            };
            let verb = if updated.pinned { "pinned" } else { "unpinned" };
            Ok(format!(
                "{verb} capture `{}` (`{}`)",
                updated.id, updated.label
            ))
        }
    }
}

pub(crate) fn build_cli_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(CLI_QUERY_HTTP_TIMEOUT.max(DAEMON_HTTP_TIMEOUT))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

pub(crate) fn resolve_live_daemon(start_dir: &Path) -> Option<DaemonInfo> {
    let vein_dir = Workspace::find_existing(start_dir)?;
    let daemon_json = vein_dir.join("daemon.json");
    if !daemon_json.is_file() {
        return None;
    }
    let info = read_daemon_json(&daemon_json).ok()?;
    if !is_pid_alive(info.pid) {
        return None;
    }
    Some(info)
}

pub(crate) fn require_live_daemon(start_dir: &Path) -> Result<DaemonInfo, String> {
    if let Some(info) = resolve_live_daemon(start_dir) {
        return Ok(info);
    }
    let discovered = discover_workspace_root(start_dir);
    Err(format!(
        "daemon is not running: run `vein start` in {}",
        discovered.workspace_root.display()
    ))
}

pub(crate) async fn parse_api_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, String> {
    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<T>()
            .await
            .map_err(|e| format!("failed to decode daemon response: {e}"));
    }
    let body = resp.text().await.unwrap_or_default();
    if let Ok(parsed) = serde_json::from_str::<ApiErrorBody>(&body) {
        return Err(parsed.error);
    }
    Err(format!("daemon returned HTTP {status}: {body}"))
}

pub(crate) async fn resolve_live_daemon_async(start_dir: &Path) -> Option<DaemonInfo> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || resolve_live_daemon(&start_dir_owned))
        .await
        .ok()
        .flatten()
}

pub(crate) async fn require_live_daemon_async(start_dir: &Path) -> Result<DaemonInfo, String> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || require_live_daemon(&start_dir_owned))
        .await
        .map_err(|e| e.to_string())?
}

pub(crate) fn existing_db_path(start_dir: &Path) -> Option<PathBuf> {
    let vein_dir = Workspace::find_existing(start_dir)?;
    let db = vein_dir.join("vein.db");
    db.is_file().then_some(db)
}

async fn list_captures_offline(start_dir: &Path, limit: usize) -> Result<Vec<Capture>, String> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Some(db_path) = existing_db_path(&start_dir_owned) else {
            return Ok(Vec::new());
        };
        let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
        store.list_captures(limit).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn pin_capture_offline(
    start_dir: &Path,
    capture_id: String,
    pinned: bool,
) -> Result<Capture, String> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Some(db_path) = existing_db_path(&start_dir_owned) else {
            return Err(format!(
                "capture `{capture_id}` not found (no .vein/vein.db)"
            ));
        };
        let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
        let found = store
            .set_capture_pinned(&capture_id, pinned)
            .map_err(|e| e.to_string())?;
        if !found {
            return Err(format!("capture `{capture_id}` not found"));
        }
        store
            .get_capture(&capture_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("capture `{capture_id}` not found"))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn format_capture_summary(s: &CaptureSummary) -> String {
    let mut lines = vec![format!(
        "stopped capture `{}` (label: `{}`, status: {}, requests: {}, queries: {}, findings: critical={}, high={}, performance={})",
        s.capture.id,
        s.capture.label,
        s.capture.status,
        s.request_count,
        s.query_count,
        s.findings_by_class.critical,
        s.findings_by_class.high,
        s.findings_by_class.performance,
    )];
    if !s.top_routes.is_empty() {
        lines.push("top routes:".to_owned());
        for r in &s.top_routes {
            lines.push(format!(
                "  {} — reqs={}, queries={}, avg_q/req={:.2}, total={}ms, max={}ms",
                r.route,
                r.request_count,
                r.query_count,
                r.avg_queries_per_req,
                r.total_duration_ms,
                r.max_duration_ms
            ));
        }
    }
    lines.join("\n")
}

fn format_capture_list(captures: &[Capture]) -> String {
    if captures.is_empty() {
        return "no captures recorded".to_owned();
    }
    captures
        .iter()
        .map(|c| {
            let pin_tag = if c.pinned { " [pinned]" } else { "" };
            format!(
                "{}  {}  status={}  timeout={}s{}",
                c.id, c.label, c.status, c.timeout_s, pin_tag
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
