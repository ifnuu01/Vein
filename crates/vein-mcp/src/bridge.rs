//! Thin stdio MCP bridge that discovers `.vein/daemon.json`, verifies daemon
//! version compatibility, and forwards JSON-RPC requests to the daemon's
//! Streamable HTTP `/mcp` endpoint with the workspace bearer token.

use crate::crate_version;
use crate::protocol::{
    CallToolResult, JsonRpcRequest, JsonRpcResponse, initialize_result, tool_definitions,
};
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::debug;

/// Explicit HTTP timeout for bridge -> daemon requests (allows 3s flush + query).
pub const BRIDGE_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Custom response header emitted by the daemon on `/mcp` for live version checks.
pub const VEIN_VERSION_HEADER: &str = "x-vein-version";

/// Errors returned while discovering or communicating with the workspace daemon.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("daemon is not running: run `vein start` in {workspace_path}")]
    DaemonNotRunning { workspace_path: String },
    #[error(
        "vein version mismatch: bridge is {bridge_version}, running daemon is {daemon_version} — run `vein stop && vein start` in {workspace_path}"
    )]
    VersionMismatch {
        bridge_version: String,
        daemon_version: String,
        workspace_path: String,
    },
    #[error("failed to read daemon metadata `{path}`: {message}")]
    InvalidDaemonJson { path: PathBuf, message: String },
    #[error("failed to communicate with daemon: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Deserialize)]
struct BridgeDaemonPorts {
    ui: u16,
}

#[derive(Debug, Clone, Deserialize)]
struct BridgeDaemonInfo {
    version: String,
    token: String,
    ports: BridgeDaemonPorts,
}

/// Discovered workspace root and optional `.vein/daemon.json` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredWorkspace {
    pub workspace_root: PathBuf,
    pub daemon_json_path: PathBuf,
}

/// Walks up from `start_dir` for `.vein/` or `.git` to identify the workspace root.
#[must_use]
pub fn discover_workspace_root(start_dir: &Path) -> DiscoveredWorkspace {
    let home = os_home_dir();
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        // Skip `~/.vein` (used by the global CA) unless `start_dir` is the home directory itself.
        if dir == start_dir || home.as_deref() != Some(dir) {
            let vein_dir = dir.join(".vein");
            if vein_dir.is_dir() {
                return DiscoveredWorkspace {
                    daemon_json_path: vein_dir.join("daemon.json"),
                    workspace_root: dir.to_path_buf(),
                };
            }
        }
        current = dir.parent();
    }

    if let Some(git_entry) = find_ancestor_entry(start_dir, ".git", false) {
        let root = git_entry
            .parent()
            .map_or_else(|| start_dir.to_path_buf(), Path::to_path_buf);
        return DiscoveredWorkspace {
            daemon_json_path: root.join(".vein").join("daemon.json"),
            workspace_root: root,
        };
    }

    DiscoveredWorkspace {
        daemon_json_path: start_dir.join(".vein").join("daemon.json"),
        workspace_root: start_dir.to_path_buf(),
    }
}

/// Thin stdio-to-Streamable-HTTP MCP bridge.
pub struct McpBridge {
    start_dir: PathBuf,
    client: reqwest::Client,
}

impl McpBridge {
    /// Creates a new bridge rooted at `start_dir` with an explicit HTTP timeout.
    pub fn new(start_dir: PathBuf) -> Result<Self, BridgeError> {
        let client = reqwest::Client::builder()
            .timeout(BRIDGE_HTTP_TIMEOUT)
            .build()
            .map_err(|e| BridgeError::Transport(e.to_string()))?;
        Ok(Self { start_dir, client })
    }

    /// Runs the newline-delimited JSON-RPC stdio loop on stdin/stdout.
    pub async fn run_stdio(&self) -> Result<(), std::io::Error> {
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();
        self.run_streams(BufReader::new(stdin), stdout).await
    }

    /// Runs the JSON-RPC bridge loop over arbitrary async streams (for integration tests).
    pub async fn run_streams<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), std::io::Error>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(err) => {
                    let resp =
                        JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
                    write_json_line(&mut writer, &resp).await?;
                    continue;
                }
            };

            if let Some(resp) = self.dispatch_request(req).await {
                write_json_line(&mut writer, &resp).await?;
            }
        }
        Ok(())
    }

    /// Handles a single JSON-RPC frame, forwarding tool calls and dynamic RPCs to the daemon.
    pub async fn dispatch_request(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if req.jsonrpc != "2.0" {
            return req
                .id
                .map(|id| JsonRpcResponse::err(id, -32600, "jsonrpc must be \"2.0\""));
        }

        if req.method.starts_with("notifications/") && req.id.is_none() {
            return None;
        }

        let id = req.id.clone()?;
        match req.method.as_str() {
            "initialize" => match self.forward_to_daemon(&req).await {
                Ok(resp) => Some(resp),
                Err(BridgeError::DaemonNotRunning { .. }) => {
                    // Allow MCP handshake to succeed even before `vein start` is run,
                    // so subsequent tool calls return the explicit `run vein start` error.
                    Some(JsonRpcResponse::success(
                        id,
                        initialize_result(req.params.as_ref()),
                    ))
                }
                Err(err) => Some(JsonRpcResponse::err(id, -32001, err.to_string())),
            },
            "ping" => Some(JsonRpcResponse::success(id, json!({}))),
            "tools/list" => Some(JsonRpcResponse::success(
                id,
                json!({ "tools": tool_definitions() }),
            )),
            "tools/call" => match self.forward_to_daemon(&req).await {
                Ok(resp) => Some(resp),
                Err(err) => {
                    let tool_err = CallToolResult::error(err.to_string());
                    match serde_json::to_value(tool_err) {
                        Ok(val) => Some(JsonRpcResponse::success(id, val)),
                        Err(ser_err) => Some(JsonRpcResponse::err(id, -32603, ser_err.to_string())),
                    }
                }
            },
            _ => match self.forward_to_daemon(&req).await {
                Ok(resp) => Some(resp),
                Err(err) => Some(JsonRpcResponse::err(id, -32001, err.to_string())),
            },
        }
    }

    /// Checks that a live daemon is reachable for this workspace and matches the bridge version.
    pub async fn forward_to_daemon(
        &self,
        req: &JsonRpcRequest,
    ) -> Result<JsonRpcResponse, BridgeError> {
        let start_dir = self.start_dir.clone();
        let discovered = tokio::task::spawn_blocking(move || discover_workspace_root(&start_dir))
            .await
            .map_err(|err| BridgeError::InvalidDaemonJson {
                path: self.start_dir.join(".vein").join("daemon.json"),
                message: err.to_string(),
            })?;
        let ws_display = discovered.workspace_root.display().to_string();

        let raw = match tokio::fs::read_to_string(&discovered.daemon_json_path).await {
            Ok(content) => content,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(BridgeError::DaemonNotRunning {
                    workspace_path: ws_display,
                });
            }
            Err(err) => {
                return Err(BridgeError::InvalidDaemonJson {
                    path: discovered.daemon_json_path,
                    message: err.to_string(),
                });
            }
        };
        let info: BridgeDaemonInfo =
            serde_json::from_str(&raw).map_err(|e| BridgeError::InvalidDaemonJson {
                path: discovered.daemon_json_path.clone(),
                message: e.to_string(),
            })?;

        let url = format!("http://127.0.0.1:{}/mcp", info.ports.ui);
        let http_resp = self
            .client
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", info.token))
            .json(req)
            .send()
            .await
            .map_err(|err| {
                debug!(error = %err, "daemon HTTP connection failed");
                BridgeError::DaemonNotRunning {
                    workspace_path: ws_display.clone(),
                }
            })?;

        let live_version = http_resp
            .headers()
            .get(VEIN_VERSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .unwrap_or_else(|| info.version.clone());

        let expected_version = crate_version();
        if live_version != expected_version {
            return Err(BridgeError::VersionMismatch {
                bridge_version: expected_version.to_owned(),
                daemon_version: live_version,
                workspace_path: ws_display,
            });
        }
        if info.version != expected_version {
            return Err(BridgeError::VersionMismatch {
                bridge_version: expected_version.to_owned(),
                daemon_version: info.version,
                workspace_path: ws_display,
            });
        }

        if !http_resp.status().is_success() {
            let status = http_resp.status();
            let body = http_resp.text().await.unwrap_or_default();
            return Err(BridgeError::Transport(format!(
                "daemon `/mcp` returned HTTP {status}: {body}"
            )));
        }

        http_resp
            .json::<JsonRpcResponse>()
            .await
            .map_err(|e| BridgeError::Transport(format!("invalid JSON-RPC response: {e}")))
    }
}

/// Prints copy-pasteable MCP setup snippets for Claude Code, Cursor, and Antigravity.
#[must_use]
pub fn format_print_config() -> String {
    let snippet = serde_json::json!({
        "mcpServers": {
            "vein": {
                "command": "vein",
                "args": ["mcp"]
            }
        }
    });
    let pretty = serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| {
        r#"{"mcpServers":{"vein":{"command":"vein","args":["mcp"]}}}"#.to_owned()
    });

    format!(
        "# Claude Code (run in your project root, or add to .mcp.json):\n\
         claude mcp add vein -- vein mcp\n\n\
         # .mcp.json (Claude Code):\n\
         {pretty}\n\n\
         # Cursor (.cursor/mcp.json):\n\
         {pretty}\n\n\
         # Antigravity (mcp_config.json):\n\
         {pretty}"
    )
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> Result<(), std::io::Error> {
    let mut line = serde_json::to_string(resp).map_err(std::io::Error::other)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}

fn os_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let key = "USERPROFILE";
    #[cfg(not(windows))]
    let key = "HOME";
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn find_ancestor_entry(start_dir: &Path, name: &str, must_be_dir: bool) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(name);
        let exists = if must_be_dir {
            candidate.is_dir()
        } else {
            candidate.exists()
        };
        if exists {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}
