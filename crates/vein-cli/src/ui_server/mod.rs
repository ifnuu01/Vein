//! UI HTTP server routes, static asset hosting (anti-traversal), fallback HTML, and WS hub.

pub mod routes;
pub mod ws;

pub use ws::{UiBroadcaster, UiEvent};

use crate::daemon::ApiState;
use crate::report::handle_report;
use axum::Router;
use axum::extract::Path as AxumPath;
use axum::http::{HeaderValue, StatusCode, header::CONTENT_TYPE};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use std::path::{Component, Path, PathBuf};
use tokio::fs;

const FALLBACK_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Vein — Local Runtime Flow Inspector</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0d1017; color: #e6edf3; margin: 3rem auto; max-width: 640px; line-height: 1.5; padding: 0 1.25rem; }
    code { background: #161b26; padding: 0.15rem 0.4rem; border-radius: 4px; font-family: ui-monospace, monospace; }
    h1 { font-size: 1.25rem; font-weight: 600; margin-bottom: 0.75rem; }
    p { color: #9ca3af; font-size: 0.92rem; }
  </style>
</head>
<body>
  <h1>Vein daemon is running</h1>
  <p>Static UI bundle (<code>ui/dist</code>) is not built yet. Build the Svelte UI bundle in <code>ui/</code> or query API endpoints directly:</p>
  <p><code>GET /api/status</code> · <code>GET /api/findings</code> · <code>GET /api/requests</code> · <code>GET /api/map</code> · <code>GET /api/captures</code> · <code>GET /api/flows</code> · <code>GET /api/ws</code></p>
</body>
</html>"#;

/// Axum router mounting UI APIs, WebSocket `/api/ws`, report export, and static UI hosting.
pub(crate) fn ui_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/ws", get(ws::handle_ws))
        .route("/api/requests", get(routes::handle_list_requests))
        .route("/api/map", get(routes::handle_workspace_map))
        .route("/api/flows", get(routes::handle_list_flows))
        .route(
            "/api/flows/{id}",
            get(routes::handle_get_flow)
                .put(routes::handle_upsert_flow)
                .delete(routes::handle_delete_flow),
        )
        .route(
            "/api/captures/{id}",
            axum::routing::patch(routes::handle_rename_capture)
                .delete(routes::handle_delete_capture),
        )
        .route("/api/report", get(handle_report))
        .route("/", get(handle_index))
        .route("/assets/{*path}", get(handle_asset))
}

async fn handle_index() -> Response {
    if let Some(dist_root) = find_ui_dist_dir().await {
        let index_path = dist_root.join("index.html");
        if let Ok(bytes) = fs::read(&index_path).await {
            return binary_response(StatusCode::OK, "text/html; charset=utf-8", bytes);
        }
    }
    (StatusCode::OK, Html(FALLBACK_HTML)).into_response()
}

async fn handle_asset(AxumPath(rel_path): AxumPath<String>) -> Response {
    if !is_safe_relative_path(&rel_path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(dist_root) = find_ui_dist_dir().await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let assets_root = match fs::canonicalize(dist_root.join("assets")).await {
        Ok(p) => p,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let candidate = assets_root.join(&rel_path);
    let Ok(canonical) = fs::canonicalize(&candidate).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canonical.starts_with(&assets_root) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(bytes) = fs::read(&canonical).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    binary_response(StatusCode::OK, guess_content_type(&canonical), bytes)
}

async fn find_ui_dist_dir() -> Option<PathBuf> {
    let cwd_dist = PathBuf::from("ui").join("dist");
    if fs::try_exists(cwd_dist.join("index.html"))
        .await
        .unwrap_or(false)
    {
        return Some(cwd_dist);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside = dir.join("ui").join("dist");
        if fs::try_exists(beside.join("index.html"))
            .await
            .unwrap_or(false)
        {
            return Some(beside);
        }
    }
    None
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') {
        return false;
    }
    let path = Path::new(raw);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return false;
            }
        }
    }
    true
}

fn guess_content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn binary_response(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response {
    let mut resp = (status, body).into_response();
    if let Ok(val) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, val);
    }
    resp
}
