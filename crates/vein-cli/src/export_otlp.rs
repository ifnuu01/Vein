//! OTLP/JSON trace export (`GET /api/export/otlp` and `vein export-otlp`).

use crate::capture::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};
use crate::daemon::ApiState;
use crate::report::write_atomic;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use vein_core::otlp::export_otlp_traces_json;
use vein_store::{SqliteStore, Store};

/// Query parameters for `GET /api/export/otlp` (accepts both `capture_id` and `capture`).
#[derive(Deserialize)]
pub(crate) struct ExportOtlpQuery {
    capture_id: Option<String>,
    capture: Option<String>,
}

/// Axum handler for `GET /api/export/otlp?capture_id=<id>`.
pub(crate) async fn handle_export_otlp(
    State(state): State<ApiState>,
    Query(q): Query<ExportOtlpQuery>,
) -> Response {
    if state.settlement.flush().await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "settlement unavailable" })),
        )
            .into_response();
    }

    let cap_id = q
        .capture_id
        .as_deref()
        .or(q.capture.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let Some(cap_id) = cap_id else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "capture_id parameter is required" })),
        )
            .into_response();
    };

    let store = Arc::clone(&state.store);
    let res = tokio::task::spawn_blocking(move || build_otlp_from_store(&*store, &cap_id)).await;

    match res {
        Ok(Ok(Some(payload))) => Json(payload).into_response(),
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "capture not found" })),
        )
            .into_response(),
        Ok(Err(_)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    }
}

/// Executes `vein export-otlp <capture> [--output <path>]`.
pub async fn run_export_otlp_command(
    start_dir: &Path,
    capture: &str,
    output: Option<&Path>,
) -> Result<String, String> {
    let cap_trimmed = capture.trim();
    if cap_trimmed.is_empty() {
        return Err("capture ID must not be empty".to_owned());
    }

    let payload = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/export/otlp", info.ports.ui);
        let resp = client
            .get(&url)
            .query(&[("capture_id", cap_trimmed)])
            .header(AUTHORIZATION, format!("Bearer {}", info.token))
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<Value>(resp).await?
    } else {
        let dir_owned = start_dir.to_path_buf();
        let cap_owned = cap_trimmed.to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(db_path) = existing_db_path(&dir_owned) else {
                return Err("no `.vein/vein.db` found in workspace".to_owned());
            };
            let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
            build_otlp_from_store(&store, &cap_owned)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("capture `{cap_owned}` not found"))
        })
        .await
        .map_err(|e| e.to_string())??
    };

    let json_text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    if let Some(out_path) = output {
        write_atomic(out_path, json_text.as_bytes()).await?;
        Ok(format!("wrote OTLP traces to `{}`", out_path.display()))
    } else {
        Ok(json_text)
    }
}

fn build_otlp_from_store(
    store: &dyn Store,
    capture_id: &str,
) -> Result<Option<Value>, vein_store::StoreError> {
    let Some(data) = store.load_capture_trace_data(capture_id)? else {
        return Ok(None);
    };
    Ok(Some(export_otlp_traces_json(
        &data.capture,
        &data.requests,
        &data.queries,
        &data.findings,
    )))
}
