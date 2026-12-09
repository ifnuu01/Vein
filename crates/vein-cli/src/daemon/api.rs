//! Token-authenticated Axum HTTP API server for the Vein daemon.

use super::{ApiState, DaemonStatusResponse};
use crate::mcp::mcp_and_query_routes;
use crate::settlement::{SettlementError, SettlementReport};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vein_core::redact::redact_url_credentials;

const API_BODY_LIMIT_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

pub(super) fn spawn_api_server(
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

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    Some(token.trim().to_owned())
}

fn extract_header_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("x-vein-token")?.to_str().ok()?;
    Some(raw.trim().to_owned())
}

fn extract_cookie_token(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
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
