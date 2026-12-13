//! Opt-in read-only `EXPLAIN (FORMAT JSON)` handler (`POST /api/explain`) and `vein explain` CLI.

mod pg_wire;

use crate::capture::{build_cli_client, parse_api_response, resolve_live_daemon_async};
use crate::daemon::ApiState;
use crate::workspace::Workspace;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use pg_wire::run_postgres_explain;
use reqwest::header::AUTHORIZATION;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use vein_core::config::TlsMode;
use vein_core::explain::{ExplainSeqScan, validate_explainable_select};
use vein_mcp::bridge::discover_workspace_root;

/// Request body for `POST /api/explain`.
#[derive(Debug, Deserialize)]
pub(crate) struct ExplainRequestBody {
    pub sql: String,
}

/// JSON response returned by `POST /api/explain` and `vein explain --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainResponse {
    pub sql: String,
    pub total_cost: f64,
    pub seq_scans: Vec<ExplainSeqScan>,
    pub has_seq_scan_warning: bool,
    pub recommendation: Option<String>,
    pub raw_plan: Value,
}

pub(super) enum ExplainExecError {
    Unavailable(String),
    QueryError(String),
}

/// Axum handler for `POST /api/explain`.
pub(crate) async fn handle_explain(
    State(state): State<ApiState>,
    Json(body): Json<ExplainRequestBody>,
) -> Response {
    let validated_sql = match validate_explainable_select(&body.sql) {
        Ok(sql) => sql,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, &msg),
    };

    let root_dir = state.workspace.root_dir.clone();
    let fallback_upstream = state.workspace.config.upstream.clone();
    let upstream = tokio::task::spawn_blocking(move || match Workspace::load_config(&root_dir) {
        Ok((cfg, Some(_))) => Ok(cfg.upstream),
        Ok((_, None)) => Ok(fallback_upstream),
        Err(err) => Err(err.to_string()),
    })
    .await;

    let upstream = match upstream {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(msg)) => return error_response(StatusCode::SERVICE_UNAVAILABLE, &msg),
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to load workspace configuration",
            );
        }
    };

    if upstream.tls == TlsMode::Require {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "read-only EXPLAIN requires plain TCP upstream; upstream.tls=require is unsupported",
        );
    }

    let Some(pg_url) = upstream
        .postgres
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream.postgres is not configured in vein.yml",
        );
    };

    match run_postgres_explain(pg_url, &validated_sql).await {
        Ok(resp) => Json(resp).into_response(),
        Err(ExplainExecError::Unavailable(msg)) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, &msg)
        }
        Err(ExplainExecError::QueryError(msg)) => error_response(StatusCode::BAD_REQUEST, &msg),
    }
}

/// Executes `vein explain <sql> [--json]` via live daemon or directly against `upstream.postgres`.
pub async fn run_explain_command(
    start_dir: &Path,
    sql: &str,
    json_out: bool,
) -> Result<String, String> {
    let validated = validate_explainable_select(sql)?;

    let result = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/explain", info.ports.ui);
        let resp = client
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", info.token))
            .json(&json!({ "sql": validated }))
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<ExplainResponse>(resp).await?
    } else {
        let ws_root = discover_workspace_root(start_dir).workspace_root;
        let (cfg, _) = Workspace::load_config(&ws_root).map_err(|e| e.to_string())?;
        if cfg.upstream.tls == TlsMode::Require {
            return Err(
                "read-only EXPLAIN requires plain TCP upstream; upstream.tls=require is unsupported"
                    .to_owned(),
            );
        }
        let pg_url = cfg
            .upstream
            .postgres
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upstream.postgres is not configured in vein.yml".to_owned())?;
        run_postgres_explain(pg_url, &validated)
            .await
            .map_err(|err| match err {
                ExplainExecError::Unavailable(m) | ExplainExecError::QueryError(m) => m,
            })?
    };

    if json_out {
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())
    } else {
        Ok(format_explain_human(&result))
    }
}

fn format_explain_human(res: &ExplainResponse) -> String {
    let mut lines = vec![
        format!("SQL: {}", res.sql),
        format!("Total Cost: {:.2}", res.total_cost),
        format!("Seq Scans: {}", res.seq_scans.len()),
    ];
    for scan in &res.seq_scans {
        let filter = scan.filter.as_deref().unwrap_or("<none>");
        lines.push(format!(
            "  - {} (rows={}, cost={:.2}, filter={filter})",
            scan.relation, scan.estimated_rows, scan.total_cost
        ));
    }
    if let Some(rec) = &res.recommendation {
        lines.push(format!("Recommendation: {rec}"));
    }
    lines.join("\n")
}

fn error_response(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}
