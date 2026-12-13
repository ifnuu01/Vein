//! Markdown, Mermaid, and single-file HTML report generator, `GET /api/report`, and `vein report`.

mod html;
mod markdown;

pub use html::{escape_html, render_compare_report_html, render_single_capture_report_html};
pub use markdown::{render_compare_report_markdown, render_single_capture_report_markdown};

use crate::capture::{build_cli_client, existing_db_path, resolve_live_daemon_async};
use crate::daemon::ApiState;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vein_core::compare::{CompareOutput, compare_captures};
use vein_core::event::{Capture, Finding};
use vein_store::{RequestListQuery, SqliteStore, Store};

const MAX_MERMAID_STEPS: usize = 30;

/// Output format for `vein report --format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormatArg {
    Markdown,
    Html,
}

impl ReportFormatArg {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Html => "html",
        }
    }
}

#[derive(Clone, Copy)]
enum ApiReportFormat {
    Markdown,
    Html,
    Json,
}

impl ApiReportFormat {
    fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Markdown),
            Some(s) if s.eq_ignore_ascii_case("markdown") => Ok(Self::Markdown),
            Some(s) if s.eq_ignore_ascii_case("html") => Ok(Self::Html),
            Some(s) if s.eq_ignore_ascii_case("json") => Ok(Self::Json),
            Some(other) => Err(format!(
                "invalid report format `{other}`; expected markdown, html, or json"
            )),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ReportQuery {
    capture: String,
    vs: Option<String>,
    format: Option<String>,
}

#[derive(Serialize)]
struct SingleReportJson {
    capture: Capture,
    markdown: String,
    findings_count: usize,
}

/// Handler for `GET /api/report?capture=<id>[&vs=<id>][&format=markdown|html|json]`.
pub(crate) async fn handle_report(
    State(state): State<ApiState>,
    Query(q): Query<ReportQuery>,
) -> Response {
    let format = match ApiReportFormat::parse(q.format.as_deref()) {
        Ok(f) => f,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    if state.settlement.flush().await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "settlement unavailable" })),
        )
            .into_response();
    }

    let cap_id = q.capture.trim().to_owned();
    if cap_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "capture parameter is required" })),
        )
            .into_response();
    }
    let vs_id =
        q.vs.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

    let store = Arc::clone(&state.store);
    let result =
        tokio::task::spawn_blocking(move || build_report_data(&*store, &cap_id, vs_id.as_deref()))
            .await;

    match result {
        Ok(Ok(payload)) => match format {
            ApiReportFormat::Json => payload.into_json_response(),
            ApiReportFormat::Markdown => {
                text_response("text/markdown; charset=utf-8", payload.render_markdown())
            }
            ApiReportFormat::Html => {
                text_response("text/html; charset=utf-8", payload.render_html())
            }
        },
        Ok(Err(ReportErr::NotFound(msg))) => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
        }
        Ok(Err(ReportErr::Internal)) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    }
}

/// Executes `vein report <capture> [--vs <capture>] [--format markdown|html] [--output <path>]`.
pub async fn run_report_command(
    start_dir: &Path,
    capture: &str,
    vs: Option<&str>,
    format: ReportFormatArg,
    output: Option<&Path>,
) -> Result<String, String> {
    let rendered = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/report", info.ports.ui);
        let mut params = vec![("capture", capture), ("format", format.as_str())];
        if let Some(vs_id) = vs {
            params.push(("vs", vs_id));
        }
        let resp = client
            .get(&url)
            .query(&params)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", info.token),
            )
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("daemon returned HTTP {status}: {body}"));
        }
        resp.text().await.map_err(|e| e.to_string())?
    } else {
        let dir_owned = start_dir.to_path_buf();
        let cap_owned = capture.to_owned();
        let vs_owned = vs.map(ToOwned::to_owned);
        tokio::task::spawn_blocking(move || {
            let Some(db_path) = existing_db_path(&dir_owned) else {
                return Err("no `.vein/vein.db` found in workspace".to_owned());
            };
            let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
            let payload = match build_report_data(&store, &cap_owned, vs_owned.as_deref()) {
                Ok(p) => p,
                Err(ReportErr::NotFound(m)) => return Err(m),
                Err(ReportErr::Internal) => return Err("failed to build report".to_owned()),
            };
            Ok(match format {
                ReportFormatArg::Markdown => payload.render_markdown(),
                ReportFormatArg::Html => payload.render_html(),
            })
        })
        .await
        .map_err(|e| e.to_string())??
    };

    if let Some(out_path) = output {
        write_atomic(out_path, rendered.as_bytes()).await?;
        Ok(format!("wrote report to `{}`", out_path.display()))
    } else {
        Ok(rendered)
    }
}

enum ReportPayload {
    Compare {
        diff: Box<CompareOutput>,
        mermaid: Option<String>,
    },
    Single {
        capture: Capture,
        request_count: usize,
        findings: Vec<Finding>,
        mermaid: Option<String>,
    },
}

impl ReportPayload {
    fn render_markdown(&self) -> String {
        match self {
            Self::Compare { diff, mermaid } => {
                render_compare_report_markdown(diff, mermaid.as_deref())
            }
            Self::Single {
                capture,
                request_count,
                findings,
                mermaid,
            } => render_single_capture_report_markdown(
                capture,
                *request_count,
                findings,
                mermaid.as_deref(),
            ),
        }
    }

    fn render_html(&self) -> String {
        match self {
            Self::Compare { diff, mermaid } => render_compare_report_html(diff, mermaid.as_deref()),
            Self::Single {
                capture,
                request_count,
                findings,
                mermaid,
            } => render_single_capture_report_html(
                capture,
                *request_count,
                findings,
                mermaid.as_deref(),
            ),
        }
    }

    fn into_json_response(self) -> Response {
        let markdown = self.render_markdown();
        match self {
            Self::Compare { diff, .. } => {
                Json(json!({ "compare": diff, "markdown": markdown })).into_response()
            }
            Self::Single {
                capture, findings, ..
            } => Json(SingleReportJson {
                capture,
                markdown,
                findings_count: findings.len(),
            })
            .into_response(),
        }
    }
}

enum ReportErr {
    NotFound(String),
    Internal,
}

fn build_report_data(
    store: &dyn Store,
    capture_id: &str,
    vs_id: Option<&str>,
) -> Result<ReportPayload, ReportErr> {
    if let Some(after_id) = vs_id {
        let before_snap = store
            .load_capture_snapshot(capture_id)
            .map_err(|_| ReportErr::Internal)?
            .ok_or_else(|| ReportErr::NotFound(format!("capture `{capture_id}` not found")))?;
        let after_snap = store
            .load_capture_snapshot(after_id)
            .map_err(|_| ReportErr::Internal)?
            .ok_or_else(|| ReportErr::NotFound(format!("capture `{after_id}` not found")))?;

        let diff = compare_captures(&before_snap, &after_snap);
        let mermaid =
            build_mermaid_for_capture(store, after_id).map_err(|_| ReportErr::Internal)?;
        Ok(ReportPayload::Compare {
            diff: Box::new(diff),
            mermaid,
        })
    } else {
        let capture = store
            .get_capture(capture_id)
            .map_err(|_| ReportErr::Internal)?
            .ok_or_else(|| ReportErr::NotFound(format!("capture `{capture_id}` not found")))?;
        let findings = store
            .list_findings_filtered(Some(capture_id), None)
            .map_err(|_| ReportErr::Internal)?;
        let snap = store
            .load_capture_snapshot(capture_id)
            .map_err(|_| ReportErr::Internal)?
            .ok_or_else(|| ReportErr::NotFound(format!("capture `{capture_id}` not found")))?;
        let mermaid =
            build_mermaid_for_capture(store, capture_id).map_err(|_| ReportErr::Internal)?;
        Ok(ReportPayload::Single {
            capture,
            request_count: snap.requests.len(),
            findings,
            mermaid,
        })
    }
}

fn build_mermaid_for_capture(
    store: &dyn Store,
    capture_id: &str,
) -> Result<Option<String>, vein_store::StoreError> {
    let page = store.list_requests_page(&RequestListQuery {
        capture_id: Some(capture_id.to_owned()),
        include_noise: false,
        limit: Some(MAX_MERMAID_STEPS.saturating_add(50)),
        ..RequestListQuery::default()
    })?;
    if page.items.is_empty() {
        return Ok(None);
    }

    // `list_requests_page` returns newest-first; reverse to chronological execution order.
    let mut items = page.items;
    items.reverse();

    let mut out =
        String::from("```mermaid\nsequenceDiagram\n    participant App\n    participant DB\n");
    for item in items.iter().take(MAX_MERMAID_STEPS) {
        let ep = sanitize_mermaid_text(&item.endpoint);
        let _ = writeln!(
            out,
            "    App->>DB: {} ({} SQL, {} ms, HTTP {})",
            ep, item.query_count, item.db_total_ms, item.status
        );
    }
    if items.len() > MAX_MERMAID_STEPS {
        let remaining = items.len().saturating_sub(MAX_MERMAID_STEPS);
        let _ = writeln!(out, "    Note over App,DB: ... {remaining} more");
    }
    out.push_str("```");
    Ok(Some(out))
}

fn sanitize_mermaid_text(raw: &str) -> String {
    raw.replace(['\r', '\n', ';'], " ")
}

fn text_response(content_type: &str, body: String) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    if let Ok(val) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, val);
    }
    resp
}

pub(crate) async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let target = path.to_path_buf();
    let data = bytes.to_vec();
    tokio::task::spawn_blocking(move || {
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut tmp_os = target.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp = PathBuf::from(tmp_os);
        std::fs::write(&tmp, &data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &target).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests;
