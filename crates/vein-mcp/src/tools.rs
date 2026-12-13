//! Implementation of the 8 MCP tools with strict redaction and <= 4 KB pagination.

mod budget;

pub use budget::MAX_ESCAPED_TEXT_BYTES;

use crate::protocol::CallToolResult;
use crate::{
    DEFAULT_CAPTURE_TIMEOUT_SECS, MAX_CAPTURE_TIMEOUT_SECS, McpBackend, McpBackendError,
    McpStatusData,
};
use budget::{
    CompactFinding, compact_finding, fit_compare_page, fit_request_detail, fit_verify_fix,
    pack_items_within_budget, scrub_text, serialize_fitting, truncate_utf8,
};
use serde::Deserialize;
use serde_json::{Value, json};
use vein_core::event::{Capture, RuleClass};
use vein_core::redact::redact_url_credentials;

const DEFAULT_LIST_CAPTURES_LIMIT: usize = 20;
const MAX_LIST_CAPTURES_LIMIT: usize = 100;

#[derive(Debug, Deserialize)]
struct StartCaptureArgs {
    label: String,
    #[serde(default)]
    timeout_s: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GetFindingsArgs {
    #[serde(default)]
    capture_id: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GetRequestArgs {
    request_id: String,
}

#[derive(Debug, Deserialize)]
struct CompareCapturesArgs {
    before: String,
    after: String,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListCapturesArgs {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VerifyFixArgs {
    before_capture_id: String,
    after_capture_id: String,
    #[serde(default)]
    route: Option<String>,
}

/// Dispatches one of the 8 MCP tools and guarantees a redacted response <= 4 KB.
pub async fn call_tool(backend: &dyn McpBackend, name: &str, args: Value) -> CallToolResult {
    let outcome = match name {
        "get_status" => handle_get_status(backend).await,
        "start_capture" => handle_start_capture(backend, args).await,
        "stop_capture" => handle_stop_capture(backend).await,
        "get_findings" => handle_get_findings(backend, args).await,
        "get_request" => handle_get_request(backend, args).await,
        "compare_captures" => handle_compare_captures(backend, args).await,
        "list_captures" => handle_list_captures(backend, args).await,
        "verify_fix" => handle_verify_fix(backend, args).await,
        other => Err(McpBackendError::InvalidInput(format!(
            "unknown tool `{other}`"
        ))),
    };

    match outcome {
        Ok(text) => CallToolResult::text(text),
        Err(err) => CallToolResult::error(scrub_text(&err.to_string(), 600)),
    }
}

async fn handle_get_status(backend: &dyn McpBackend) -> Result<String, McpBackendError> {
    let status = backend.status().await?;
    let payload = build_status_payload(status);
    serialize_fitting(&payload)
}

fn build_status_payload(status: McpStatusData) -> Value {
    json!({
        "daemon_alive": status.daemon_alive,
        "version": status.version,
        "pid": status.pid,
        "workspace_id": status.workspace_id,
        "ports": {
            "http": status.http_port,
            "pg": status.pg_port,
            "ui": status.ui_port,
        },
        "upstream": {
            "app": status.upstream_app.as_deref().map(redact_url_credentials),
            "postgres": status.upstream_postgres.as_deref().map(redact_url_credentials),
            "tls": status.upstream_tls,
        },
        "active_capture": status.active_capture,
        "rolling_buffer_events": status.rolling_buffer_events,
        "rolling_buffer_live_bytes": status.rolling_buffer_live_bytes,
        "sql_parse_failure_count": status.sql_parse_failure_count,
    })
}

async fn handle_start_capture(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: StartCaptureArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    let label = parsed.label.trim();
    if label.is_empty() {
        return Err(McpBackendError::InvalidInput(
            "`label` must not be empty".to_owned(),
        ));
    }
    if label.chars().count() > 200 {
        return Err(McpBackendError::InvalidInput(
            "`label` must be <= 200 characters".to_owned(),
        ));
    }
    let timeout_s = parsed.timeout_s.unwrap_or(DEFAULT_CAPTURE_TIMEOUT_SECS);
    if timeout_s == 0 || timeout_s > MAX_CAPTURE_TIMEOUT_SECS {
        return Err(McpBackendError::InvalidInput(format!(
            "`timeout_s` must be between 1 and {MAX_CAPTURE_TIMEOUT_SECS}"
        )));
    }

    let outcome = backend.start_capture(label, timeout_s).await?;
    let payload = json!({
        "capture_id": outcome.capture.id,
        "label": outcome.capture.label,
        "status": outcome.capture.status,
        "started_ts_ms": outcome.capture.started_ts_ms,
        "timeout_s": outcome.capture.timeout_s,
        "stopped_previous": outcome.stopped_previous,
    });
    serialize_fitting(&payload)
}

async fn handle_stop_capture(backend: &dyn McpBackend) -> Result<String, McpBackendError> {
    let mut summary = backend.stop_capture().await?;
    for route in &mut summary.top_routes {
        route.route = truncate_utf8(&route.route, 140);
    }
    serialize_fitting(&summary)
}

async fn handle_get_findings(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: GetFindingsArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    let min_severity = parsed
        .min_severity
        .as_deref()
        .map(parse_rule_class)
        .transpose()?;
    let offset = parse_cursor(parsed.cursor.as_deref())?;

    let all = backend
        .get_findings(parsed.capture_id.as_deref(), min_severity)
        .await?;
    let total_count = all.len();
    if offset > total_count {
        return Err(McpBackendError::InvalidInput(
            "cursor offset out of bounds".to_owned(),
        ));
    }

    let compact: Vec<CompactFinding> = all.iter().skip(offset).map(compact_finding).collect();
    let (page, has_more) = pack_items_within_budget(&compact, |slice| {
        let next_cursor =
            (offset + slice.len() < total_count).then(|| format!("off:{}", offset + slice.len()));
        json!({
            "capture_id": parsed.capture_id,
            "total_count": total_count,
            "returned_count": slice.len(),
            "next_cursor": next_cursor,
            "findings": slice,
        })
    })?;

    if !has_more && offset + page.len() < total_count {
        return Err(McpBackendError::Internal(
            "unable to fit finding inside MCP response cap".to_owned(),
        ));
    }
    let next_cursor =
        (offset + page.len() < total_count).then(|| format!("off:{}", offset + page.len()));

    serialize_fitting(&json!({
        "capture_id": parsed.capture_id,
        "total_count": total_count,
        "returned_count": page.len(),
        "next_cursor": next_cursor,
        "findings": page,
    }))
}

async fn handle_get_request(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: GetRequestArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    if parsed.request_id.trim().is_empty() {
        return Err(McpBackendError::InvalidInput(
            "`request_id` must not be empty".to_owned(),
        ));
    }

    let Some(detail) = backend.get_request(&parsed.request_id).await? else {
        return Err(McpBackendError::NotFound(format!(
            "request `{}` not found",
            parsed.request_id
        )));
    };

    fit_request_detail(&detail)
}

async fn handle_compare_captures(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: CompareCapturesArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    if parsed.before.trim().is_empty() || parsed.after.trim().is_empty() {
        return Err(McpBackendError::InvalidInput(
            "`before` and `after` must not be empty".to_owned(),
        ));
    }
    let offset = parse_cursor(parsed.cursor.as_deref())?;
    let diff = backend
        .compare_captures(&parsed.before, &parsed.after)
        .await?;

    fit_compare_page(&diff, offset)
}

async fn handle_list_captures(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: ListCapturesArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    let limit = parsed
        .limit
        .unwrap_or(DEFAULT_LIST_CAPTURES_LIMIT)
        .clamp(1, MAX_LIST_CAPTURES_LIMIT);
    let offset = parse_cursor(parsed.cursor.as_deref())?;

    let fetch_limit = offset.saturating_add(limit).saturating_add(1).min(500);
    let mut captures = backend.list_captures(fetch_limit).await?;
    let has_more_beyond_window = captures.len() > offset.saturating_add(limit);
    if offset > captures.len() {
        return Err(McpBackendError::InvalidInput(
            "cursor offset out of bounds".to_owned(),
        ));
    }
    let slice_end = offset.saturating_add(limit).min(captures.len());
    let window: Vec<Capture> = captures.drain(offset..slice_end).collect();

    let (page, truncated_by_budget) = pack_items_within_budget(&window, |items| {
        let has_next = items.len() < window.len() || has_more_beyond_window;
        let next_cursor = has_next.then(|| format!("off:{}", offset + items.len()));
        json!({
            "returned_count": items.len(),
            "next_cursor": next_cursor,
            "captures": items,
        })
    })?;

    let has_next = truncated_by_budget || has_more_beyond_window || page.len() < window.len();
    let next_cursor = has_next.then(|| format!("off:{}", offset + page.len()));
    serialize_fitting(&json!({
        "returned_count": page.len(),
        "next_cursor": next_cursor,
        "captures": page,
    }))
}

async fn handle_verify_fix(
    backend: &dyn McpBackend,
    args: Value,
) -> Result<String, McpBackendError> {
    let parsed: VerifyFixArgs =
        serde_json::from_value(args).map_err(|e| McpBackendError::InvalidInput(e.to_string()))?;
    if parsed.before_capture_id.trim().is_empty() || parsed.after_capture_id.trim().is_empty() {
        return Err(McpBackendError::InvalidInput(
            "`before_capture_id` and `after_capture_id` must not be empty".to_owned(),
        ));
    }
    let out = backend
        .verify_fix(
            parsed.before_capture_id.trim(),
            parsed.after_capture_id.trim(),
            parsed.route.as_deref(),
        )
        .await?;
    fit_verify_fix(&out)
}

fn parse_cursor(cursor: Option<&str>) -> Result<usize, McpBackendError> {
    let Some(raw) = cursor else {
        return Ok(0);
    };
    let Some(rest) = raw.strip_prefix("off:") else {
        return Err(McpBackendError::InvalidInput(format!(
            "invalid cursor `{raw}`"
        )));
    };
    rest.parse::<usize>()
        .map_err(|_| McpBackendError::InvalidInput(format!("invalid cursor `{raw}`")))
}

fn parse_rule_class(raw: &str) -> Result<RuleClass, McpBackendError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(RuleClass::Critical),
        "high" => Ok(RuleClass::High),
        "performance" | "perf" => Ok(RuleClass::Performance),
        other => Err(McpBackendError::InvalidInput(format!(
            "invalid min_severity `{other}`; expected critical, high, or performance"
        ))),
    }
}
