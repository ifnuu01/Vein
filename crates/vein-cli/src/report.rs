//! Markdown + Mermaid report generator, `GET /api/report`, and `vein report` CLI command.

use crate::capture::{build_cli_client, existing_db_path, resolve_live_daemon_async};
use crate::daemon::ApiState;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header::CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use vein_core::compare::{CompareOutput, FindingDiffItem, compare_captures};
use vein_core::event::{Capture, Finding};
use vein_core::rules::{AuditPack, rule_meta};
use vein_store::{RequestListQuery, SqliteStore, Store};

const MAX_MERMAID_STEPS: usize = 30;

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

/// Handler for `GET /api/report?capture=<id>[&vs=<id>][&format=markdown|json]`.
pub(crate) async fn handle_report(
    State(state): State<ApiState>,
    Query(q): Query<ReportQuery>,
) -> Response {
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
    let as_json = matches!(
        q.format.as_deref().map(str::trim),
        Some(f) if f.eq_ignore_ascii_case("json")
    );

    let store = Arc::clone(&state.store);
    let result =
        tokio::task::spawn_blocking(move || build_report_data(&*store, &cap_id, vs_id.as_deref()))
            .await;

    match result {
        Ok(Ok(ReportPayload::Compare { diff, markdown })) => {
            if as_json {
                Json(json!({ "compare": diff, "markdown": markdown })).into_response()
            } else {
                markdown_response(&markdown)
            }
        }
        Ok(Ok(ReportPayload::Single {
            capture,
            findings,
            markdown,
        })) => {
            if as_json {
                Json(SingleReportJson {
                    capture,
                    markdown,
                    findings_count: findings.len(),
                })
                .into_response()
            } else {
                markdown_response(&markdown)
            }
        }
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

/// Executes `vein report <capture> [--vs <capture>] [--output <path>]`.
pub async fn run_report_command(
    start_dir: &Path,
    capture: &str,
    vs: Option<&str>,
    output: Option<&Path>,
) -> Result<String, String> {
    let markdown = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/report", info.ports.ui);
        let mut params = vec![("capture", capture), ("format", "markdown")];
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
            match build_report_data(&store, &cap_owned, vs_owned.as_deref()) {
                Ok(ReportPayload::Compare { markdown, .. })
                | Ok(ReportPayload::Single { markdown, .. }) => Ok(markdown),
                Err(ReportErr::NotFound(m)) => Err(m),
                Err(ReportErr::Internal) => Err("failed to build report".to_owned()),
            }
        })
        .await
        .map_err(|e| e.to_string())??
    };

    if let Some(out_path) = output {
        write_atomic(out_path, markdown.as_bytes()).await?;
        Ok(format!("wrote report to `{}`", out_path.display()))
    } else {
        Ok(markdown)
    }
}

enum ReportPayload {
    Compare {
        diff: Box<CompareOutput>,
        markdown: String,
    },
    Single {
        capture: Capture,
        findings: Vec<Finding>,
        markdown: String,
    },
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
        let markdown = render_compare_report_markdown(&diff, mermaid.as_deref());
        Ok(ReportPayload::Compare {
            diff: Box::new(diff),
            markdown,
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
        let markdown = render_single_capture_report_markdown(
            &capture,
            snap.requests.len(),
            &findings,
            mermaid.as_deref(),
        );
        Ok(ReportPayload::Single {
            capture,
            findings,
            markdown,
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

/// Renders an honest Markdown comparison report sourced strictly from [`CompareOutput`].
#[must_use]
pub fn render_compare_report_markdown(diff: &CompareOutput, mermaid: Option<&str>) -> String {
    let t = &diff.totals;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Vein report: `{}` vs `{}`\n",
        diff.before.label, diff.after.label
    );
    let _ = writeln!(out, "| | Before | After |");
    let _ = writeln!(out, "| :--- | ---: | ---: |");
    let _ = writeln!(
        out,
        "| Requests | {} | {} |",
        t.before_requests, t.after_requests
    );
    let _ = writeln!(
        out,
        "| Avg SQL / request | {:.2} | {:.2} |",
        t.before_avg_queries_per_req, t.after_avg_queries_per_req
    );
    let _ = writeln!(
        out,
        "| p95 DB time | {} ms | {} ms |\n",
        t.before_p95_db_ms, t.after_p95_db_ms
    );

    append_diff_section(&mut out, "Resolved", &diff.findings_resolved);
    append_diff_section(&mut out, "Open (still present)", &diff.findings_open);
    append_diff_section(&mut out, "Not tested in After", &diff.findings_untested);
    append_diff_section(&mut out, "New regressions", &diff.findings_new);

    if !diff.only_in_after.is_empty() {
        let _ = writeln!(out, "## Only in After ({})", diff.only_in_after.len());
        for ep in &diff.only_in_after {
            let _ = writeln!(out, "- `{ep}`");
        }
        out.push('\n');
    }

    append_audit_pack_breakdown(
        &mut out,
        diff.findings_open
            .iter()
            .chain(diff.findings_new.iter())
            .map(|item| item.rule_id.as_str()),
    );

    if let Some(m) = mermaid {
        let _ = writeln!(out, "## Flow sequence\n\n{m}\n");
    }

    let is_clean =
        t.findings_open_count == 0 && t.findings_untested_count == 0 && t.findings_new_count == 0;
    if is_clean {
        let _ = writeln!(out, "**Verdict:** clean.");
    } else {
        let _ = writeln!(
            out,
            "**Verdict:** not clean: {} open, {} not tested, {} new.",
            t.findings_open_count, t.findings_untested_count, t.findings_new_count
        );
    }

    out
}

/// Renders a Markdown audit report for a single capture window.
#[must_use]
pub fn render_single_capture_report_markdown(
    capture: &Capture,
    request_count: usize,
    findings: &[Finding],
    mermaid: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Vein capture report: `{}` (`{}`)\n",
        capture.label, capture.id
    );
    let _ = writeln!(out, "- Requests: {request_count}");
    let _ = writeln!(out, "- Findings: {}\n", findings.len());

    if findings.is_empty() {
        out.push_str("## Findings (0)\n- None\n\n");
    } else {
        let _ = writeln!(out, "## Findings ({})", findings.len());
        for f in findings {
            let _ = writeln!(
                out,
                "- `{}` ({}) on `{}`: {}",
                f.rule_id,
                f.class.as_str(),
                f.endpoint(),
                f.summary
            );
        }
        out.push('\n');
    }

    append_audit_pack_breakdown(&mut out, findings.iter().map(|f| f.rule_id.as_str()));

    if let Some(m) = mermaid {
        let _ = writeln!(out, "## Flow sequence\n\n{m}\n");
    }

    if findings.is_empty() {
        out.push_str("**Verdict:** clean.\n");
    } else {
        let _ = writeln!(out, "**Verdict:** not clean: {} findings.", findings.len());
    }
    out
}

fn append_audit_pack_breakdown<'a>(out: &mut String, rule_ids: impl IntoIterator<Item = &'a str>) {
    const PACKS: [AuditPack; 5] = [
        AuditPack::Security,
        AuditPack::Integrity,
        AuditPack::Performance,
        AuditPack::Hygiene,
        AuditPack::AiAgentic,
    ];
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut standards: HashMap<&'static str, BTreeSet<&'static str>> = HashMap::new();

    for id in rule_ids {
        let Some(meta) = rule_meta(id) else {
            continue;
        };
        let key = meta.pack.as_str();
        *counts.entry(key).or_insert(0) += 1;
        standards.entry(key).or_default().extend(meta.standards);
    }

    out.push_str("## Audit Pack Breakdown\n\n");
    out.push_str("| Pack | Findings | Standards Impacted |\n");
    out.push_str("| :--- | ---: | :--- |\n");
    for pack in PACKS {
        let key = pack.as_str();
        let count = counts.get(key).copied().unwrap_or(0);
        let tags = standards
            .get(key)
            .filter(|set| !set.is_empty())
            .map_or_else(
                || "–".to_owned(),
                |set| set.iter().copied().collect::<Vec<_>>().join(", "),
            );
        let _ = writeln!(out, "| {} | {count} | {tags} |", pack.label());
    }
    out.push('\n');
}

fn append_diff_section(out: &mut String, title: &str, items: &[FindingDiffItem]) {
    let _ = writeln!(out, "## {title} ({})", items.len());
    if items.is_empty() {
        out.push_str("- None\n\n");
        return;
    }
    for item in items {
        let _ = writeln!(
            out,
            "- `{}` ({}) on `{}`: {}",
            item.rule_id,
            item.class.as_str(),
            item.endpoint,
            item.summary
        );
    }
    out.push('\n');
}

fn markdown_response(markdown: &str) -> Response {
    let mut resp = (StatusCode::OK, markdown.to_owned()).into_response();
    if let Ok(val) = HeaderValue::from_str("text/markdown; charset=utf-8") {
        resp.headers_mut().insert(CONTENT_TYPE, val);
    }
    resp
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let target = path.to_path_buf();
    let data = bytes.to_vec();
    tokio::task::spawn_blocking(move || {
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = target.with_extension("md.tmp");
        std::fs::write(&tmp, &data).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &target).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests;
