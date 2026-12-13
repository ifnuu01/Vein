//! `vein check` CI gate command, offline/daemon evaluation, and `GET /api/check` handler.

use crate::capture::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};
use crate::daemon::ApiState;
use crate::findings::SeverityArg;
use crate::ui_server::routes::parse_rule_class_param;
use crate::workspace::Workspace;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use serde_json::json;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use vein_core::budget::{CheckReport, evaluate_budgets};
use vein_core::compare::compare_captures;
use vein_core::config::BudgetsConfig;
use vein_core::event::RuleClass;
use vein_mcp::bridge::discover_workspace_root;
use vein_store::{SqliteStore, Store};

/// Result of running `vein check`, separating formatted output from pass/fail exit status.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub passed: bool,
    pub output: String,
}

#[derive(Deserialize)]
pub(crate) struct CheckApiQuery {
    pub capture_id: Option<String>,
    pub baseline_id: Option<String>,
    pub fail_on: Option<String>,
}

enum CheckEvalError {
    NotFound(String),
    Internal(String),
}

/// Executes `vein check [--capture <id>] [--baseline <id>] [--fail-on <class>] [--json|--markdown]`.
pub async fn run_check_command(
    start_dir: &Path,
    capture_id: Option<&str>,
    baseline_id: Option<&str>,
    fail_on: Option<SeverityArg>,
    json_out: bool,
    markdown_out: bool,
) -> Result<CheckOutcome, String> {
    if json_out && markdown_out {
        return Err("cannot combine `--json` and `--markdown`".to_owned());
    }

    let fail_on_class = fail_on.map(SeverityArg::into_rule_class);
    let report = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/check", info.ports.ui);
        let mut req = client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", info.token));
        if let Some(cid) = capture_id {
            req = req.query(&[("capture_id", cid)]);
        }
        if let Some(bid) = baseline_id {
            req = req.query(&[("baseline_id", bid)]);
        }
        if let Some(cls) = fail_on_class {
            req = req.query(&[("fail_on", cls.as_str())]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<CheckReport>(resp).await?
    } else {
        evaluate_check_offline(
            start_dir,
            capture_id.map(str::to_owned),
            baseline_id.map(str::to_owned),
            fail_on_class,
        )
        .await?
    };

    let output = if json_out {
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    } else if markdown_out {
        format_check_markdown(&report)
    } else {
        format_check_human(&report)
    };

    Ok(CheckOutcome {
        passed: report.passed,
        output,
    })
}

/// Axum handler backing `GET /api/check`.
pub(crate) async fn handle_api_check(state: &ApiState, q: CheckApiQuery) -> Response {
    if state.settlement.flush().await.is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "settlement unavailable" })),
        )
            .into_response();
    }

    let fail_on = match q
        .fail_on
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match parse_rule_class_param(raw) {
            Ok(c) => Some(c),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid fail_on `{raw}`; expected critical, high, or performance") })),
                )
                    .into_response();
            }
        },
    };

    let store = Arc::clone(&state.store);
    let root_dir = state.workspace.root_dir.clone();
    let fallback_budgets = state.workspace.config.budgets.clone();
    let capture_id = q.capture_id;
    let baseline_id = q.baseline_id;

    let res = tokio::task::spawn_blocking(move || {
        let budgets = match Workspace::load_config(&root_dir) {
            Ok((cfg, Some(_))) => cfg.budgets,
            Ok((_, None)) => fallback_budgets,
            Err(err) => return Err(CheckEvalError::Internal(err.to_string())),
        };
        evaluate_check_sync(
            &*store,
            &budgets,
            capture_id.as_deref(),
            baseline_id.as_deref(),
            fail_on,
        )
    })
    .await;

    match res {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(CheckEvalError::NotFound(msg))) => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
        }
        Ok(Err(CheckEvalError::Internal(_))) | Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "internal server error" })),
        )
            .into_response(),
    }
}

async fn evaluate_check_offline(
    start_dir: &Path,
    capture_id: Option<String>,
    baseline_id: Option<String>,
    fail_on: Option<RuleClass>,
) -> Result<CheckReport, String> {
    let dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Some(db_path) = existing_db_path(&dir_owned) else {
            return Err("no `.vein/vein.db` found in workspace".to_owned());
        };
        let ws_root = db_path
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| discover_workspace_root(&dir_owned).workspace_root);
        let (cfg, _) = Workspace::load_config(&ws_root).map_err(|e| e.to_string())?;
        let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;

        evaluate_check_sync(
            &store,
            &cfg.budgets,
            capture_id.as_deref(),
            baseline_id.as_deref(),
            fail_on,
        )
        .map_err(|err| match err {
            CheckEvalError::NotFound(m) | CheckEvalError::Internal(m) => m,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

fn evaluate_check_sync(
    store: &dyn Store,
    budgets: &BudgetsConfig,
    capture_id: Option<&str>,
    baseline_id: Option<&str>,
    fail_on: Option<RuleClass>,
) -> Result<CheckReport, CheckEvalError> {
    let resolved_capture_id = match capture_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_owned(),
        None => {
            let latest = store
                .list_captures(1)
                .map_err(|e| CheckEvalError::Internal(e.to_string()))?;
            let Some(cap) = latest.into_iter().next() else {
                return Err(CheckEvalError::NotFound(
                    "no captures found in workspace".to_owned(),
                ));
            };
            cap.id
        }
    };

    let target_snap = store
        .load_capture_snapshot(&resolved_capture_id)
        .map_err(|e| CheckEvalError::Internal(e.to_string()))?
        .ok_or_else(|| {
            CheckEvalError::NotFound(format!("capture `{resolved_capture_id}` not found"))
        })?;

    let baseline_diff = match baseline_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base_id) => {
            let base_snap = store
                .load_capture_snapshot(base_id)
                .map_err(|e| CheckEvalError::Internal(e.to_string()))?
                .ok_or_else(|| {
                    CheckEvalError::NotFound(format!("capture `{base_id}` not found"))
                })?;
            Some(compare_captures(&base_snap, &target_snap))
        }
        None => None,
    };

    Ok(evaluate_budgets(
        &target_snap,
        budgets,
        fail_on,
        baseline_diff.as_ref(),
    ))
}

/// Formats [`CheckReport`] as a concise human-readable CLI report.
#[must_use]
pub fn format_check_human(report: &CheckReport) -> String {
    let mut lines = vec![report.summary.clone()];
    if let Some(threshold) = report.fail_on {
        lines.push(format!("fail_on: {}", threshold.as_str()));
    }
    if let Some(base) = report.baseline_id.as_deref() {
        lines.push(format!(
            "baseline: {base} (new_regressions={})",
            report.new_regressions_count
        ));
    }
    if !report.failing_findings.is_empty() {
        lines.push("failing findings:".to_owned());
        for f in &report.failing_findings {
            lines.push(format!(
                "  [{}] {} on `{}`: {}",
                f.class.as_str().to_ascii_uppercase(),
                f.rule_id,
                f.endpoint(),
                f.summary
            ));
        }
    }
    if !report.violations.is_empty() {
        lines.push("budget violations:".to_owned());
        for v in &report.violations {
            lines.push(format!("  {}", v.message));
        }
    }
    lines.join("\n")
}

/// Formats [`CheckReport`] as Markdown for CI PR comments or step summaries.
#[must_use]
pub fn format_check_markdown(report: &CheckReport) -> String {
    let mut out = String::new();
    let status = if report.passed { "PASS" } else { "FAIL" };
    let _ = writeln!(out, "# Vein Check: {status}\n");
    let _ = writeln!(out, "- **Capture:** `{}`", report.capture_id);
    if let Some(base) = report.baseline_id.as_deref() {
        let _ = writeln!(
            out,
            "- **Baseline:** `{base}` ({} new regression(s))",
            report.new_regressions_count
        );
    }
    if let Some(threshold) = report.fail_on {
        let _ = writeln!(out, "- **Fail threshold:** `{}`", threshold.as_str());
    }
    let _ = writeln!(out, "- **Summary:** {}\n", report.summary);

    if !report.failing_findings.is_empty() {
        let _ = writeln!(
            out,
            "## Failing Findings ({})\n",
            report.failing_findings.len()
        );
        for f in &report.failing_findings {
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

    if !report.violations.is_empty() {
        let _ = writeln!(out, "## Budget Violations ({})\n", report.violations.len());
        let _ = writeln!(out, "| Route | Metric | Limit | Actual |");
        let _ = writeln!(out, "| :--- | :--- | ---: | ---: |");
        for v in &report.violations {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {:.2} |",
                v.route, v.metric, v.limit, v.actual
            );
        }
        out.push('\n');
    }

    out
}
