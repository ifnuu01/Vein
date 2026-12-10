//! `vein compare <before> <after> [--json]` CLI command and human-readable formatter.

use crate::capture::{
    build_cli_client, existing_db_path, parse_api_response, resolve_live_daemon_async,
};
use reqwest::header::AUTHORIZATION;
use std::path::Path;
use vein_core::compare::{CompareOutput, RoutePresence, compare_captures};
use vein_store::{SqliteStore, Store};

/// Executes `vein compare <before> <after> [--json]`.
pub async fn run_compare_command(
    start_dir: &Path,
    before: &str,
    after: &str,
    json_out: bool,
) -> Result<String, String> {
    let diff = if let Some(info) = resolve_live_daemon_async(start_dir).await {
        let client = build_cli_client()?;
        let url = format!("http://127.0.0.1:{}/api/compare", info.ports.ui);
        let resp = client
            .get(&url)
            .query(&[("before", before), ("after", after)])
            .header(AUTHORIZATION, format!("Bearer {}", info.token))
            .send()
            .await
            .map_err(|e| format!("failed to contact daemon: {e}"))?;
        parse_api_response::<CompareOutput>(resp).await?
    } else {
        compare_offline(start_dir, before.to_owned(), after.to_owned()).await?
    };

    if json_out {
        serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())
    } else {
        Ok(format_compare_output(&diff))
    }
}

async fn compare_offline(
    start_dir: &Path,
    before_id: String,
    after_id: String,
) -> Result<CompareOutput, String> {
    let start_dir_owned = start_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let Some(db_path) = existing_db_path(&start_dir_owned) else {
            return Err("no `.vein/vein.db` found in workspace".to_owned());
        };
        let store = SqliteStore::open(&db_path).map_err(|e| e.to_string())?;
        let before_snap = store
            .load_capture_snapshot(&before_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("capture `{before_id}` not found"))?;
        let after_snap = store
            .load_capture_snapshot(&after_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("capture `{after_id}` not found"))?;
        Ok(compare_captures(&before_snap, &after_snap))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Formats [`CompareOutput`] into a readable CLI summary.
#[must_use]
pub fn format_compare_output(diff: &CompareOutput) -> String {
    let mut lines = vec![format!(
        "compare {} (`{}`) -> {} (`{}`) [{}]",
        diff.before.capture_id,
        diff.before.label,
        diff.after.capture_id,
        diff.after.label,
        diff.status.as_str()
    )];
    if let Some(msg) = diff.message.as_deref() {
        lines.push(format!("notice: {msg}"));
    }

    let t = &diff.totals;
    lines.push(format!(
        "totals: reqs {} -> {}, queries {} -> {}, avg_q/req {:.2} -> {:.2} ({:+.2}), p95_db {}ms -> {}ms ({:+}ms), p50 {}ms -> {}ms ({:+}ms), max {}ms -> {}ms ({:+}ms), rows_written {} -> {} ({:+})",
        t.before_requests,
        t.after_requests,
        t.before_queries,
        t.after_queries,
        t.before_avg_queries_per_req,
        t.after_avg_queries_per_req,
        t.delta_avg_queries_per_req,
        t.before_p95_db_ms,
        t.after_p95_db_ms,
        t.delta_p95_db_ms,
        t.before_p50_ms,
        t.after_p50_ms,
        t.delta_p50_ms,
        t.before_max_ms,
        t.after_max_ms,
        t.delta_max_ms,
        t.before_rows_written,
        t.after_rows_written,
        t.delta_rows_written,
    ));
    lines.push(format!(
        "findings: resolved={}, open={}, untested={}, new={}",
        t.findings_resolved_count,
        t.findings_open_count,
        t.findings_untested_count,
        t.findings_new_count
    ));

    if !diff.only_in_before.is_empty() {
        lines.push(format!(
            "only in before: {}",
            diff.only_in_before.join(", ")
        ));
    }
    if !diff.only_in_after.is_empty() {
        lines.push(format!("only in after: {}", diff.only_in_after.join(", ")));
    }

    if !diff.routes.is_empty() {
        lines.push("routes:".to_owned());
        for r in &diff.routes {
            let tag = match r.presence {
                RoutePresence::Both => "",
                RoutePresence::BeforeOnly => " [before-only]",
                RoutePresence::AfterOnly => " [after-only]",
            };
            lines.push(format!(
                "  {}{}  reqs: {}->{}, avg_q/req: {:.2}->{:.2} ({:+.2}), p95_db: {}->{}ms, p50: {}->{}ms, max: {}->{}ms, rows_written: {}->{}, resolved: {}, open: {}, untested: {}, new: {}",
                r.endpoint,
                tag,
                r.before_requests,
                r.after_requests,
                r.before_avg_queries_per_req,
                r.after_avg_queries_per_req,
                r.delta_avg_queries_per_req,
                r.before_p95_db_ms,
                r.after_p95_db_ms,
                r.before_p50_ms,
                r.after_p50_ms,
                r.before_max_ms,
                r.after_max_ms,
                r.before_rows_written,
                r.after_rows_written,
                r.findings_resolved.len(),
                r.findings_open.len(),
                r.findings_untested.len(),
                r.findings_new.len(),
            ));
        }
    }

    lines.join("\n")
}
