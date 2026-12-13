//! 4 KB budget fitting and compaction helpers for `compare_captures`.

use super::{pack_items_within_budget, scrub_text, serialize_fitting, truncate_utf8};
use crate::McpBackendError;
use serde_json::{Value, json};
use vein_core::budget::VerifyFixOutput;
use vein_core::compare::{CompareOutput, FindingDiffItem, RouteComparison};

pub(in crate::tools) fn fit_compare_page(
    diff: &CompareOutput,
    offset: usize,
) -> Result<String, McpBackendError> {
    if offset > diff.routes.len() {
        return Err(McpBackendError::InvalidInput(
            "cursor offset out of bounds".to_owned(),
        ));
    }

    let compact_routes: Vec<Value> = diff
        .routes
        .iter()
        .skip(offset)
        .map(compact_route_value)
        .collect();
    let compact_resolved: Vec<FindingDiffItem> = diff
        .findings_resolved
        .iter()
        .take(8)
        .map(|item| compact_diff_item(item, 90))
        .collect();
    let compact_new: Vec<FindingDiffItem> = diff
        .findings_new
        .iter()
        .take(8)
        .map(|item| compact_diff_item(item, 90))
        .collect();
    let only_before: Vec<String> = diff
        .only_in_before
        .iter()
        .take(10)
        .map(|r| truncate_utf8(r, 100))
        .collect();
    let only_after: Vec<String> = diff
        .only_in_after
        .iter()
        .take(10)
        .map(|r| truncate_utf8(r, 100))
        .collect();

    if compact_routes.is_empty() {
        let payload = build_compare_page_json(
            diff,
            &[],
            None,
            &only_before,
            &only_after,
            &compact_resolved,
            &compact_new,
        );
        return serialize_fitting(&payload);
    }

    for fcap in [8_usize, 4, 2, 0] {
        let res_slice = &compact_resolved[..fcap.min(compact_resolved.len())];
        let new_slice = &compact_new[..fcap.min(compact_new.len())];
        let (packed_routes, _) = pack_items_within_budget(&compact_routes, |slice| {
            let next_cursor = (offset + slice.len() < diff.routes.len())
                .then(|| format!("off:{}", offset + slice.len()));
            build_compare_page_json(
                diff,
                slice,
                next_cursor,
                &only_before,
                &only_after,
                res_slice,
                new_slice,
            )
        })?;

        if !packed_routes.is_empty() {
            let next_cursor = (offset + packed_routes.len() < diff.routes.len())
                .then(|| format!("off:{}", offset + packed_routes.len()));
            let payload = build_compare_page_json(
                diff,
                &packed_routes,
                next_cursor,
                &only_before,
                &only_after,
                res_slice,
                new_slice,
            );
            return serialize_fitting(&payload);
        }
    }

    Err(McpBackendError::Internal(
        "compare_captures page exceeded MCP 4 KB cap".to_owned(),
    ))
}

fn build_compare_page_json(
    diff: &CompareOutput,
    routes: &[Value],
    next_cursor: Option<String>,
    only_before: &[String],
    only_after: &[String],
    resolved: &[FindingDiffItem],
    introduced: &[FindingDiffItem],
) -> Value {
    json!({
        "status": diff.status,
        "message": diff.message,
        "before": diff.before,
        "after": diff.after,
        "endpoint_overlap_ratio": diff.endpoint_overlap_ratio,
        "totals": diff.totals,
        "only_in_before": only_before,
        "only_in_after": only_after,
        "findings_resolved": resolved,
        "findings_new": introduced,
        "returned_routes": routes.len(),
        "total_routes": diff.routes.len(),
        "next_cursor": next_cursor,
        "routes": routes,
    })
}

fn compact_route_value(rc: &RouteComparison) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("endpoint".to_owned(), json!(scrub_text(&rc.endpoint, 120)));
    obj.insert("method".to_owned(), json!(rc.method));
    obj.insert("route".to_owned(), json!(scrub_text(&rc.route, 120)));
    obj.insert("presence".to_owned(), json!(rc.presence));
    obj.insert("before_requests".to_owned(), json!(rc.before_requests));
    obj.insert("after_requests".to_owned(), json!(rc.after_requests));
    obj.insert(
        "before_avg_queries_per_req".to_owned(),
        json!(rc.before_avg_queries_per_req),
    );
    obj.insert(
        "after_avg_queries_per_req".to_owned(),
        json!(rc.after_avg_queries_per_req),
    );
    obj.insert(
        "delta_avg_queries_per_req".to_owned(),
        json!(rc.delta_avg_queries_per_req),
    );
    obj.insert("before_p50_ms".to_owned(), json!(rc.before_p50_ms));
    obj.insert("after_p50_ms".to_owned(), json!(rc.after_p50_ms));
    obj.insert("before_p95_db_ms".to_owned(), json!(rc.before_p95_db_ms));
    obj.insert("after_p95_db_ms".to_owned(), json!(rc.after_p95_db_ms));
    obj.insert("delta_p95_db_ms".to_owned(), json!(rc.delta_p95_db_ms));
    obj.insert(
        "before_rows_written".to_owned(),
        json!(rc.before_rows_written),
    );
    obj.insert(
        "after_rows_written".to_owned(),
        json!(rc.after_rows_written),
    );
    obj.insert("resolved".to_owned(), json!(rc.findings_resolved.len()));
    obj.insert("open".to_owned(), json!(rc.findings_open.len()));
    obj.insert("untested".to_owned(), json!(rc.findings_untested.len()));
    obj.insert("new".to_owned(), json!(rc.findings_new.len()));
    Value::Object(obj)
}

fn compact_diff_item(item: &FindingDiffItem, max_summary: usize) -> FindingDiffItem {
    FindingDiffItem {
        rule_id: item.rule_id.clone(),
        class: item.class,
        endpoint: scrub_text(&item.endpoint, 80),
        route: scrub_text(&item.route, 80),
        sql_fingerprint: truncate_utf8(&item.sql_fingerprint, 36),
        summary: scrub_text(&item.summary, max_summary),
        occurrences: item.occurrences,
    }
}

pub(in crate::tools) fn fit_verify_fix(out: &VerifyFixOutput) -> Result<String, McpBackendError> {
    let summary = scrub_text(&out.summary, 240);
    let route = out.route.as_deref().map(|r| scrub_text(r, 120));

    for fcap in [8_usize, 4, 2, 1, 0] {
        let resolved: Vec<FindingDiffItem> = out
            .findings_resolved
            .iter()
            .take(fcap)
            .map(|item| compact_diff_item(item, 80))
            .collect();
        let open: Vec<FindingDiffItem> = out
            .findings_open
            .iter()
            .take(fcap)
            .map(|item| compact_diff_item(item, 80))
            .collect();
        let untested: Vec<FindingDiffItem> = out
            .findings_untested
            .iter()
            .take(fcap)
            .map(|item| compact_diff_item(item, 80))
            .collect();
        let introduced: Vec<FindingDiffItem> = out
            .findings_new
            .iter()
            .take(fcap)
            .map(|item| compact_diff_item(item, 80))
            .collect();

        let payload = json!({
            "verdict": out.verdict,
            "before_capture_id": out.before_capture_id,
            "after_capture_id": out.after_capture_id,
            "route": route,
            "resolved_count": out.resolved_count,
            "open_count": out.open_count,
            "untested_count": out.untested_count,
            "new_count": out.new_count,
            "before_avg_sql": out.before_avg_sql,
            "after_avg_sql": out.after_avg_sql,
            "before_p95_db_ms": out.before_p95_db_ms,
            "after_p95_db_ms": out.after_p95_db_ms,
            "findings_resolved": resolved,
            "findings_open": open,
            "findings_untested": untested,
            "findings_new": introduced,
            "summary": summary,
        });
        if let Ok(text) = serialize_fitting(&payload) {
            return Ok(text);
        }
    }

    Err(McpBackendError::Internal(
        "verify_fix response exceeded MCP 4 KB cap".to_owned(),
    ))
}
