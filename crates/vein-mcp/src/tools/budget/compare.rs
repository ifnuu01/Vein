//! 4 KB budget fitting and compaction helpers for `compare_captures`.

use super::{pack_items_within_budget, scrub_text, serialize_fitting, truncate_utf8};
use crate::McpBackendError;
use serde_json::{Value, json};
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

    let compact_routes: Vec<RouteComparison> = diff
        .routes
        .iter()
        .skip(offset)
        .map(compact_route_comparison)
        .collect();
    let compact_resolved: Vec<FindingDiffItem> = diff
        .findings_resolved
        .iter()
        .take(8)
        .map(compact_diff_item)
        .collect();
    let compact_new: Vec<FindingDiffItem> = diff
        .findings_new
        .iter()
        .take(8)
        .map(compact_diff_item)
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
    routes: &[RouteComparison],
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

fn compact_route_comparison(rc: &RouteComparison) -> RouteComparison {
    let mut copy = rc.clone();
    copy.route = scrub_text(&copy.route, 120);
    copy.findings_resolved = copy
        .findings_resolved
        .into_iter()
        .take(4)
        .map(|item| compact_diff_item(&item))
        .collect();
    copy.findings_new = copy
        .findings_new
        .into_iter()
        .take(4)
        .map(|item| compact_diff_item(&item))
        .collect();
    copy
}

fn compact_diff_item(item: &FindingDiffItem) -> FindingDiffItem {
    FindingDiffItem {
        rule_id: item.rule_id.clone(),
        class: item.class,
        route: scrub_text(&item.route, 100),
        sql_fingerprint: truncate_utf8(&item.sql_fingerprint, 48),
        summary: scrub_text(&item.summary, 140),
        occurrences: item.occurrences,
    }
}
