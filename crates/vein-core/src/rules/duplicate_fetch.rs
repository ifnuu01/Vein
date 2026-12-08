//! `duplicate-fetch` (Performance): identical GET >= 3x < 500 ms (WARN), or == 2x < 200 ms (INFO).

use super::WindowRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, WindowView};
use serde_json::json;
use std::collections::BTreeMap;

pub const RULE_ID: &str = "duplicate-fetch";

pub const DUPLICATE_FETCH_WARN_MIN: usize = 3;
pub const DUPLICATE_FETCH_WARN_WINDOW_MS: i64 = 500;
pub const DUPLICATE_FETCH_INFO_COUNT: usize = 2;
pub const DUPLICATE_FETCH_INFO_WINDOW_MS: i64 = 200;

/// Detects rapid duplicate `GET` requests (>= 3x < 500 ms WARN, or 2x < 200 ms INFO).
#[derive(Debug, Clone, Copy, Default)]
pub struct DuplicateFetchRule;

impl DuplicateFetchRule {
    pub(super) fn evaluate_window(
        &self,
        window: &WindowView,
        config: &VeinConfig,
    ) -> Vec<TrackedFinding> {
        let mut by_target: BTreeMap<(&str, Option<&str>), Vec<&RequestView>> = BTreeMap::new();
        for rv in &window.requests {
            if rv.request.method.eq_ignore_ascii_case("GET") {
                by_target
                    .entry((rv.request.path.as_str(), rv.request.query_string.as_deref()))
                    .or_default()
                    .push(rv);
            }
        }

        let mut out = Vec::new();
        for mut group in by_target.into_values() {
            if group.len() < DUPLICATE_FETCH_INFO_COUNT {
                continue;
            }
            group.sort_by(|a, b| {
                (a.request.start_ts_ms, a.request.id.as_str())
                    .cmp(&(b.request.start_ts_ms, b.request.id.as_str()))
            });
            evaluate_group(&group, config, &mut out);
        }
        out
    }
}

fn evaluate_group(group: &[&RequestView], config: &VeinConfig, out: &mut Vec<TrackedFinding>) {
    let mut start = 0_usize;
    while start < group.len() {
        let anchor_ts = group[start].request.start_ts_ms;
        let mut end = start + 1;
        while end < group.len()
            && group[end].request.start_ts_ms.saturating_sub(anchor_ts)
                < DUPLICATE_FETCH_WARN_WINDOW_MS
        {
            end += 1;
        }

        let cluster = &group[start..end];
        if cluster.len() >= DUPLICATE_FETCH_WARN_MIN {
            if let Some(tf) = build_dup_finding(cluster, "warn") {
                out.push(tf);
            }
            start = end;
            continue;
        }

        if cluster.len() == DUPLICATE_FETCH_INFO_COUNT {
            let delta_ms = cluster[1]
                .request
                .start_ts_ms
                .saturating_sub(cluster[0].request.start_ts_ms);
            if delta_ms < DUPLICATE_FETCH_INFO_WINDOW_MS
                && !config.rules.duplicate_fetch.ignore_strict_mode_pairs
                && let Some(tf) = build_dup_finding(cluster, "info")
            {
                out.push(tf);
            }
            start = end;
            continue;
        }

        start += 1;
    }
}

fn build_dup_finding(cluster: &[&RequestView], level: &'static str) -> Option<TrackedFinding> {
    let first = cluster.first().copied()?;
    let last = cluster.last().copied().unwrap_or(first);
    let span_ms = last
        .request
        .start_ts_ms
        .saturating_sub(first.request.start_ts_ms);
    let req_ids: Vec<&str> = cluster.iter().map(|rv| rv.request.id.as_str()).collect();
    let route = first.request.normalized_route.clone();

    let (summary, why, fix_direction) = if level == "warn" {
        (
            format!(
                "[WARN] Duplicate GET `{route}` fetched {}x within {span_ms} ms",
                cluster.len()
            ),
            "Identical GET requests fired repeatedly in under 500 ms, wasting client and backend work.".to_owned(),
            "Deduplicate concurrent fetches with client caching (React Query/SWR), shared state, or request coalescing.".to_owned(),
        )
    } else {
        (
            format!(
                "[INFO] Duplicate GET `{route}` fetched 2x within {span_ms} ms (React StrictMode or double mount)"
            ),
            "Two identical GET requests fired within 200 ms; this may be React StrictMode dev double-invocation or a real duplicate mount.".to_owned(),
            "Verify in production build or set `rules.duplicate_fetch.ignore_strict_mode_pairs: true` if caused by StrictMode.".to_owned(),
        )
    };

    let evidence = json!({
        "level": level,
        "count": cluster.len(),
        "span_ms": span_ms,
        "path": first.request.path,
        "query_string": first.request.query_string,
        "request_ids": req_ids,
    });

    let finding = build_finding(FindingInput {
        capture_id: first.request.capture_id.clone(),
        rule_id: RULE_ID,
        class: RuleClass::Performance,
        route,
        sql_fingerprint: String::new(),
        attribution: Some(Attribution::Exact),
        summary,
        why,
        fix_direction,
        evidence,
        first_seen_ts_ms: first.request.start_ts_ms,
        last_seen_ts_ms: last.request.end_ts_ms,
    });

    Some(TrackedFinding {
        source_key: format!("{RULE_ID}:{level}:{}", first.request.id),
        finding,
    })
}

impl WindowRule for DuplicateFetchRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
    }

    fn check(&self, window: &WindowView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_window(window, config)
            .into_iter()
            .map(|t| t.finding)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_get(id: &str, path: &str, start_ts: i64) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: id.to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: path.to_owned(),
                normalized_route: "/api/orders/:id".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: start_ts,
                end_ts_ms: start_ts + 20,
                duration_ms: 20,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta::default(),
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_warn_for_3x_under_500ms_and_info_for_2x_under_200ms() {
        let cfg = VeinConfig::default();
        let warn_win = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 1_500,
            requests: vec![
                mk_get("r1", "/api/orders/1", 1_000),
                mk_get("r2", "/api/orders/1", 1_150),
                mk_get("r3", "/api/orders/1", 1_300),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        let warn_findings = DuplicateFetchRule.check(&warn_win, &cfg);
        assert_eq!(warn_findings.len(), 1);
        assert_eq!(warn_findings[0].evidence["level"], json!("warn"));

        let info_win = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 1_200,
            requests: vec![
                mk_get("r1", "/api/orders/1", 1_000),
                mk_get("r2", "/api/orders/1", 1_100),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        let info_findings = DuplicateFetchRule.check(&info_win, &cfg);
        assert_eq!(info_findings.len(), 1);
        assert_eq!(info_findings[0].evidence["level"], json!("info"));
    }

    #[test]
    fn respects_ignore_strict_mode_pairs_and_distinct_paths() {
        let mut cfg = VeinConfig::default();
        cfg.rules.duplicate_fetch.ignore_strict_mode_pairs = true;

        let pair_win = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 1_200,
            requests: vec![
                mk_get("r1", "/api/orders/1", 1_000),
                mk_get("r2", "/api/orders/1", 1_100),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(DuplicateFetchRule.check(&pair_win, &cfg).is_empty());

        let distinct_win = WindowView {
            window_start_ms: 1_000,
            window_end_ms: 1_400,
            requests: vec![
                mk_get("r1", "/api/orders/1", 1_000),
                mk_get("r2", "/api/orders/2", 1_050),
                mk_get("r3", "/api/orders/3", 1_100),
            ],
            queries: Vec::new(),
            connection_states: Vec::new(),
            twin_links: Vec::new(),
            deduplicated_query_ids: BTreeSet::new(),
            attribution_details: BTreeMap::new(),
        };
        assert!(DuplicateFetchRule.check(&distinct_win, &cfg).is_empty());
    }
}
