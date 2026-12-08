//! Pure baseline comparison (`compare_captures`) over settled capture snapshots.
//!
//! Strictly free of OS-specific APIs and safe against zero-request captures
//! (never divides by zero or produces `NaN`/`Infinity`).

#[cfg(test)]
mod tests;

use crate::event::{Finding, RuleClass};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Minimal settled per-request sample required for baseline comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareRequestSample {
    pub normalized_route: String,
    pub duration_ms: u64,
    pub query_count: u64,
    pub rows_written: u64,
}

/// Snapshot of a single capture used as input to [`compare_captures`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSnapshot {
    pub capture_id: String,
    pub label: String,
    pub requests: Vec<CompareRequestSample>,
    pub findings: Vec<Finding>,
}

/// Summary metadata for one side of a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCompareSide {
    pub capture_id: String,
    pub label: String,
    pub request_count: u64,
    pub query_count: u64,
    pub finding_count: usize,
}

/// High-level status of a capture comparison (handles empty captures explicitly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareStatus {
    Ok,
    BeforeEmpty,
    AfterEmpty,
    BothEmpty,
}

impl CompareStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BeforeEmpty => "before_empty",
            Self::AfterEmpty => "after_empty",
            Self::BothEmpty => "both_empty",
        }
    }
}

/// Indicates whether a normalized route appeared in both captures or only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePresence {
    Both,
    BeforeOnly,
    AfterOnly,
}

impl RoutePresence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::BeforeOnly => "before_only",
            Self::AfterOnly => "after_only",
        }
    }
}

/// Compact reference to a finding that was resolved or newly introduced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDiffItem {
    pub rule_id: String,
    pub class: RuleClass,
    pub route: String,
    pub sql_fingerprint: String,
    pub summary: String,
    pub occurrences: u64,
}

/// Per-route comparison metrics between `before` and `after`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteComparison {
    pub route: String,
    pub presence: RoutePresence,
    pub before_requests: u64,
    pub after_requests: u64,
    pub before_avg_queries_per_req: f64,
    pub after_avg_queries_per_req: f64,
    pub delta_avg_queries_per_req: f64,
    pub before_p50_ms: u64,
    pub after_p50_ms: u64,
    pub delta_p50_ms: i64,
    pub before_max_ms: u64,
    pub after_max_ms: u64,
    pub delta_max_ms: i64,
    pub before_rows_written: u64,
    pub after_rows_written: u64,
    pub delta_rows_written: i64,
    pub findings_resolved: Vec<FindingDiffItem>,
    pub findings_new: Vec<FindingDiffItem>,
}

/// Workspace-wide totals across all requests and findings in both captures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareTotals {
    pub before_requests: u64,
    pub after_requests: u64,
    pub before_queries: u64,
    pub after_queries: u64,
    pub before_avg_queries_per_req: f64,
    pub after_avg_queries_per_req: f64,
    pub delta_avg_queries_per_req: f64,
    pub before_p50_ms: u64,
    pub after_p50_ms: u64,
    pub delta_p50_ms: i64,
    pub before_max_ms: u64,
    pub after_max_ms: u64,
    pub delta_max_ms: i64,
    pub before_rows_written: u64,
    pub after_rows_written: u64,
    pub delta_rows_written: i64,
    pub findings_resolved_count: usize,
    pub findings_new_count: usize,
}

/// Full deterministic result returned by [`compare_captures`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareOutput {
    pub status: CompareStatus,
    pub message: Option<String>,
    pub before: CaptureCompareSide,
    pub after: CaptureCompareSide,
    pub totals: CompareTotals,
    pub only_in_before: Vec<String>,
    pub only_in_after: Vec<String>,
    pub routes: Vec<RouteComparison>,
    pub findings_resolved: Vec<FindingDiffItem>,
    pub findings_new: Vec<FindingDiffItem>,
}

#[derive(Default)]
struct RouteStatsAccumulator {
    requests: u64,
    queries: u64,
    rows_written: u64,
    durations_ms: Vec<u64>,
}

impl RouteStatsAccumulator {
    fn push(&mut self, sample: &CompareRequestSample) {
        self.requests = self.requests.saturating_add(1);
        self.queries = self.queries.saturating_add(sample.query_count);
        self.rows_written = self.rows_written.saturating_add(sample.rows_written);
        self.durations_ms.push(sample.duration_ms);
    }

    fn finalize(mut self) -> RouteAgg {
        self.durations_ms.sort_unstable();
        let p50_ms = median_u64(&self.durations_ms);
        let max_ms = self.durations_ms.last().copied().unwrap_or(0);
        let avg_queries_per_req = safe_avg(self.queries, self.requests);
        RouteAgg {
            requests: self.requests,
            queries: self.queries,
            rows_written: self.rows_written,
            p50_ms,
            max_ms,
            avg_queries_per_req,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct RouteAgg {
    requests: u64,
    queries: u64,
    rows_written: u64,
    p50_ms: u64,
    max_ms: u64,
    avg_queries_per_req: f64,
}

type FindingIdentity = (String, String, String);

/// Compares a `before` capture snapshot against an `after` capture snapshot.
#[must_use]
pub fn compare_captures(before: &CaptureSnapshot, after: &CaptureSnapshot) -> CompareOutput {
    let (status, message) = classify_empty_status(before.requests.len(), after.requests.len());

    let before_by_route = accumulate_routes(&before.requests);
    let after_by_route = accumulate_routes(&after.requests);

    let all_routes: BTreeSet<&str> = before_by_route
        .keys()
        .chain(after_by_route.keys())
        .map(String::as_str)
        .collect();

    let (findings_resolved, findings_new) = diff_findings(&before.findings, &after.findings);
    let resolved_by_route = group_findings_by_route(&findings_resolved);
    let new_by_route = group_findings_by_route(&findings_new);

    let mut only_in_before = Vec::new();
    let mut only_in_after = Vec::new();
    let mut routes = Vec::with_capacity(all_routes.len());

    for route in all_routes {
        let b_opt = before_by_route.get(route).copied();
        let a_opt = after_by_route.get(route).copied();
        let presence = match (b_opt, a_opt) {
            (Some(_), Some(_)) => RoutePresence::Both,
            (Some(_), None) => {
                only_in_before.push(route.to_owned());
                RoutePresence::BeforeOnly
            }
            (None, Some(_)) => {
                only_in_after.push(route.to_owned());
                RoutePresence::AfterOnly
            }
            (None, None) => continue,
        };

        let b = b_opt.unwrap_or_default();
        let a = a_opt.unwrap_or_default();

        routes.push(RouteComparison {
            route: route.to_owned(),
            presence,
            before_requests: b.requests,
            after_requests: a.requests,
            before_avg_queries_per_req: b.avg_queries_per_req,
            after_avg_queries_per_req: a.avg_queries_per_req,
            delta_avg_queries_per_req: round2(a.avg_queries_per_req - b.avg_queries_per_req),
            before_p50_ms: b.p50_ms,
            after_p50_ms: a.p50_ms,
            delta_p50_ms: signed_delta(a.p50_ms, b.p50_ms),
            before_max_ms: b.max_ms,
            after_max_ms: a.max_ms,
            delta_max_ms: signed_delta(a.max_ms, b.max_ms),
            before_rows_written: b.rows_written,
            after_rows_written: a.rows_written,
            delta_rows_written: signed_delta(a.rows_written, b.rows_written),
            findings_resolved: resolved_by_route.get(route).cloned().unwrap_or_default(),
            findings_new: new_by_route.get(route).cloned().unwrap_or_default(),
        });
    }

    let b_total = accumulate_all(&before.requests);
    let a_total = accumulate_all(&after.requests);

    let totals = CompareTotals {
        before_requests: b_total.requests,
        after_requests: a_total.requests,
        before_queries: b_total.queries,
        after_queries: a_total.queries,
        before_avg_queries_per_req: b_total.avg_queries_per_req,
        after_avg_queries_per_req: a_total.avg_queries_per_req,
        delta_avg_queries_per_req: round2(
            a_total.avg_queries_per_req - b_total.avg_queries_per_req,
        ),
        before_p50_ms: b_total.p50_ms,
        after_p50_ms: a_total.p50_ms,
        delta_p50_ms: signed_delta(a_total.p50_ms, b_total.p50_ms),
        before_max_ms: b_total.max_ms,
        after_max_ms: a_total.max_ms,
        delta_max_ms: signed_delta(a_total.max_ms, b_total.max_ms),
        before_rows_written: b_total.rows_written,
        after_rows_written: a_total.rows_written,
        delta_rows_written: signed_delta(a_total.rows_written, b_total.rows_written),
        findings_resolved_count: findings_resolved.len(),
        findings_new_count: findings_new.len(),
    };

    CompareOutput {
        status,
        message,
        before: CaptureCompareSide {
            capture_id: before.capture_id.clone(),
            label: before.label.clone(),
            request_count: b_total.requests,
            query_count: b_total.queries,
            finding_count: before.findings.len(),
        },
        after: CaptureCompareSide {
            capture_id: after.capture_id.clone(),
            label: after.label.clone(),
            request_count: a_total.requests,
            query_count: a_total.queries,
            finding_count: after.findings.len(),
        },
        totals,
        only_in_before,
        only_in_after,
        routes,
        findings_resolved,
        findings_new,
    }
}

fn classify_empty_status(before_len: usize, after_len: usize) -> (CompareStatus, Option<String>) {
    match (before_len == 0, after_len == 0) {
        (true, true) => (
            CompareStatus::BothEmpty,
            Some(
                "Both `before` and `after` captures contain 0 requests; per-request averages are 0."
                    .to_owned(),
            ),
        ),
        (true, false) => (
            CompareStatus::BeforeEmpty,
            Some(
                "`before` capture contains 0 requests; `before` per-request metrics are reported as 0."
                    .to_owned(),
            ),
        ),
        (false, true) => (
            CompareStatus::AfterEmpty,
            Some(
                "`after` capture contains 0 requests; `after` per-request metrics are reported as 0."
                    .to_owned(),
            ),
        ),
        (false, false) => (CompareStatus::Ok, None),
    }
}

fn accumulate_routes(samples: &[CompareRequestSample]) -> BTreeMap<String, RouteAgg> {
    let mut map: BTreeMap<String, RouteStatsAccumulator> = BTreeMap::new();
    for sample in samples {
        map.entry(sample.normalized_route.clone())
            .or_default()
            .push(sample);
    }
    map.into_iter()
        .map(|(route, acc)| (route, acc.finalize()))
        .collect()
}

fn accumulate_all(samples: &[CompareRequestSample]) -> RouteAgg {
    let mut acc = RouteStatsAccumulator::default();
    for sample in samples {
        acc.push(sample);
    }
    acc.finalize()
}

fn diff_findings(
    before: &[Finding],
    after: &[Finding],
) -> (Vec<FindingDiffItem>, Vec<FindingDiffItem>) {
    let mut before_map: BTreeMap<FindingIdentity, &Finding> = BTreeMap::new();
    for f in before {
        before_map.insert(finding_identity(f), f);
    }

    let mut after_map: BTreeMap<FindingIdentity, &Finding> = BTreeMap::new();
    for f in after {
        after_map.insert(finding_identity(f), f);
    }

    let mut resolved: Vec<FindingDiffItem> = before_map
        .iter()
        .filter(|(k, _)| !after_map.contains_key(*k))
        .map(|(_, f)| to_diff_item(f))
        .collect();

    let mut introduced: Vec<FindingDiffItem> = after_map
        .iter()
        .filter(|(k, _)| !before_map.contains_key(*k))
        .map(|(_, f)| to_diff_item(f))
        .collect();

    sort_diff_items(&mut resolved);
    sort_diff_items(&mut introduced);
    (resolved, introduced)
}

fn finding_identity(f: &Finding) -> FindingIdentity {
    (
        f.rule_id.clone(),
        f.route.clone(),
        f.sql_fingerprint.clone(),
    )
}

fn to_diff_item(f: &Finding) -> FindingDiffItem {
    FindingDiffItem {
        rule_id: f.rule_id.clone(),
        class: f.class,
        route: f.route.clone(),
        sql_fingerprint: f.sql_fingerprint.clone(),
        summary: f.summary.clone(),
        occurrences: f.occurrences,
    }
}

fn sort_diff_items(items: &mut [FindingDiffItem]) {
    items.sort_by(|a, b| {
        (
            a.class,
            a.rule_id.as_str(),
            a.route.as_str(),
            a.sql_fingerprint.as_str(),
        )
            .cmp(&(
                b.class,
                b.rule_id.as_str(),
                b.route.as_str(),
                b.sql_fingerprint.as_str(),
            ))
    });
}

fn group_findings_by_route(items: &[FindingDiffItem]) -> BTreeMap<&str, Vec<FindingDiffItem>> {
    let mut grouped: BTreeMap<&str, Vec<FindingDiffItem>> = BTreeMap::new();
    for item in items {
        grouped
            .entry(item.route.as_str())
            .or_default()
            .push(item.clone());
    }
    grouped
}

fn median_u64(sorted: &[u64]) -> u64 {
    let len = sorted.len();
    if len == 0 {
        return 0;
    }
    let mid = len / 2;
    if len % 2 == 1 {
        sorted[mid]
    } else {
        let a = sorted[mid - 1];
        let b = sorted[mid];
        (a / 2) + (b / 2) + ((a % 2 + b % 2) / 2)
    }
}

fn safe_avg(total: u64, count: u64) -> f64 {
    if count == 0 {
        return 0.0;
    }
    round2(u64_to_f64(total) / u64_to_f64(count))
}

fn u64_to_f64(val: u64) -> f64 {
    let hi = f64::from(u32::try_from(val >> 32).unwrap_or(0));
    let lo = f64::from(u32::try_from(val & 0xffff_ffff).unwrap_or(0));
    hi * 4_294_967_296.0 + lo
}

fn round2(val: f64) -> f64 {
    let rounded = (val * 100.0).round() / 100.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn signed_delta(after: u64, before: u64) -> i64 {
    if after >= before {
        i64::try_from(after - before).unwrap_or(i64::MAX)
    } else {
        let mag = i64::try_from(before - after).unwrap_or(i64::MAX);
        mag.saturating_neg()
    }
}
