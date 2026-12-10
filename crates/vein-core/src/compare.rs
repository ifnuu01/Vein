//! Pure baseline comparison (`compare_captures`) over settled capture snapshots.
//!
//! Strictly free of OS-specific APIs and safe against zero-request captures
//! (never divides by zero or produces `NaN`/`Infinity`).

#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    CaptureCompareSide, CaptureSnapshot, CompareOutput, CompareRequestSample, CompareStatus,
    CompareTotals, FindingDiffItem, RouteComparison, RoutePresence,
};

use crate::event::{Attribution, Finding, format_endpoint};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct EndpointStatsAccumulator {
    method: String,
    route: String,
    requests: u64,
    queries: u64,
    rows_written: u64,
    durations_ms: Vec<u64>,
    db_totals_ms: Vec<u64>,
}

impl EndpointStatsAccumulator {
    fn push(&mut self, sample: &CompareRequestSample) {
        if self.route.is_empty() {
            self.method = sample.method.trim().to_ascii_uppercase();
            self.route.clone_from(&sample.normalized_route);
        }
        self.requests = self.requests.saturating_add(1);
        self.queries = self.queries.saturating_add(sample.query_count);
        self.rows_written = self.rows_written.saturating_add(sample.rows_written);
        self.durations_ms.push(sample.duration_ms);
        self.db_totals_ms.push(sample.db_total_ms);
    }

    fn finalize(mut self) -> EndpointAgg {
        self.durations_ms.sort_unstable();
        self.db_totals_ms.sort_unstable();
        let p50_ms = median_u64(&self.durations_ms);
        let max_ms = self.durations_ms.last().copied().unwrap_or(0);
        let p95_db_ms = p95_u64(&self.db_totals_ms);
        let avg_queries_per_req = safe_avg(self.queries, self.requests);
        EndpointAgg {
            method: self.method,
            route: self.route,
            requests: self.requests,
            queries: self.queries,
            rows_written: self.rows_written,
            p50_ms,
            max_ms,
            p95_db_ms,
            avg_queries_per_req,
        }
    }
}

#[derive(Default, Clone)]
struct EndpointAgg {
    method: String,
    route: String,
    requests: u64,
    queries: u64,
    rows_written: u64,
    p50_ms: u64,
    max_ms: u64,
    p95_db_ms: u64,
    avg_queries_per_req: f64,
}

type FindingIdentity = (String, String, String);

struct DiffBuckets {
    resolved: Vec<FindingDiffItem>,
    open: Vec<FindingDiffItem>,
    untested: Vec<FindingDiffItem>,
    introduced: Vec<FindingDiffItem>,
}

/// Compares a `before` capture snapshot against an `after` capture snapshot.
#[must_use]
pub fn compare_captures(before: &CaptureSnapshot, after: &CaptureSnapshot) -> CompareOutput {
    let (status, message) = classify_empty_status(before.requests.len(), after.requests.len());

    let before_by_ep = accumulate_endpoints(&before.requests);
    let after_by_ep = accumulate_endpoints(&after.requests);

    let all_endpoints: BTreeSet<&str> = before_by_ep
        .keys()
        .chain(after_by_ep.keys())
        .map(String::as_str)
        .collect();

    let buckets = diff_findings(
        &before.findings,
        &after.findings,
        &after_by_ep,
        after.requests.is_empty(),
    );
    let resolved_by_ep = group_findings_by_endpoint(&buckets.resolved);
    let open_by_ep = group_findings_by_endpoint(&buckets.open);
    let untested_by_ep = group_findings_by_endpoint(&buckets.untested);
    let new_by_ep = group_findings_by_endpoint(&buckets.introduced);

    let mut only_in_before = Vec::new();
    let mut only_in_after = Vec::new();
    let mut both_count = 0_u64;
    let mut routes = Vec::with_capacity(all_endpoints.len());

    for ep in &all_endpoints {
        let b_opt = before_by_ep.get(*ep);
        let a_opt = after_by_ep.get(*ep);
        let presence = match (b_opt, a_opt) {
            (Some(_), Some(_)) => {
                both_count = both_count.saturating_add(1);
                RoutePresence::Both
            }
            (Some(_), None) => {
                only_in_before.push((*ep).to_owned());
                RoutePresence::BeforeOnly
            }
            (None, Some(_)) => {
                only_in_after.push((*ep).to_owned());
                RoutePresence::AfterOnly
            }
            (None, None) => continue,
        };

        let meta = b_opt.or(a_opt);
        let method = meta.map_or_else(String::new, |m| m.method.clone());
        let route = meta.map_or_else(String::new, |m| m.route.clone());
        let b = b_opt.cloned().unwrap_or_default();
        let a = a_opt.cloned().unwrap_or_default();

        routes.push(RouteComparison {
            endpoint: (*ep).to_owned(),
            method,
            route,
            presence,
            before_requests: b.requests,
            after_requests: a.requests,
            before_queries: b.queries,
            after_queries: a.queries,
            before_avg_queries_per_req: b.avg_queries_per_req,
            after_avg_queries_per_req: a.avg_queries_per_req,
            delta_avg_queries_per_req: round2(a.avg_queries_per_req - b.avg_queries_per_req),
            before_p50_ms: b.p50_ms,
            after_p50_ms: a.p50_ms,
            delta_p50_ms: signed_delta(a.p50_ms, b.p50_ms),
            before_max_ms: b.max_ms,
            after_max_ms: a.max_ms,
            delta_max_ms: signed_delta(a.max_ms, b.max_ms),
            before_p95_db_ms: b.p95_db_ms,
            after_p95_db_ms: a.p95_db_ms,
            delta_p95_db_ms: signed_delta(a.p95_db_ms, b.p95_db_ms),
            before_rows_written: b.rows_written,
            after_rows_written: a.rows_written,
            delta_rows_written: signed_delta(a.rows_written, b.rows_written),
            findings_resolved: resolved_by_ep.get(*ep).cloned().unwrap_or_default(),
            findings_open: open_by_ep.get(*ep).cloned().unwrap_or_default(),
            findings_untested: untested_by_ep.get(*ep).cloned().unwrap_or_default(),
            findings_new: new_by_ep.get(*ep).cloned().unwrap_or_default(),
        });
    }

    let b_total = accumulate_all(&before.requests);
    let a_total = accumulate_all(&after.requests);
    let endpoint_overlap_ratio =
        safe_avg(both_count, u64::try_from(all_endpoints.len()).unwrap_or(0));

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
        before_p95_db_ms: b_total.p95_db_ms,
        after_p95_db_ms: a_total.p95_db_ms,
        delta_p95_db_ms: signed_delta(a_total.p95_db_ms, b_total.p95_db_ms),
        before_rows_written: b_total.rows_written,
        after_rows_written: a_total.rows_written,
        delta_rows_written: signed_delta(a_total.rows_written, b_total.rows_written),
        findings_resolved_count: buckets.resolved.len(),
        findings_open_count: buckets.open.len(),
        findings_untested_count: buckets.untested.len(),
        findings_new_count: buckets.introduced.len(),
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
        endpoint_overlap_ratio,
        totals,
        only_in_before,
        only_in_after,
        routes,
        findings_resolved: buckets.resolved,
        findings_open: buckets.open,
        findings_untested: buckets.untested,
        findings_new: buckets.introduced,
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

fn accumulate_endpoints(samples: &[CompareRequestSample]) -> BTreeMap<String, EndpointAgg> {
    let mut map: BTreeMap<String, EndpointStatsAccumulator> = BTreeMap::new();
    for sample in samples {
        let ep = format_endpoint(&sample.method, &sample.normalized_route);
        map.entry(ep).or_default().push(sample);
    }
    map.into_iter()
        .map(|(ep, acc)| (ep, acc.finalize()))
        .collect()
}

fn accumulate_all(samples: &[CompareRequestSample]) -> EndpointAgg {
    let mut acc = EndpointStatsAccumulator::default();
    for sample in samples {
        acc.push(sample);
    }
    acc.finalize()
}

fn diff_findings(
    before: &[Finding],
    after: &[Finding],
    after_endpoints: &BTreeMap<String, EndpointAgg>,
    after_empty: bool,
) -> DiffBuckets {
    let mut before_map: BTreeMap<FindingIdentity, &Finding> = BTreeMap::new();
    for f in before {
        before_map.insert(finding_identity(f), f);
    }

    let mut after_map: BTreeMap<FindingIdentity, &Finding> = BTreeMap::new();
    for f in after {
        after_map.insert(finding_identity(f), f);
    }

    let mut resolved = Vec::new();
    let mut open = Vec::new();
    let mut untested = Vec::new();

    for (key, f) in &before_map {
        let ep = &key.1;
        let item = to_diff_item(f);
        if after_map.contains_key(key) {
            open.push(item);
        } else if ep == Attribution::Background.as_str() {
            if after_empty {
                untested.push(item);
            } else {
                resolved.push(item);
            }
        } else if after_endpoints.contains_key(ep) {
            resolved.push(item);
        } else {
            untested.push(item);
        }
    }

    let mut introduced: Vec<FindingDiffItem> = after_map
        .iter()
        .filter(|(k, _)| !before_map.contains_key(*k))
        .map(|(_, f)| to_diff_item(f))
        .collect();

    sort_diff_items(&mut resolved);
    sort_diff_items(&mut open);
    sort_diff_items(&mut untested);
    sort_diff_items(&mut introduced);

    DiffBuckets {
        resolved,
        open,
        untested,
        introduced,
    }
}

fn finding_identity(f: &Finding) -> FindingIdentity {
    (f.rule_id.clone(), f.endpoint(), f.sql_fingerprint.clone())
}

fn to_diff_item(f: &Finding) -> FindingDiffItem {
    FindingDiffItem {
        rule_id: f.rule_id.clone(),
        class: f.class,
        endpoint: f.endpoint(),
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
            a.endpoint.as_str(),
            a.sql_fingerprint.as_str(),
        )
            .cmp(&(
                b.class,
                b.rule_id.as_str(),
                b.endpoint.as_str(),
                b.sql_fingerprint.as_str(),
            ))
    });
}

fn group_findings_by_endpoint(items: &[FindingDiffItem]) -> BTreeMap<&str, Vec<FindingDiffItem>> {
    let mut grouped: BTreeMap<&str, Vec<FindingDiffItem>> = BTreeMap::new();
    for item in items {
        grouped
            .entry(item.endpoint.as_str())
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

fn p95_u64(sorted: &[u64]) -> u64 {
    let len = sorted.len();
    if len == 0 {
        return 0;
    }
    let idx = len
        .saturating_mul(95)
        .div_ceil(100)
        .saturating_sub(1)
        .min(len.saturating_sub(1));
    sorted[idx]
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
