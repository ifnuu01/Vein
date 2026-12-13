//! Pure CI budget evaluation (`evaluate_budgets`) and fix verification (`verify_fix`).
//!
//! Strictly free of OS-specific APIs and safe against zero-request captures.

#[cfg(test)]
mod tests;

use crate::compare::{
    CaptureSnapshot, CompareOutput, CompareRequestSample, FindingDiffItem, compare_captures,
};
use crate::config::{BudgetsConfig, RouteBudget};
use crate::event::{Finding, RuleClass, format_endpoint};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Single per-route budget breach detected by [`evaluate_budgets`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetViolation {
    pub route: String,
    pub metric: String,
    pub limit: u64,
    pub actual: f64,
    pub message: String,
}

/// Result of running CI/budget checks against a capture snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckReport {
    pub passed: bool,
    pub capture_id: String,
    pub baseline_id: Option<String>,
    pub fail_on: Option<RuleClass>,
    pub violations: Vec<BudgetViolation>,
    pub failing_findings: Vec<Finding>,
    pub new_regressions_count: usize,
    pub summary: String,
}

/// Outcome verdict returned by [`verify_fix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixVerdict {
    Fixed,
    NotFixed,
    Untested,
    Regressed,
}

impl FixVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::NotFixed => "not_fixed",
            Self::Untested => "untested",
            Self::Regressed => "regressed",
        }
    }
}

impl fmt::Display for FixVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured proof returned by [`verify_fix`] comparing `before` vs `after` captures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyFixOutput {
    pub verdict: FixVerdict,
    pub before_capture_id: String,
    pub after_capture_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub resolved_count: usize,
    pub open_count: usize,
    pub untested_count: usize,
    pub new_count: usize,
    pub before_avg_sql: f64,
    pub after_avg_sql: f64,
    pub before_p95_db_ms: u64,
    pub after_p95_db_ms: u64,
    pub findings_resolved: Vec<FindingDiffItem>,
    pub findings_open: Vec<FindingDiffItem>,
    pub findings_untested: Vec<FindingDiffItem>,
    pub findings_new: Vec<FindingDiffItem>,
    pub summary: String,
}

/// Evaluates `vein.yml` severity thresholds, per-route query/latency budgets,
/// and optional baseline regressions against a capture snapshot.
#[must_use]
pub fn evaluate_budgets(
    snapshot: &CaptureSnapshot,
    config: &BudgetsConfig,
    fail_on_override: Option<RuleClass>,
    baseline_diff: Option<&CompareOutput>,
) -> CheckReport {
    let effective_fail_on = if fail_on_override.is_none()
        && config.fail_on.is_none()
        && baseline_diff.is_none()
        && config.routes.is_empty()
    {
        Some(RuleClass::Critical)
    } else {
        fail_on_override.or(config.fail_on)
    };

    let mut failing_findings: Vec<Finding> = match effective_fail_on {
        Some(threshold) => snapshot
            .findings
            .iter()
            .filter(|f| f.class <= threshold)
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    failing_findings.sort_by(|a, b| {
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

    let mut violations = Vec::new();
    for (route_key, budget) in &config.routes {
        evaluate_route_budget(route_key, budget, &snapshot.requests, &mut violations);
    }

    let new_regressions_count = baseline_diff.map_or(0, |diff| diff.totals.findings_new_count);
    let baseline_id = baseline_diff.map(|diff| diff.before.capture_id.clone());
    let passed = violations.is_empty() && failing_findings.is_empty() && new_regressions_count == 0;

    let summary = if passed {
        format!(
            "PASS: capture `{}` passed all checks ({} requests inspected)",
            snapshot.capture_id,
            snapshot.requests.len()
        )
    } else {
        format!(
            "FAIL: capture `{}` failed ({} failing finding(s), {} budget violation(s), {} new regression(s))",
            snapshot.capture_id,
            failing_findings.len(),
            violations.len(),
            new_regressions_count
        )
    };

    CheckReport {
        passed,
        capture_id: snapshot.capture_id.clone(),
        baseline_id,
        fail_on: effective_fail_on,
        violations,
        failing_findings,
        new_regressions_count,
        summary,
    }
}

/// Proves whether a fix resolved findings and improved SQL/DB latency between two captures.
#[must_use]
pub fn verify_fix(
    before: &CaptureSnapshot,
    after: &CaptureSnapshot,
    route: Option<&str>,
) -> VerifyFixOutput {
    let normalized_route = route
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_route_selector);

    let diff = match normalized_route.as_ref() {
        Some(sel) => {
            let filtered_before = filter_snapshot_by_selector(before, sel);
            let filtered_after = filter_snapshot_by_selector(after, sel);
            compare_captures(&filtered_before, &filtered_after)
        }
        None => compare_captures(before, after),
    };

    let resolved_count = diff.totals.findings_resolved_count;
    let open_count = diff.totals.findings_open_count;
    let untested_count = diff.totals.findings_untested_count;
    let new_count = diff.totals.findings_new_count;

    let verdict = if new_count > 0 {
        FixVerdict::Regressed
    } else if open_count > 0 {
        FixVerdict::NotFixed
    } else if untested_count > 0 && resolved_count == 0 {
        FixVerdict::Untested
    } else {
        FixVerdict::Fixed
    };

    let scope_label = normalized_route
        .as_ref()
        .map_or_else(|| "all routes".to_owned(), |sel| sel.display.clone());
    let summary = format!(
        "{} ({scope_label}): resolved={resolved_count}, open={open_count}, untested={untested_count}, new={new_count}; avg_sql {:.2}->{:.2}, p95_db {}ms->{}ms",
        verdict.as_str(),
        diff.totals.before_avg_queries_per_req,
        diff.totals.after_avg_queries_per_req,
        diff.totals.before_p95_db_ms,
        diff.totals.after_p95_db_ms,
    );

    VerifyFixOutput {
        verdict,
        before_capture_id: before.capture_id.clone(),
        after_capture_id: after.capture_id.clone(),
        route: normalized_route.map(|sel| sel.display),
        resolved_count,
        open_count,
        untested_count,
        new_count,
        before_avg_sql: diff.totals.before_avg_queries_per_req,
        after_avg_sql: diff.totals.after_avg_queries_per_req,
        before_p95_db_ms: diff.totals.before_p95_db_ms,
        after_p95_db_ms: diff.totals.after_p95_db_ms,
        findings_resolved: diff.findings_resolved,
        findings_open: diff.findings_open,
        findings_untested: diff.findings_untested,
        findings_new: diff.findings_new,
        summary,
    }
}

#[derive(Debug, Clone)]
struct RouteSelector {
    method_upper: Option<String>,
    normalized_route: String,
    display: String,
}

fn normalize_route_selector(raw: &str) -> RouteSelector {
    let trimmed = raw.trim();
    if let Some((method, rest)) = trimmed.split_once(char::is_whitespace) {
        let m = method.trim().to_ascii_uppercase();
        let r = rest.trim().to_owned();
        let display = format_endpoint(&m, &r);
        RouteSelector {
            method_upper: Some(m),
            normalized_route: r,
            display,
        }
    } else {
        RouteSelector {
            method_upper: None,
            normalized_route: trimmed.to_owned(),
            display: trimmed.to_owned(),
        }
    }
}

fn sample_matches_selector(sample: &CompareRequestSample, sel: &RouteSelector) -> bool {
    if sample.normalized_route != sel.normalized_route {
        return false;
    }
    match &sel.method_upper {
        Some(m) => sample.method.trim().eq_ignore_ascii_case(m),
        None => true,
    }
}

fn finding_matches_selector(finding: &Finding, sel: &RouteSelector) -> bool {
    if finding.route != sel.normalized_route {
        return false;
    }
    match &sel.method_upper {
        Some(m) => {
            finding.method.trim().eq_ignore_ascii_case(m) || finding.endpoint() == sel.display
        }
        None => true,
    }
}

fn filter_snapshot_by_selector(snap: &CaptureSnapshot, sel: &RouteSelector) -> CaptureSnapshot {
    CaptureSnapshot {
        capture_id: snap.capture_id.clone(),
        label: snap.label.clone(),
        requests: snap
            .requests
            .iter()
            .filter(|r| sample_matches_selector(r, sel))
            .cloned()
            .collect(),
        findings: snap
            .findings
            .iter()
            .filter(|f| finding_matches_selector(f, sel))
            .cloned()
            .collect(),
    }
}

fn evaluate_route_budget(
    route_key: &str,
    budget: &RouteBudget,
    requests: &[CompareRequestSample],
    violations: &mut Vec<BudgetViolation>,
) {
    let selector = normalize_route_selector(route_key);
    let matched: Vec<&CompareRequestSample> = requests
        .iter()
        .filter(|r| sample_matches_selector(r, &selector))
        .collect();
    let count = u64::try_from(matched.len()).unwrap_or(0);
    if count == 0 {
        return;
    }

    let total_queries: u64 = matched
        .iter()
        .fold(0_u64, |acc, r| acc.saturating_add(r.query_count));
    let mut db_totals_ms: Vec<u64> = matched.iter().map(|r| r.db_total_ms).collect();
    db_totals_ms.sort_unstable();
    let p95_db_ms = p95_u64(&db_totals_ms);
    let max_duration_ms = matched.iter().map(|r| r.duration_ms).max().unwrap_or(0);

    if let Some(limit) = budget.max_sql
        && total_queries > limit.saturating_mul(count)
    {
        let actual = safe_avg(total_queries, count);
        violations.push(BudgetViolation {
            route: selector.display.clone(),
            metric: "max_sql".to_owned(),
            limit,
            actual,
            message: format!(
                "route `{}` avg SQL queries/req {actual:.2} exceeded budget max_sql={limit}",
                selector.display
            ),
        });
    }

    if let Some(limit) = budget.max_db_ms
        && p95_db_ms > limit
    {
        violations.push(BudgetViolation {
            route: selector.display.clone(),
            metric: "max_db_ms".to_owned(),
            limit,
            actual: u64_to_f64(p95_db_ms),
            message: format!(
                "route `{}` p95 DB time {p95_db_ms}ms exceeded budget max_db_ms={limit}ms",
                selector.display
            ),
        });
    }

    if let Some(limit) = budget.max_duration_ms
        && max_duration_ms > limit
    {
        violations.push(BudgetViolation {
            route: selector.display.clone(),
            metric: "max_duration_ms".to_owned(),
            limit,
            actual: u64_to_f64(max_duration_ms),
            message: format!(
                "route `{}` max duration {max_duration_ms}ms exceeded budget max_duration_ms={limit}ms",
                selector.display
            ),
        });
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
    let rounded = ((u64_to_f64(total) / u64_to_f64(count)) * 100.0).round() / 100.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn u64_to_f64(val: u64) -> f64 {
    let hi = f64::from(u32::try_from(val >> 32).unwrap_or(0));
    let lo = f64::from(u32::try_from(val & 0xffff_ffff).unwrap_or(0));
    hi * 4_294_967_296.0 + lo
}
