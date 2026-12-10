//! Deduplication, sorting, and ambiguous attribution enrichment for findings.

use crate::event::{Attribution, Finding};
use crate::view::{CandidateScore, WindowView};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::BTreeMap;

pub(super) fn enrich_ambiguous_finding(finding: &mut Finding, window: &WindowView) {
    if finding.attribution != Some(Attribution::Ambiguous) {
        return;
    }

    let query_id = finding
        .evidence
        .get("query_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let detail = query_id
        .as_deref()
        .and_then(|qid| window.attribution_details.get(qid))
        .or_else(|| {
            window.attribution_details.values().find(|d| {
                d.attribution == Attribution::Ambiguous
                    && d.candidates
                        .first()
                        .is_some_and(|c| c.normalized_route == finding.route)
            })
        });

    let Some(detail) = detail else {
        return;
    };

    let candidates_json: Vec<Value> = detail.candidates.iter().map(candidate_to_json).collect();

    if let Some(obj) = finding.evidence.as_object_mut() {
        obj.insert("attribution".to_owned(), json!("ambiguous"));
        obj.insert("candidates".to_owned(), Value::Array(candidates_json));
    }

    if !detail.candidates.is_empty() && !finding.summary.contains("candidates:") {
        let labels: Vec<String> = detail
            .candidates
            .iter()
            .map(|c| {
                let pct = c.share_bps / 100;
                format!("{} ({pct}%)", c.normalized_route)
            })
            .collect();
        finding
            .summary
            .push_str(&format!("; candidates: {}", labels.join(", ")));
    }
}

fn candidate_to_json(c: &CandidateScore) -> Value {
    json!({
        "request_id": c.request_id,
        "normalized_route": c.normalized_route,
        "overlap_ms": c.overlap_ms,
        "share_bps": c.share_bps,
        "tightness_bps": c.tightness_bps,
    })
}

#[must_use]
pub(super) fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    type Key = (Option<String>, String, String, String, String);
    let mut grouped: BTreeMap<Key, Finding> = BTreeMap::new();

    for finding in findings {
        let key = (
            finding.capture_id.clone(),
            finding.rule_id.clone(),
            finding.method.clone(),
            finding.route.clone(),
            finding.sql_fingerprint.clone(),
        );
        if let Some(existing) = grouped.get_mut(&key) {
            existing.occurrences = existing.occurrences.saturating_add(finding.occurrences);
            existing.first_seen_ts_ms = existing.first_seen_ts_ms.min(finding.first_seen_ts_ms);
            if finding.last_seen_ts_ms >= existing.last_seen_ts_ms {
                existing.last_seen_ts_ms = finding.last_seen_ts_ms;
                existing.summary = finding.summary;
                existing.why = finding.why;
                existing.fix_direction = finding.fix_direction;
                existing.evidence = finding.evidence;
            }
            existing.attribution = merge_attribution(existing.attribution, finding.attribution);
        } else {
            grouped.insert(key, finding);
        }
    }

    let mut out: Vec<Finding> = grouped.into_values().collect();
    sort_findings(&mut out);
    out
}

pub(super) fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        (
            a.class,
            Reverse(a.last_seen_ts_ms),
            a.rule_id.as_str(),
            a.method.as_str(),
            a.route.as_str(),
            a.sql_fingerprint.as_str(),
        )
            .cmp(&(
                b.class,
                Reverse(b.last_seen_ts_ms),
                b.rule_id.as_str(),
                b.method.as_str(),
                b.route.as_str(),
                b.sql_fingerprint.as_str(),
            ))
    });
}

const fn merge_attribution(a: Option<Attribution>, b: Option<Attribution>) -> Option<Attribution> {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some(x), Some(y)) => Some(if attribution_rank(y) > attribution_rank(x) {
            y
        } else {
            x
        }),
    }
}

const fn attribution_rank(attr: Attribution) -> u8 {
    match attr {
        Attribution::Background => 0,
        Attribution::Ambiguous => 1,
        Attribution::Likely => 2,
        Attribution::Exact => 3,
    }
}
