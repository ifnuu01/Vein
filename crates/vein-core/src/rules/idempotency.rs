//! Idempotency rules:
//! - `missing-idempotency-key` (High, strict posture: `default_enabled = false`)
//! - `cached-5xx-on-idempotent-retry` (Critical, `WindowRule`)

use super::common::{
    FindingInput, TrackedFinding, allow_entry_matches, build_finding, has_any_route_segment,
    header_value, is_2xx, is_5xx, is_non_ignored_write_query, resolve_query_facts,
    sorted_effective_queries,
};
use super::{RequestRule, WindowRule};
use crate::config::VeinConfig;
use crate::event::{Attribution, Finding, RuleClass};
use crate::view::{RequestView, RequestView as RV, WindowView};
use serde_json::json;
use std::collections::BTreeMap;

pub const RULE_ID_MISSING: &str = "missing-idempotency-key";
pub const RULE_ID_CACHED_5XX: &str = "cached-5xx-on-idempotent-retry";

const CRITICAL_PAYMENT_SEGMENTS: [&str; 7] = [
    "orders",
    "payments",
    "checkout",
    "refunds",
    "transfers",
    "payouts",
    "charges",
];

/// Detects `2xx` `POST` writes on financial/order routes without an `Idempotency-Key` header.
#[derive(Debug, Clone, Copy, Default)]
pub struct MissingIdempotencyKeyRule;

impl RequestRule for MissingIdempotencyKeyRule {
    fn id(&self) -> &'static str {
        RULE_ID_MISSING
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        if !request.request.method.trim().eq_ignore_ascii_case("POST")
            || !is_2xx(request.request.status)
        {
            return Vec::new();
        }
        if !has_any_route_segment(
            &request.request.normalized_route,
            &request.request.path,
            &CRITICAL_PAYMENT_SEGMENTS,
        ) {
            return Vec::new();
        }

        let has_key = idempotency_key_value(request).is_some();
        if has_key {
            return Vec::new();
        }

        let is_allowed = config.allow.missing_idempotency.iter().any(|entry| {
            allow_entry_matches(
                entry,
                &request.request.method,
                &request.request.normalized_route,
                &request.request.path,
            )
        });
        if is_allowed {
            return Vec::new();
        }

        let write_ids: Vec<&str> = sorted_effective_queries(request)
            .into_iter()
            .filter(|q| {
                let facts = resolve_query_facts(q);
                is_non_ignored_write_query(q, facts.as_deref(), config)
            })
            .map(|q| q.id.as_str())
            .collect();
        if write_ids.is_empty() {
            return Vec::new();
        }

        let evidence = json!({
            "method": "POST",
            "http_status": request.request.status,
            "path": request.request.path,
            "write_query_ids": write_ids,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID_MISSING,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Missing Idempotency-Key on `POST {}` (HTTP {})",
                request.request.normalized_route, request.request.status
            ),
            why: "Mutating financial or order endpoints without an Idempotency-Key risks duplicate charges or duplicate records on network retries.".to_owned(),
            fix_direction: "Require an `Idempotency-Key` header on payment/order mutations or allowlist read-like POSTs in `allow.missing_idempotency`.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        vec![finding]
    }
}

/// Detects idempotent retries that replay a cached `5xx` error without executing any SQL queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct Cached5xxOnIdempotentRetryRule;

impl Cached5xxOnIdempotentRetryRule {
    fn evaluate_window(&self, window: &WindowView) -> Vec<TrackedFinding> {
        let mut by_key: BTreeMap<(&str, &str), Vec<&RV>> = BTreeMap::new();
        for rv in &window.requests {
            let Some(key) = idempotency_key_value(rv) else {
                continue;
            };
            if key.eq_ignore_ascii_case("[REDACTED]") {
                continue;
            }
            by_key
                .entry((rv.request.normalized_route.as_str(), key))
                .or_default()
                .push(rv);
        }

        let mut findings = Vec::new();
        for ((route, idem_key), mut group) in by_key {
            group.sort_by(|a, b| {
                (
                    a.request.start_ts_ms,
                    a.request.end_ts_ms,
                    a.request.id.as_str(),
                )
                    .cmp(&(
                        b.request.start_ts_ms,
                        b.request.end_ts_ms,
                        b.request.id.as_str(),
                    ))
            });

            let five_xx: Vec<&RV> = group
                .into_iter()
                .filter(|rv| is_5xx(rv.request.status))
                .collect();
            if five_xx.len() < 2 {
                continue;
            }

            let Some(first) = five_xx.first().copied() else {
                continue;
            };
            let zero_query_retry = five_xx[1..]
                .iter()
                .copied()
                .find(|rv| rv.effective_queries().is_empty());
            let Some(retry) = zero_query_retry else {
                continue;
            };

            let req_ids: Vec<&str> = five_xx.iter().map(|rv| rv.request.id.as_str()).collect();
            let evidence = json!({
                "request_id": first.request.id,
                "request_ids": req_ids,
                "idempotency_key_present": true,
                "idempotency_key": idem_key,
                "statuses": five_xx.iter().map(|rv| rv.request.status).collect::<Vec<_>>(),
                "retry_query_count": 0,
            });

            let finding = build_finding(FindingInput {
                capture_id: retry.request.capture_id.clone(),
                rule_id: RULE_ID_CACHED_5XX,
                class: RuleClass::Critical,
                route: route.to_owned(),
                sql_fingerprint: String::new(),
                attribution: Some(Attribution::Exact),
                summary: format!(
                    "Cached 5xx replayed on idempotent retry for `{route}` ({} failed attempts)",
                    five_xx.len()
                ),
                why: "Persisting a transient 5xx response under an idempotency key causes all subsequent client retries to permanently fail without re-executing.".to_owned(),
                fix_direction: "Only persist idempotency response records for 2xx or deterministic 4xx outcomes; clear or bypass the key on 5xx errors.".to_owned(),
                evidence,
                first_seen_ts_ms: first.request.start_ts_ms,
                last_seen_ts_ms: retry.request.end_ts_ms,
            });

            findings.push(TrackedFinding {
                source_key: format!("{RULE_ID_CACHED_5XX}:r:{}", retry.request.id),
                finding,
            });
        }

        findings
    }
}

impl WindowRule for Cached5xxOnIdempotentRetryRule {
    fn id(&self) -> &'static str {
        RULE_ID_CACHED_5XX
    }

    fn class(&self) -> RuleClass {
        RuleClass::Critical
    }

    fn check(&self, window: &WindowView, _config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_window(window)
            .into_iter()
            .map(|t| t.finding)
            .collect()
    }

    fn check_tracked(&self, window: &WindowView, _config: &VeinConfig) -> Vec<TrackedFinding> {
        self.evaluate_window(window)
    }
}

fn idempotency_key_value(rv: &RequestView) -> Option<&str> {
    header_value(&rv.request.request_headers, "idempotency-key")
        .or_else(|| header_value(&rv.request.request_headers, "x-idempotency-key"))
}

#[cfg(test)]
mod tests;
