//! `sensitive-leak` (High): sensitive field/secret in HTTP response or token in query string via `RedactionReport`.

use super::RequestRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{
    Attribution, Finding, RedactionHit, RedactionPattern, RedactionTarget, RuleClass,
};
use crate::redact::is_sensitive_field_name;
use crate::view::RequestView;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::HashSet;

pub const RULE_ID: &str = "sensitive-leak";

/// Detects secrets or sensitive fields in HTTP responses or query strings using `RedactionReport`
/// (never recording secret values).
#[derive(Debug, Clone, Copy, Default)]
pub struct SensitiveLeakRule;

impl SensitiveLeakRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let mut leak_hits: Vec<Cow<'_, RedactionHit>> = Vec::new();

        for hit in &request.request.response_meta.redaction_report.hits {
            if is_response_leak_hit(hit) {
                leak_hits.push(Cow::Borrowed(hit));
            }
        }

        for hit in &request.request.request_meta.redaction_report.hits {
            if hit.target == RedactionTarget::QueryString {
                leak_hits.push(Cow::Borrowed(hit));
            }
        }

        let mut seen_extra_paths: HashSet<&str> = HashSet::new();
        for path in &request.request.response_meta.json_key_paths {
            let Some(matched_seg) = matching_sensitive_segment(path) else {
                continue;
            };
            if is_path_covered_by_report(
                path,
                matched_seg,
                &request.request.response_meta.redaction_report.hits,
            ) {
                continue;
            }
            if seen_extra_paths.insert(path.as_str()) {
                leak_hits.push(Cow::Owned(RedactionHit {
                    target: RedactionTarget::ResponseBody,
                    location: path.clone(),
                    pattern: RedactionPattern::SensitiveFieldName,
                }));
            }
        }

        if leak_hits.is_empty() {
            return None;
        }

        let locations: Vec<&str> = leak_hits.iter().map(|h| h.location.as_str()).collect();
        let hits_json: Vec<Value> = leak_hits
            .iter()
            .map(|h| {
                json!({
                    "target": h.target,
                    "location": h.location,
                    "pattern": h.pattern,
                })
            })
            .collect();

        let evidence = json!({
            "http_status": request.request.status,
            "hit_count": leak_hits.len(),
            "hits": hits_json,
        });

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::High,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Sensitive data leak on `{}` ({} hit(s): {})",
                request.request.normalized_route,
                leak_hits.len(),
                locations.join(", ")
            ),
            why: "Sensitive fields or secret tokens appeared in an HTTP response or URL query string where logs and caches can expose them.".to_owned(),
            fix_direction: "Strip sensitive fields from response payloads and pass tokens via Authorization headers instead of query parameters.".to_owned(),
            evidence,
            first_seen_ts_ms: request.request.start_ts_ms,
            last_seen_ts_ms: request.request.end_ts_ms,
        });

        Some(TrackedFinding {
            source_key: format!("{RULE_ID}:r:{}", request.request.id),
            finding,
        })
    }
}

fn matching_sensitive_segment(path: &str) -> Option<&str> {
    path.split('.')
        .map(|seg| seg.trim_end_matches("[]"))
        .find(|seg| !seg.is_empty() && is_sensitive_field_name(seg))
}

fn is_path_covered_by_report(path: &str, matched_seg: &str, existing: &[RedactionHit]) -> bool {
    existing.iter().any(|hit| {
        hit.target == RedactionTarget::ResponseBody
            && hit.pattern == RedactionPattern::SensitiveFieldName
            && (hit.location == path
                || (!hit.location.contains('.') && hit.location == matched_seg))
    })
}

fn is_response_leak_hit(hit: &RedactionHit) -> bool {
    match hit.target {
        RedactionTarget::ResponseBody => true,
        RedactionTarget::ResponseHeader => {
            // `Set-Cookie` is normal session issuance; flag other sensitive response headers or secret values.
            hit.pattern != RedactionPattern::SensitiveHeader
                || !hit.location.eq_ignore_ascii_case("set-cookie")
        }
        RedactionTarget::RequestHeader
        | RedactionTarget::QueryString
        | RedactionTarget::RequestBody
        | RedactionTarget::SqlParams
        | RedactionTarget::SqlError => false,
    }
}

impl RequestRule for SensitiveLeakRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::High
    }

    fn check(&self, request: &RequestView, config: &VeinConfig) -> Vec<Finding> {
        self.evaluate_request(request, config)
            .map(|t| t.finding)
            .into_iter()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{HttpEvent, IngestMeta, RedactionReport};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_req(req_hits: RedactionReport, resp_hits: RedactionReport) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/me".to_owned(),
                normalized_route: "/api/me".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 150,
                duration_ms: 50,
                request_headers: Vec::new(),
                response_headers: Vec::new(),
                request_body: None,
                response_body: None,
                request_meta: IngestMeta {
                    redaction_report: req_hits,
                    ..IngestMeta::default()
                },
                response_meta: IngestMeta {
                    redaction_report: resp_hits,
                    ..IngestMeta::default()
                },
                traceparent: None,
            },
            queries: Vec::new(),
            twin: None,
            deduplicated_query_ids: BTreeSet::new(),
            aggregates: RequestAggregates::default(),
        }
    }

    #[test]
    fn flags_response_body_secrets_and_query_string_tokens() {
        let cfg = VeinConfig::default();

        let mut resp_hits = RedactionReport::new();
        resp_hits.push(
            RedactionTarget::ResponseBody,
            "user.passwordHash",
            RedactionPattern::SensitiveFieldName,
        );
        let rv_body = mk_req(RedactionReport::new(), resp_hits);
        assert_eq!(SensitiveLeakRule.check(&rv_body, &cfg).len(), 1);

        let mut qs_hits = RedactionReport::new();
        qs_hits.push(
            RedactionTarget::QueryString,
            "token",
            RedactionPattern::QueryParamToken,
        );
        let rv_qs = mk_req(qs_hits, RedactionReport::new());
        assert_eq!(SensitiveLeakRule.check(&rv_qs, &cfg).len(), 1);
    }

    #[test]
    fn ignores_normal_auth_request_headers_and_set_cookie() {
        let cfg = VeinConfig::default();

        let mut req_hits = RedactionReport::new();
        req_hits.push(
            RedactionTarget::RequestHeader,
            "authorization",
            RedactionPattern::SensitiveHeader,
        );
        req_hits.push(
            RedactionTarget::RequestBody,
            "password",
            RedactionPattern::SensitiveFieldName,
        );
        let mut resp_hits = RedactionReport::new();
        resp_hits.push(
            RedactionTarget::ResponseHeader,
            "Set-Cookie",
            RedactionPattern::SensitiveHeader,
        );

        let rv = mk_req(req_hits, resp_hits);
        assert!(SensitiveLeakRule.check(&rv, &cfg).is_empty());
    }

    #[test]
    fn catches_sensitive_field_past_64kb_via_json_key_paths_without_duplicating_report_hits() {
        let cfg = VeinConfig::default();

        // 1. Sensitive path past 64 KB (redaction_report has no hit for passwordHash, only json_key_paths does).
        let mut existing_hits = RedactionReport::new();
        existing_hits.push(
            RedactionTarget::ResponseBody,
            "auth.token",
            RedactionPattern::SensitiveFieldName,
        );
        // Raw-text fallback hit (bare key name when body was truncated at 64 KB).
        existing_hits.push(
            RedactionTarget::ResponseBody,
            "apiKey",
            RedactionPattern::SensitiveFieldName,
        );

        let mut rv = mk_req(RedactionReport::new(), existing_hits);
        rv.request.response_meta.body_bytes = 150 * 1024;
        rv.request.response_meta.json_key_paths = vec![
            "auth.token".to_owned(),
            "client.apiKey".to_owned(),
            "payload.user.passwordHash".to_owned(),
            "payload.user.passwordHash".to_owned(), // duplicate path in list
            "payload.user.displayName".to_owned(),
        ];

        let findings = SensitiveLeakRule.check(&rv, &cfg);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, RULE_ID);
        assert_eq!(finding.evidence["hit_count"], 3);
        let hits = finding.evidence["hits"].as_array().unwrap();
        let locations: Vec<&str> = hits.iter().filter_map(|h| h["location"].as_str()).collect();
        assert_eq!(
            locations,
            vec!["auth.token", "apiKey", "payload.user.passwordHash"]
        );
        assert!(finding.summary.contains("payload.user.passwordHash"));
    }
}
