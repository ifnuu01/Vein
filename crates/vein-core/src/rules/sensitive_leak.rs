//! `sensitive-leak` (High): sensitive field/secret in HTTP response or token in query string via `RedactionReport`.

use super::RequestRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{
    Attribution, Finding, RedactionHit, RedactionPattern, RedactionTarget, RuleClass,
};
use crate::view::RequestView;
use serde_json::{Value, json};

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
        let mut leak_hits: Vec<&RedactionHit> = Vec::new();

        for hit in &request.request.response_meta.redaction_report.hits {
            if is_response_leak_hit(hit) {
                leak_hits.push(hit);
            }
        }

        for hit in &request.request.request_meta.redaction_report.hits {
            if hit.target == RedactionTarget::QueryString {
                leak_hits.push(hit);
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
}
