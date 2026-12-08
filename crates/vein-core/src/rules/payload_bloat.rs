//! `payload-bloat` (Performance): JSON response > 500 KB, identifying the largest field(s).

use super::RequestRule;
use super::common::{FindingInput, TrackedFinding, build_finding};
use crate::config::VeinConfig;
use crate::event::{Attribution, FieldSize, Finding, RuleClass};
use crate::view::RequestView;
use serde_json::json;

pub const RULE_ID: &str = "payload-bloat";

/// Maximum JSON response body size (500 KB = 512,000 bytes) before `payload-bloat` triggers.
pub const PAYLOAD_BLOAT_MAX_BYTES: u64 = 500 * 1024;

/// Detects oversized JSON responses (> 500 KB) and identifies the largest contributing field paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct PayloadBloatRule;

impl PayloadBloatRule {
    pub(super) fn evaluate_request(
        &self,
        request: &RequestView,
        _config: &VeinConfig,
    ) -> Option<TrackedFinding> {
        let meta = &request.request.response_meta;
        if meta.body_bytes <= PAYLOAD_BLOAT_MAX_BYTES || !is_json_response(request) {
            return None;
        }

        let mut top_fields: Vec<&FieldSize> = meta.field_sizes.iter().collect();
        top_fields.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
        let largest = top_fields.first().copied();

        let largest_desc = largest.map_or_else(
            || "unknown field".to_owned(),
            |f| format!("`{}` ({} bytes)", f.path, f.bytes),
        );
        let top_json: Vec<serde_json::Value> = top_fields
            .iter()
            .take(5)
            .map(|f| json!({ "path": f.path, "bytes": f.bytes }))
            .collect();

        let evidence = json!({
            "body_bytes": meta.body_bytes,
            "threshold_bytes": PAYLOAD_BLOAT_MAX_BYTES,
            "scan_truncated": meta.scan_truncated,
            "largest_field": largest.map(|f| json!({ "path": f.path, "bytes": f.bytes })),
            "largest_fields": top_json,
        });

        let truncated_note = if meta.scan_truncated {
            " (scanner hit 20 MB cap)"
        } else {
            ""
        };

        let finding = build_finding(FindingInput {
            capture_id: request.request.capture_id.clone(),
            rule_id: RULE_ID,
            class: RuleClass::Performance,
            route: request.request.normalized_route.clone(),
            sql_fingerprint: String::new(),
            attribution: Some(Attribution::Exact),
            summary: format!(
                "Payload bloat on `{}`: {} bytes JSON response{truncated_note}; largest field {largest_desc}",
                request.request.normalized_route, meta.body_bytes
            ),
            why: "Oversized JSON payloads slow down serialization, mobile networks, and browser parsing.".to_owned(),
            fix_direction: "Paginate large arrays and omit heavy fields or blobs not needed by the view.".to_owned(),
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

fn is_json_response(request: &RequestView) -> bool {
    let meta = &request.request.response_meta;
    if !meta.json_key_paths.is_empty() || !meta.field_sizes.is_empty() {
        return true;
    }
    request.request.response_headers.iter().any(|(name, val)| {
        name.eq_ignore_ascii_case("content-type") && val.to_ascii_lowercase().contains("json")
    })
}

impl RequestRule for PayloadBloatRule {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn class(&self) -> RuleClass {
        RuleClass::Performance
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
    use crate::event::{HttpEvent, IngestMeta};
    use crate::view::RequestAggregates;
    use std::collections::BTreeSet;

    fn mk_rv(body_bytes: u64, field_sizes: Vec<(&str, usize)>) -> RequestView {
        RequestView {
            request: HttpEvent {
                id: "r1".to_owned(),
                capture_id: None,
                method: "GET".to_owned(),
                path: "/api/export".to_owned(),
                normalized_route: "/api/export".to_owned(),
                query_string: None,
                status: 200,
                start_ts_ms: 100,
                end_ts_ms: 200,
                duration_ms: 100,
                request_headers: Vec::new(),
                response_headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                request_body: None,
                response_body: None,
                request_meta: IngestMeta::default(),
                response_meta: IngestMeta {
                    json_key_paths: vec!["items".to_owned(), "items[].rawLog".to_owned()],
                    field_sizes: field_sizes
                        .into_iter()
                        .map(|(p, b)| FieldSize {
                            path: p.to_owned(),
                            bytes: b,
                        })
                        .collect(),
                    body_bytes,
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
    fn flags_json_over_500kb_and_names_largest_field() {
        let cfg = VeinConfig::default();
        let bloated = mk_rv(
            600 * 1024,
            vec![("items[].rawLog", 580_000), ("items[].id", 1_000)],
        );
        let findings = PayloadBloatRule.check(&bloated, &cfg);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].summary.contains("items[].rawLog"));
        assert_eq!(findings[0].evidence["body_bytes"], json!(600 * 1024));
    }

    #[test]
    fn skips_json_at_or_below_500kb() {
        let cfg = VeinConfig::default();
        let ok = mk_rv(500 * 1024, vec![("items[].id", 500)]);
        assert!(PayloadBloatRule.check(&ok, &cfg).is_empty());
    }
}
