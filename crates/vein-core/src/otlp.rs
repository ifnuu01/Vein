//! Pure OpenTelemetry OTLP/JSON v1 trace exporter (`resourceSpans`).
//!
//! Strictly free of OS-specific APIs and never emits raw credentials, headers,
//! bodies, or unredacted SQL bind parameters.

#[cfg(test)]
mod tests;

use crate::event::{Capture, Finding, HttpEvent, QueryEvent, format_endpoint};
use crate::redact::{redact_url_credentials, scrub_secret_patterns};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const SPAN_KIND_SERVER: u8 = 2;
const SPAN_KIND_CLIENT: u8 = 3;
const STATUS_OK: u8 = 1;
const STATUS_ERROR: u8 = 2;
const MS_TO_NS: i128 = 1_000_000;

/// Exports a capture window's HTTP requests, SQL queries, and findings as an
/// OpenTelemetry OTLP/JSON v1 `resourceSpans` payload.
#[must_use]
pub fn export_otlp_traces_json(
    capture: &Capture,
    requests: &[HttpEvent],
    queries: &[QueryEvent],
    findings: &[Finding],
) -> Value {
    let request_ids: HashSet<&str> = requests.iter().map(|r| r.id.as_str()).collect();
    let mut req_span_map: HashMap<&str, (String, String)> = HashMap::with_capacity(requests.len());
    let mut spans: Vec<Value> = Vec::with_capacity(requests.len() + queries.len());

    for req in requests {
        let (trace_id, span_id) = match req.traceparent.as_deref().and_then(parse_w3c_traceparent) {
            Some(parsed) => parsed,
            None => (
                derive_trace_id("vein:req:trace", &req.id),
                derive_span_id("vein:req:span", &req.id),
            ),
        };
        req_span_map.insert(req.id.as_str(), (trace_id.clone(), span_id.clone()));

        let events: Vec<Value> = findings
            .iter()
            .filter(|f| finding_matches_request(f, req, &request_ids))
            .map(|f| build_finding_event(f, req.start_ts_ms))
            .collect();

        spans.push(build_http_span(req, &trace_id, &span_id, events));
    }

    for query in queries {
        let linked = query
            .request_id
            .as_deref()
            .and_then(|rid| req_span_map.get(rid));
        let (trace_id, parent_span_id) = match linked {
            Some((tid, sid)) => (tid.clone(), Some(sid.clone())),
            None => {
                let tid = query
                    .traceparent
                    .as_deref()
                    .and_then(parse_w3c_traceparent)
                    .map_or_else(|| derive_trace_id("vein:qry:trace", &query.id), |(t, _)| t);
                (tid, None)
            }
        };
        let span_id = derive_span_id("vein:qry:span", &query.id);
        spans.push(build_query_span(
            query,
            &trace_id,
            &span_id,
            parent_span_id.as_deref(),
        ));
    }

    json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        str_attr("service.name", "vein"),
                        str_attr("vein.capture.id", &capture.id),
                        str_attr("vein.capture.label", &scrub_secret_patterns(&capture.label)),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "vein",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "spans": spans,
                    }
                ]
            }
        ]
    })
}

fn build_http_span(req: &HttpEvent, trace_id: &str, span_id: &str, events: Vec<Value>) -> Value {
    let clean_route = scrub_secret_patterns(&req.normalized_route);
    let clean_path = scrub_url_path(&req.path);
    let end_ms = req.end_ts_ms.max(req.start_ts_ms);
    let status_code = if req.status >= 500 {
        STATUS_ERROR
    } else {
        STATUS_OK
    };

    json!({
        "traceId": trace_id,
        "spanId": span_id,
        "name": format!("{} {}", req.method, clean_route),
        "kind": SPAN_KIND_SERVER,
        "startTimeUnixNano": ms_to_unix_nano_str(req.start_ts_ms),
        "endTimeUnixNano": ms_to_unix_nano_str(end_ms),
        "attributes": [
            str_attr("http.request.method", &req.method),
            str_attr("url.path", &clean_path),
            str_attr("http.route", &clean_route),
            int_attr("http.response.status_code", i64::from(req.status)),
        ],
        "events": events,
        "status": {
            "code": status_code,
        }
    })
}

fn build_query_span(
    query: &QueryEvent,
    trace_id: &str,
    span_id: &str,
    parent_span_id: Option<&str>,
) -> Value {
    let end_ms = query.end_ts_ms.max(query.start_ts_ms);
    let op = query
        .command_tag
        .as_deref()
        .and_then(|tag| tag.split_whitespace().next())
        .filter(|s| !s.is_empty())
        .unwrap_or("SQL");
    let status_code = if query.error_message.is_some() {
        STATUS_ERROR
    } else {
        STATUS_OK
    };

    let mut obj = json!({
        "traceId": trace_id,
        "spanId": span_id,
        "name": format!("postgresql {op}"),
        "kind": SPAN_KIND_CLIENT,
        "startTimeUnixNano": ms_to_unix_nano_str(query.start_ts_ms),
        "endTimeUnixNano": ms_to_unix_nano_str(end_ms),
        "attributes": [
            str_attr("db.system", "postgresql"),
            str_attr("db.statement", &scrub_secret_patterns(&query.sql_normalized)),
            str_attr("vein.attribution", query.attribution.as_str()),
            str_attr("vein.sql.fingerprint", &query.sql_fingerprint),
        ],
        "status": {
            "code": status_code,
        }
    });

    if let Some(parent_id) = parent_span_id
        && let Some(map) = obj.as_object_mut()
    {
        map.insert(
            "parentSpanId".to_owned(),
            Value::String(parent_id.to_owned()),
        );
    }

    obj
}

fn build_finding_event(finding: &Finding, fallback_ts_ms: i64) -> Value {
    let ts_ms = finding.last_seen_ts_ms.max(fallback_ts_ms);
    let clean_summary = scrub_secret_patterns(&finding.summary);
    json!({
        "timeUnixNano": ms_to_unix_nano_str(ts_ms),
        "name": format!("finding.{}", finding.rule_id),
        "attributes": [
            str_attr("severity", finding.class.as_str()),
            str_attr("summary", &clean_summary),
            str_attr("vein.rule_id", &finding.rule_id),
        ]
    })
}

fn finding_matches_request(
    finding: &Finding,
    req: &HttpEvent,
    request_ids: &HashSet<&str>,
) -> bool {
    if let Some(ev_req_id) = finding.evidence.get("request_id").and_then(Value::as_str)
        && request_ids.contains(ev_req_id)
    {
        return ev_req_id == req.id;
    }

    let req_ep = format_endpoint(&req.method, &req.normalized_route);
    if finding.method.trim().is_empty() {
        finding.route == req.normalized_route || finding.route == req_ep
    } else {
        finding.endpoint() == req_ep
    }
}

/// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) into lowercase `(trace_id, span_id)`.
fn parse_w3c_traceparent(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00" || trace_id.len() != 32 || span_id.len() != 16 || flags.len() != 2 {
        return None;
    }
    let valid_hex = [trace_id, span_id, flags]
        .into_iter()
        .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !valid_hex || trace_id.bytes().all(|b| b == b'0') || span_id.bytes().all(|b| b == b'0') {
        return None;
    }
    Some((trace_id.to_ascii_lowercase(), span_id.to_ascii_lowercase()))
}

fn derive_trace_id(namespace: &str, id: &str) -> String {
    let digest = Sha256::digest(format!("{namespace}:{id}").as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes.iter().all(|b| *b == 0) {
        bytes[0] = 1;
    }
    bytes_to_hex(&bytes)
}

fn derive_span_id(namespace: &str, id: &str) -> String {
    let digest = Sha256::digest(format!("{namespace}:{id}").as_bytes());
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    if bytes.iter().all(|b| *b == 0) {
        bytes[0] = 1;
    }
    bytes_to_hex(&bytes)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn scrub_url_path(raw: &str) -> String {
    let creds_scrubbed = redact_url_credentials(raw);
    scrub_secret_patterns(&creds_scrubbed)
}

fn ms_to_unix_nano_str(ts_ms: i64) -> String {
    let clamped = i128::from(ts_ms.max(0));
    clamped.saturating_mul(MS_TO_NS).to_string()
}

fn str_attr(key: &str, value: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": value }
    })
}

fn int_attr(key: &str, value: i64) -> Value {
    json!({
        "key": key,
        "value": { "intValue": value }
    })
}
