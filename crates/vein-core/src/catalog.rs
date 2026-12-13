//! Auto-discovered API catalog (OpenAPI 3.1) and sensitive-field exposure matrix.

use crate::event::{Finding, HttpEvent, RuleClass, format_endpoint};
use crate::redact::is_sensitive_field_name;
use crate::rules::{AuditPack, rule_meta};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Auto-discovered HTTP API catalog and per-endpoint sensitive-field exposure matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiCatalog {
    pub total_endpoints: usize,
    pub endpoints: Vec<CatalogEndpoint>,
    pub security_matrix: Vec<SecurityMatrixRow>,
}

/// Aggregated schema and traffic metadata for a single normalized `METHOD /route` endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogEndpoint {
    pub method: String,
    pub route: String,
    pub count: usize,
    pub statuses: Vec<u16>,
    pub avg_duration_ms: f64,
    pub request_keys: Vec<String>,
    pub response_keys: Vec<String>,
}

/// Sensitive-data and security-finding exposure summary for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityMatrixRow {
    pub endpoint: String,
    pub sensitive_fields: Vec<String>,
    pub redaction_hits: usize,
    pub security_findings: Vec<String>,
}

#[derive(Default)]
struct EndpointAccum {
    method: String,
    route: String,
    count: usize,
    total_duration_ms: u128,
    statuses: BTreeSet<u16>,
    request_keys: BTreeSet<String>,
    response_keys: BTreeSet<String>,
    sensitive_fields: BTreeSet<String>,
    redaction_hits: usize,
}

/// Builds an [`ApiCatalog`] and [`SecurityMatrixRow`] list from captured HTTP requests and findings.
#[must_use]
pub fn build_api_catalog(requests: &[HttpEvent], findings: &[Finding]) -> ApiCatalog {
    let mut by_endpoint: BTreeMap<(String, String), EndpointAccum> = BTreeMap::new();

    for req in requests {
        let method = normalize_method(&req.method);
        let route = if req.normalized_route.trim().is_empty() {
            req.path.clone()
        } else {
            req.normalized_route.clone()
        };
        let key = (route.clone(), method.clone());
        let acc = by_endpoint.entry(key).or_default();
        acc.method = method;
        acc.route = route;
        acc.count = acc.count.saturating_add(1);
        acc.total_duration_ms = acc
            .total_duration_ms
            .saturating_add(u128::from(req.duration_ms));
        acc.statuses.insert(req.status);

        for path in &req.request_meta.json_key_paths {
            acc.request_keys.insert(path.clone());
            if is_catalog_sensitive_key(path) {
                acc.sensitive_fields.insert(path.clone());
            }
        }
        for path in &req.response_meta.json_key_paths {
            acc.response_keys.insert(path.clone());
            if is_catalog_sensitive_key(path) {
                acc.sensitive_fields.insert(path.clone());
            }
        }
        if let Some(qs) = req.query_string.as_deref() {
            for pair in qs.split('&') {
                let param = pair.split_once('=').map_or(pair, |(k, _)| k).trim();
                if !param.is_empty() && is_catalog_sensitive_key(param) {
                    acc.sensitive_fields.insert(format!("query.{param}"));
                }
            }
        }

        for hit in req
            .request_meta
            .redaction_report
            .hits
            .iter()
            .chain(req.response_meta.redaction_report.hits.iter())
        {
            acc.redaction_hits = acc.redaction_hits.saturating_add(1);
            let loc = hit.location.trim();
            if !loc.is_empty() {
                acc.sensitive_fields.insert(loc.to_owned());
            }
        }
    }

    let mut findings_by_endpoint: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for finding in findings {
        if !is_security_finding(finding) {
            continue;
        }
        if finding.method.trim().is_empty() {
            for acc in by_endpoint.values() {
                if acc.route == finding.route {
                    let ep = format_endpoint(&acc.method, &acc.route);
                    findings_by_endpoint
                        .entry(ep)
                        .or_default()
                        .insert(finding.rule_id.clone());
                }
            }
        } else {
            let ep = finding.endpoint();
            findings_by_endpoint
                .entry(ep)
                .or_default()
                .insert(finding.rule_id.clone());
        }
    }

    let mut endpoints = Vec::with_capacity(by_endpoint.len());
    let mut security_matrix = Vec::with_capacity(by_endpoint.len());

    for acc in by_endpoint.into_values() {
        let ep_label = format_endpoint(&acc.method, &acc.route);
        let avg_duration_ms = if acc.count == 0 {
            0.0
        } else {
            (acc.total_duration_ms as f64) / (acc.count as f64)
        };
        let security_findings = findings_by_endpoint
            .remove(&ep_label)
            .map(|set| set.into_iter().collect())
            .unwrap_or_default();

        endpoints.push(CatalogEndpoint {
            method: acc.method,
            route: acc.route,
            count: acc.count,
            statuses: acc.statuses.into_iter().collect(),
            avg_duration_ms,
            request_keys: acc.request_keys.into_iter().collect(),
            response_keys: acc.response_keys.into_iter().collect(),
        });

        security_matrix.push(SecurityMatrixRow {
            endpoint: ep_label,
            sensitive_fields: acc.sensitive_fields.into_iter().collect(),
            redaction_hits: acc.redaction_hits,
            security_findings,
        });
    }

    ApiCatalog {
        total_endpoints: endpoints.len(),
        endpoints,
        security_matrix,
    }
}

/// Converts an [`ApiCatalog`] into an OpenAPI `3.1.0` JSON document.
#[must_use]
pub fn to_openapi_json(catalog: &ApiCatalog) -> Value {
    let mut paths = Map::new();

    for ep in &catalog.endpoints {
        let (openapi_path, path_params) = to_openapi_path(&ep.route);
        let method_key = ep.method.to_ascii_lowercase();

        let mut operation = Map::new();
        operation.insert(
            "summary".to_owned(),
            Value::String(format!("{} {}", ep.method, ep.route)),
        );
        operation.insert("x-vein-count".to_owned(), json!(ep.count));
        operation.insert(
            "x-vein-avg-duration-ms".to_owned(),
            json!(ep.avg_duration_ms),
        );

        if !path_params.is_empty() {
            let params: Vec<Value> = path_params
                .into_iter()
                .map(|name| {
                    json!({
                        "name": name,
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    })
                })
                .collect();
            operation.insert("parameters".to_owned(), Value::Array(params));
        }

        if !ep.request_keys.is_empty() {
            let schema = build_schema_from_paths(&ep.request_keys);
            operation.insert(
                "requestBody".to_owned(),
                json!({
                    "required": true,
                    "content": {
                        "application/json": { "schema": schema }
                    }
                }),
            );
        }

        let mut responses = Map::new();
        let resp_schema = if ep.response_keys.is_empty() {
            None
        } else {
            Some(build_schema_from_paths(&ep.response_keys))
        };
        let status_codes: Vec<u16> = if ep.statuses.is_empty() {
            vec![200]
        } else {
            ep.statuses.clone()
        };
        for status in status_codes {
            let mut resp_obj = Map::new();
            resp_obj.insert(
                "description".to_owned(),
                Value::String(format!("HTTP {status}")),
            );
            if let Some(schema) = &resp_schema {
                resp_obj.insert(
                    "content".to_owned(),
                    json!({
                        "application/json": { "schema": schema }
                    }),
                );
            }
            responses.insert(status.to_string(), Value::Object(resp_obj));
        }
        operation.insert("responses".to_owned(), Value::Object(responses));

        let path_item = paths
            .entry(openapi_path)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(obj) = path_item.as_object_mut() {
            obj.insert(method_key, Value::Object(operation));
        }
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Vein Runtime API Catalog",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "paths": Value::Object(paths),
    })
}

fn normalize_method(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "GET".to_owned()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

fn is_security_finding(finding: &Finding) -> bool {
    if rule_meta(&finding.rule_id).is_some_and(|meta| meta.pack == AuditPack::Security) {
        return true;
    }
    matches!(finding.class, RuleClass::Critical | RuleClass::High)
        && (finding.rule_id.contains("leak")
            || finding.rule_id.contains("auth")
            || finding.rule_id.contains("cors")
            || finding.rule_id.contains("cookie")
            || finding.rule_id.contains("mass-assignment"))
}

fn is_catalog_sensitive_key(path: &str) -> bool {
    for raw_seg in path.split('.') {
        let seg = raw_seg.trim_end_matches("[]").trim();
        if seg.is_empty() {
            continue;
        }
        if is_sensitive_field_name(seg) {
            return true;
        }
        let words = split_words(seg);
        for (idx, word) in words.iter().enumerate() {
            if matches!(
                word.as_str(),
                "email" | "phone" | "ssn" | "password" | "secret" | "token" | "salary" | "pin"
            ) {
                return true;
            }
            let next = words.get(idx + 1).map(String::as_str);
            if matches!(
                (word.as_str(), next),
                ("api", Some("key")) | ("credit", Some("card")) | ("vendor", Some("cost"))
            ) {
                return true;
            }
        }
    }
    false
}

fn split_words(ident: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower_or_digit = false;

    for ch in ident.chars() {
        if ch == '_' || ch == '-' || ch == '.' || ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_lower_or_digit = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower_or_digit && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn to_openapi_path(route: &str) -> (String, Vec<String>) {
    let clean = route.trim();
    let path_only = clean
        .strip_prefix("POST ")
        .unwrap_or(clean)
        .split_once(' ')
        .map_or(clean, |(p, _)| p);
    let mut params = Vec::new();
    let mut out = String::new();

    for seg in path_only.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        if let Some(param) = seg.strip_prefix(':') {
            params.push(param.to_owned());
            out.push('{');
            out.push_str(param);
            out.push('}');
        } else {
            if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                params.push(inner.to_owned());
            }
            out.push_str(seg);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    (out, params)
}

fn build_schema_from_paths(key_paths: &[String]) -> Value {
    let mut root = json!({ "type": "object", "properties": {} });
    for path in key_paths {
        let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        insert_schema_path(&mut root, &segments);
    }
    root
}

fn insert_schema_path(node: &mut Value, segments: &[&str]) {
    let Some((&first, rest)) = segments.split_first() else {
        return;
    };
    let is_array = first.ends_with("[]");
    let field_name = first.trim_end_matches("[]");

    if field_name.is_empty() && is_array {
        ensure_array_schema(node);
        if let Some(items) = node.get_mut("items") {
            insert_schema_path(items, rest);
        }
        return;
    }

    ensure_object_schema(node);
    let Some(props) = node.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };

    let entry = props.entry(field_name.to_owned()).or_insert_with(|| {
        if is_array {
            json!({ "type": "array", "items": {} })
        } else if rest.is_empty() {
            json!({ "type": "string" })
        } else {
            json!({ "type": "object", "properties": {} })
        }
    });

    if is_array {
        ensure_array_schema(entry);
        if let Some(items) = entry.get_mut("items") {
            if rest.is_empty() {
                if items.as_object().is_some_and(Map::is_empty) {
                    *items = json!({ "type": "string" });
                }
            } else {
                insert_schema_path(items, rest);
            }
        }
    } else if !rest.is_empty() {
        insert_schema_path(entry, rest);
    }
}

fn ensure_object_schema(node: &mut Value) {
    if !node.is_object() {
        *node = json!({ "type": "object", "properties": {} });
        return;
    }
    if let Some(obj) = node.as_object_mut() {
        obj.insert("type".to_owned(), Value::String("object".to_owned()));
        obj.entry("properties".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

fn ensure_array_schema(node: &mut Value) {
    if !node.is_object() {
        *node = json!({ "type": "array", "items": {} });
        return;
    }
    if let Some(obj) = node.as_object_mut() {
        obj.insert("type".to_owned(), Value::String("array".to_owned()));
        obj.entry("items".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

#[cfg(test)]
mod tests;
