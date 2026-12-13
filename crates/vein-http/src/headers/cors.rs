//! CORS preflight `traceparent` header allowance helper.

use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};

/// Returns `true` when an `OPTIONS` request asks to send `traceparent` via
/// `Access-Control-Request-Headers` (case-insensitive).
#[must_use]
pub fn requests_traceparent_cors_header(method: &Method, headers: &HeaderMap) -> bool {
    if *method != Method::OPTIONS {
        return false;
    }
    headers
        .get_all(ACCESS_CONTROL_REQUEST_HEADERS)
        .iter()
        .any(|val| {
            val.to_str().ok().is_some_and(|s| {
                s.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("traceparent"))
            })
        })
}

/// Ensures `Access-Control-Allow-Headers` includes `traceparent` on `2xx` responses
/// when `preflight_requested` is `true` (appending to existing values, or setting if
/// absent and `Access-Control-Allow-Origin` is present).
pub fn apply_cors_traceparent_header(
    preflight_requested: bool,
    resp_status: StatusCode,
    client_headers: &mut HeaderMap,
) {
    if !preflight_requested || !resp_status.is_success() {
        return;
    }

    if !client_headers.contains_key(ACCESS_CONTROL_ALLOW_HEADERS) {
        if client_headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN) {
            client_headers.insert(
                ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("traceparent"),
            );
        }
        return;
    }

    let existing_values: Vec<String> = client_headers
        .get_all(ACCESS_CONTROL_ALLOW_HEADERS)
        .iter()
        .filter_map(|val| val.to_str().ok().map(str::to_owned))
        .collect();

    let already_allowed = existing_values.iter().any(|s| {
        s.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("traceparent"))
    });
    if already_allowed {
        return;
    }

    let mut joined: Vec<&str> = existing_values
        .iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    joined.push("traceparent");
    if let Ok(val) = HeaderValue::from_str(&joined.join(", ")) {
        client_headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, val);
    }
}
