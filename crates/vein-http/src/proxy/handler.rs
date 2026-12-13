//! HTTP request forwarding, noise passthrough, and 502 error response generation.

use super::{
    ProxyState, RequestMeta, compute_end_ts, elapsed_ms, emit_with_redaction, generate_event_id,
};
use crate::body::{ProxyBody, RequestCaptureSlot, TapRequestBody};
use crate::capture::{BodyCapture, CapturedBody};
use crate::headers::{
    ForwardKind, PROXY_ERROR_HEADER, ResponseUpgradeMode, UPSTREAM_UNREACHABLE_CODE,
    UpstreamHeaderContext, UpstreamTarget, apply_cors_traceparent_header,
    build_client_response_headers, build_upstream_headers, capture_headers, extract_proxy_host,
    is_websocket_upgrade, render_upstream_unreachable_html, requests_traceparent_cors_header,
};
use crate::websocket::handle_websocket_upgrade;
use chrono::Utc;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use hyper::body::Incoming;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use vein_core::event::{HttpEvent, IngestMeta};
use vein_core::route::normalize_request_route;

pub(super) async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: Arc<ProxyState>,
) -> Response<ProxyBody> {
    let start_instant = Instant::now();
    let start_ts_ms = Utc::now().timestamp_millis();

    let method = req.method().as_str().to_owned();
    let raw_path = req.uri().path().to_owned();
    let query_string = req.uri().query().map(str::to_owned);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();

    let has_next_action = req.headers().contains_key("next-action");
    let normalized_route =
        normalize_request_route(&method, &raw_path, &state.route_rules, has_next_action);
    let is_noise = state.noise_filter.is_noise(&raw_path);
    let is_ws = is_websocket_upgrade(req.headers());
    let cors_traceparent_preflight = requests_traceparent_cors_header(req.method(), req.headers());
    let proxy_host = extract_proxy_host(req.headers(), state.proxy_port);
    let traceparent = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let meta = RequestMeta {
        method,
        raw_path,
        normalized_route,
        query_string,
        start_ts_ms,
        start_instant,
        traceparent,
        is_noise,
    };

    if meta.is_noise {
        state.metrics.inc_noise_filtered();
    }

    let Some(upstream) = state.upstream.as_ref() else {
        let reason = state
            .upstream_parse_error
            .as_deref()
            .unwrap_or("upstream.app is not configured");
        let req_headers = if meta.is_noise {
            Vec::new()
        } else {
            capture_headers(req.headers())
        };
        return respond_upstream_unreachable(&state, meta, req_headers, reason);
    };

    if is_ws {
        return handle_websocket_upgrade(
            req,
            upstream,
            peer_addr,
            &proxy_host,
            &path_and_query,
            &state,
            meta,
        )
        .await;
    }

    let forward_kind = if has_next_action {
        ForwardKind::NextServerAction
    } else {
        ForwardKind::Standard
    };

    if meta.is_noise {
        return forward_noise_request(
            req,
            upstream,
            peer_addr,
            &proxy_host,
            &path_and_query,
            forward_kind,
            cors_traceparent_preflight,
            &state,
        )
        .await;
    }

    let recorded_req_headers = capture_headers(req.headers());
    let req_ct = header_str(req.headers(), CONTENT_TYPE);
    let req_ce = header_str(req.headers(), CONTENT_ENCODING);
    let req_slot = RequestCaptureSlot::new(BodyCapture::new(
        req_ct.as_deref(),
        req_ce.as_deref(),
        state.max_body_bytes,
    ));

    let (parts, incoming_body) = req.into_parts();
    let upstream_uri = match upstream.build_uri(&path_and_query) {
        Ok(uri) => uri,
        Err(err) => {
            return respond_upstream_unreachable(
                &state,
                meta,
                recorded_req_headers,
                &err.to_string(),
            );
        }
    };

    let upstream_headers = build_upstream_headers(
        &parts.headers,
        upstream,
        UpstreamHeaderContext {
            peer_addr,
            proxy_host: &proxy_host,
            proxy_port: state.proxy_port,
            kind: forward_kind,
        },
    );

    let mut upstream_req = Request::new(TapRequestBody::new(incoming_body, req_slot.clone()));
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = upstream_uri;
    *upstream_req.headers_mut() = upstream_headers;

    let upstream_resp = match state.inspected_client.request(upstream_req).await {
        Ok(resp) => resp,
        Err(err) => {
            return respond_upstream_unreachable(
                &state,
                meta,
                recorded_req_headers,
                &err.to_string(),
            );
        }
    };

    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let status = resp_parts.status.as_u16();
    let mut client_headers = build_client_response_headers(
        &resp_parts.headers,
        upstream,
        &proxy_host,
        ResponseUpgradeMode::StripHopByHop,
    );
    apply_cors_traceparent_header(
        cors_traceparent_preflight,
        resp_parts.status,
        &mut client_headers,
    );
    let recorded_resp_headers = capture_headers(&client_headers);

    let resp_ct = header_str(&resp_parts.headers, CONTENT_TYPE);
    let resp_ce = header_str(&resp_parts.headers, CONTENT_ENCODING);
    let resp_capture =
        BodyCapture::new(resp_ct.as_deref(), resp_ce.as_deref(), state.max_body_bytes);

    let event_tx = state.event_tx.clone();
    let redaction_mode = state.redaction_mode;
    let max_body_bytes = state.max_body_bytes;

    let on_finish = Box::new(move |captured_resp: CapturedBody| {
        let captured_req = req_slot.finalize();
        let duration_ms = elapsed_ms(meta.start_instant);
        let end_ts_ms = compute_end_ts(meta.start_ts_ms, duration_ms);

        let event = HttpEvent {
            id: generate_event_id(),
            capture_id: None,
            method: meta.method,
            path: meta.raw_path,
            normalized_route: meta.normalized_route,
            query_string: meta.query_string,
            status,
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            request_headers: recorded_req_headers,
            response_headers: recorded_resp_headers,
            request_body: captured_req.preview,
            response_body: captured_resp.preview,
            request_meta: captured_req.meta,
            response_meta: captured_resp.meta,
            traceparent: meta.traceparent,
        };

        emit_with_redaction(&event_tx, event, redaction_mode, max_body_bytes);
    });

    let mut client_resp = Response::new(ProxyBody::inspected(resp_body, resp_capture, on_finish));
    *client_resp.status_mut() = resp_parts.status;
    *client_resp.headers_mut() = client_headers;
    client_resp
}

#[allow(clippy::too_many_arguments)]
async fn forward_noise_request(
    req: Request<Incoming>,
    upstream: &UpstreamTarget,
    peer_addr: SocketAddr,
    proxy_host: &str,
    path_and_query: &str,
    forward_kind: ForwardKind,
    cors_traceparent_preflight: bool,
    state: &ProxyState,
) -> Response<ProxyBody> {
    let (parts, incoming_body) = req.into_parts();
    let Ok(upstream_uri) = upstream.build_uri(path_and_query) else {
        return build_502_response(state.upstream_raw.as_deref(), "invalid upstream URI").0;
    };

    let upstream_headers = build_upstream_headers(
        &parts.headers,
        upstream,
        UpstreamHeaderContext {
            peer_addr,
            proxy_host,
            proxy_port: state.proxy_port,
            kind: forward_kind,
        },
    );

    let mut upstream_req = Request::new(incoming_body);
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = upstream_uri;
    *upstream_req.headers_mut() = upstream_headers;

    match state.passthrough_client.request(upstream_req).await {
        Ok(resp) => {
            let (resp_parts, body) = resp.into_parts();
            let mut client_headers = build_client_response_headers(
                &resp_parts.headers,
                upstream,
                proxy_host,
                ResponseUpgradeMode::StripHopByHop,
            );
            apply_cors_traceparent_header(
                cors_traceparent_preflight,
                resp_parts.status,
                &mut client_headers,
            );
            let mut client_resp = Response::new(ProxyBody::passthrough(body));
            *client_resp.status_mut() = resp_parts.status;
            *client_resp.headers_mut() = client_headers;
            client_resp
        }
        Err(err) => build_502_response(state.upstream_raw.as_deref(), &err.to_string()).0,
    }
}

pub(crate) fn respond_upstream_unreachable(
    state: &ProxyState,
    meta: RequestMeta,
    request_headers: Vec<(String, String)>,
    reason: &str,
) -> Response<ProxyBody> {
    let (resp, html) = build_502_response(state.upstream_raw.as_deref(), reason);

    if !meta.is_noise {
        let duration_ms = elapsed_ms(meta.start_instant);
        let end_ts_ms = compute_end_ts(meta.start_ts_ms, duration_ms);
        let body_len = u64::try_from(html.len()).unwrap_or(u64::MAX);
        let event = HttpEvent {
            id: generate_event_id(),
            capture_id: None,
            method: meta.method,
            path: meta.raw_path,
            normalized_route: meta.normalized_route,
            query_string: meta.query_string,
            status: StatusCode::BAD_GATEWAY.as_u16(),
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            request_headers,
            response_headers: capture_headers(resp.headers()),
            request_body: None,
            response_body: Some(html),
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta {
                body_bytes: body_len,
                ..IngestMeta::default()
            },
            traceparent: meta.traceparent,
        };
        emit_with_redaction(
            &state.event_tx,
            event,
            state.redaction_mode,
            state.max_body_bytes,
        );
    }

    resp
}

fn build_502_response(upstream_raw: Option<&str>, reason: &str) -> (Response<ProxyBody>, String) {
    let html = render_upstream_unreachable_html(upstream_raw, reason);
    let mut resp = Response::new(ProxyBody::full(html.clone()));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        PROXY_ERROR_HEADER,
        HeaderValue::from_static(UPSTREAM_UNREACHABLE_CODE),
    );
    (resp, html)
}

fn header_str(headers: &HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}
