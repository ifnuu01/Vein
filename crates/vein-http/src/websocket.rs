//! HTTP/1.1 WebSocket upgrade passthrough tunnel (`Upgrade: websocket`).

use crate::body::ProxyBody;
use crate::headers::{
    ForwardKind, ResponseUpgradeMode, UpstreamHeaderContext, UpstreamTarget,
    build_client_response_headers, build_upstream_headers, capture_headers,
};
use crate::proxy::{
    ProxyState, RequestMeta, UPSTREAM_CONNECT_TIMEOUT, compute_end_ts, elapsed_ms,
    emit_with_redaction, generate_event_id, respond_upstream_unreachable,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use tokio::net::TcpStream;
use vein_core::event::{HttpEvent, IngestMeta};

/// Forwards an HTTP/1.1 WebSocket upgrade to `upstream` and bridges the upgraded
/// byte streams bidirectionally without inspecting or mutating WebSocket frames.
pub(crate) async fn handle_websocket_upgrade(
    mut req: Request<Incoming>,
    upstream: &UpstreamTarget,
    peer_addr: SocketAddr,
    proxy_host: &str,
    path_and_query: &str,
    state: &ProxyState,
    meta: RequestMeta,
) -> Response<ProxyBody> {
    let recorded_req_headers = if meta.is_noise {
        Vec::new()
    } else {
        capture_headers(req.headers())
    };

    // Must attach client upgrade handle before moving `req`.
    let client_upgrade = hyper::upgrade::on(&mut req);

    let mut upstream_resp = match send_upgrade_request(
        &req,
        upstream,
        peer_addr,
        proxy_host,
        state.proxy_port,
        path_and_query,
    )
    .await
    {
        Ok(resp) => resp,
        Err(reason) => {
            return respond_upstream_unreachable(state, meta, recorded_req_headers, &reason);
        }
    };

    let status = upstream_resp.status();
    let preserve_upgrade = status == StatusCode::SWITCHING_PROTOCOLS;

    if preserve_upgrade {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, upstream_upgrade) {
                Ok((client_io, upstream_io)) => {
                    let mut client_stream = TokioIo::new(client_io);
                    let mut upstream_stream = TokioIo::new(upstream_io);
                    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_stream)
                        .await;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "websocket upgrade tunnel failed");
                }
            }
        });
    }

    let upgrade_mode = if preserve_upgrade {
        ResponseUpgradeMode::PreserveUpgrade
    } else {
        ResponseUpgradeMode::StripHopByHop
    };
    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let client_headers =
        build_client_response_headers(&resp_parts.headers, upstream, proxy_host, upgrade_mode);

    if !meta.is_noise {
        let duration_ms = elapsed_ms(meta.start_instant);
        let end_ts_ms = compute_end_ts(meta.start_ts_ms, duration_ms);
        let event = HttpEvent {
            id: generate_event_id(),
            capture_id: None,
            method: meta.method,
            path: meta.raw_path,
            normalized_route: meta.normalized_route,
            query_string: meta.query_string,
            status: status.as_u16(),
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            request_headers: recorded_req_headers,
            response_headers: capture_headers(&client_headers),
            request_body: None,
            response_body: None,
            request_meta: IngestMeta::default(),
            response_meta: IngestMeta::default(),
            traceparent: meta.traceparent,
        };
        emit_with_redaction(
            &state.event_tx,
            event,
            state.redaction_mode,
            state.max_body_bytes,
        );
    }

    let body = if preserve_upgrade {
        ProxyBody::empty()
    } else {
        ProxyBody::passthrough(resp_body)
    };

    let mut client_resp = Response::new(body);
    *client_resp.status_mut() = status;
    *client_resp.headers_mut() = client_headers;
    client_resp
}

async fn send_upgrade_request(
    req: &Request<Incoming>,
    upstream: &UpstreamTarget,
    peer_addr: SocketAddr,
    proxy_host: &str,
    proxy_port: u16,
    path_and_query: &str,
) -> Result<Response<Incoming>, String> {
    let upstream_stream = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((upstream.host.as_str(), upstream.port)),
    )
    .await
    .map_err(|_| "timed out connecting to upstream".to_owned())?
    .map_err(|err| err.to_string())?;
    let _ = upstream_stream.set_nodelay(true);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream_stream))
        .await
        .map_err(|err| err.to_string())?;

    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            tracing::debug!(error = %err, "upstream websocket connection ended");
        }
    });

    let upstream_headers = build_upstream_headers(
        req.headers(),
        upstream,
        UpstreamHeaderContext {
            peer_addr,
            proxy_host,
            proxy_port,
            kind: ForwardKind::WebSocketUpgrade,
        },
    );

    let upstream_uri = path_and_query
        .parse::<http::Uri>()
        .map_err(|err| err.to_string())?;

    let mut upstream_req = Request::new(Empty::<Bytes>::new());
    *upstream_req.method_mut() = req.method().clone();
    *upstream_req.uri_mut() = upstream_uri;
    *upstream_req.headers_mut() = upstream_headers;

    sender
        .send_request(upstream_req)
        .await
        .map_err(|err| err.to_string())
}
