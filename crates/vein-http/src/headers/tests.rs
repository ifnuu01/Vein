use super::*;
use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS,
};
use http::{Method, StatusCode};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn rewrites_host_origin_and_x_forwarded_headers() {
    let upstream = UpstreamTarget::parse("http://127.0.0.1:3000").unwrap();
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234);

    let mut incoming = HeaderMap::new();
    incoming.insert(HOST, HeaderValue::from_static("localhost:4710"));
    incoming.insert(ORIGIN, HeaderValue::from_static("http://localhost:4710"));
    incoming.insert(CONNECTION, HeaderValue::from_static("keep-alive"));

    // Normal request (e.g. Vite): Origin rewritten to upstream origin.
    let out = build_upstream_headers(
        &incoming,
        &upstream,
        UpstreamHeaderContext {
            peer_addr: peer,
            proxy_host: "localhost:4710",
            proxy_port: 4710,
            kind: ForwardKind::Standard,
        },
    );
    assert_eq!(out.get(HOST).unwrap(), "127.0.0.1:3000");
    assert_eq!(out.get(ORIGIN).unwrap(), "http://127.0.0.1:3000");
    assert_eq!(out.get("x-forwarded-for").unwrap(), "127.0.0.1");
    assert_eq!(out.get("x-forwarded-proto").unwrap(), "http");
    assert_eq!(out.get("x-forwarded-host").unwrap(), "localhost:4710");
    assert_eq!(out.get("x-forwarded-port").unwrap(), "4710");
    assert!(out.get(CONNECTION).is_none());

    // Next.js Server Action: Origin stays aligned with X-Forwarded-Host.
    let next_out = build_upstream_headers(
        &incoming,
        &upstream,
        UpstreamHeaderContext {
            peer_addr: peer,
            proxy_host: "localhost:4710",
            proxy_port: 4710,
            kind: ForwardKind::NextServerAction,
        },
    );
    assert_eq!(next_out.get(HOST).unwrap(), "127.0.0.1:3000");
    assert_eq!(next_out.get(ORIGIN).unwrap(), "http://localhost:4710");
    assert_eq!(next_out.get("x-forwarded-host").unwrap(), "localhost:4710");
}

#[test]
fn rewrites_upstream_location_headers_and_preserves_external_or_relative() {
    let upstream = UpstreamTarget::parse("http://127.0.0.1:3000").unwrap();

    assert_eq!(
        rewrite_location(
            "http://127.0.0.1:3000/dashboard?tab=1",
            &upstream,
            "127.0.0.1:4710"
        ),
        Some("http://127.0.0.1:4710/dashboard?tab=1".to_owned())
    );
    assert_eq!(
        rewrite_location("http://localhost:3000/login", &upstream, "localhost:4710"),
        Some("http://localhost:4710/login".to_owned())
    );
    assert_eq!(
        rewrite_location("//127.0.0.1:3000/items", &upstream, "127.0.0.1:4710"),
        Some("//127.0.0.1:4710/items".to_owned())
    );
    assert_eq!(
        rewrite_location("/relative/path", &upstream, "127.0.0.1:4710"),
        None
    );
    assert_eq!(
        rewrite_location(
            "https://accounts.example.com/oauth",
            &upstream,
            "127.0.0.1:4710"
        ),
        None
    );
}

#[test]
fn escapes_html_in_502_page() {
    let html = render_upstream_unreachable_html(
        Some("http://127.0.0.1:3000/<script>"),
        "connection refused",
    );
    assert!(html.contains(UPSTREAM_UNREACHABLE_CODE));
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
}

#[test]
fn cors_preflight_appends_or_sets_traceparent_header_on_2xx() {
    let mut req_headers = HeaderMap::new();
    req_headers.insert(
        ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("Content-Type, TraceParent"),
    );
    let requested = requests_traceparent_cors_header(&Method::OPTIONS, &req_headers);
    assert!(requested);
    assert!(!requests_traceparent_cors_header(
        &Method::GET,
        &req_headers
    ));

    // Appends when Access-Control-Allow-Headers exists without traceparent.
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    apply_cors_traceparent_header(requested, StatusCode::NO_CONTENT, &mut resp_headers);
    assert_eq!(
        resp_headers.get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
        "Content-Type, Authorization, traceparent"
    );

    // Does not duplicate if already present (case-insensitive).
    let mut dup_headers = HeaderMap::new();
    dup_headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type, Traceparent"),
    );
    apply_cors_traceparent_header(requested, StatusCode::OK, &mut dup_headers);
    assert_eq!(
        dup_headers.get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
        "content-type, Traceparent"
    );

    // Sets when absent and Access-Control-Allow-Origin exists.
    let mut origin_only = HeaderMap::new();
    origin_only.insert(
        ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("http://127.0.0.1:4710"),
    );
    apply_cors_traceparent_header(requested, StatusCode::OK, &mut origin_only);
    assert_eq!(
        origin_only.get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
        "traceparent"
    );

    // Leaves untouched when Access-Control-Allow-Origin is absent or status is non-2xx.
    let mut no_origin = HeaderMap::new();
    apply_cors_traceparent_header(requested, StatusCode::OK, &mut no_origin);
    assert!(no_origin.get(ACCESS_CONTROL_ALLOW_HEADERS).is_none());

    let mut forbidden = HeaderMap::new();
    forbidden.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    apply_cors_traceparent_header(requested, StatusCode::FORBIDDEN, &mut forbidden);
    assert!(forbidden.get(ACCESS_CONTROL_ALLOW_HEADERS).is_none());
}
