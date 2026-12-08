//! Upstream target parsing, HTTP header rewriting (`Host`, `Origin`,
//! `X-Forwarded-*`, `Location`), hop-by-hop filtering, and 502 error rendering.

use http::header::{CONNECTION, HOST, HeaderName, HeaderValue, LOCATION, ORIGIN, UPGRADE};
use http::{HeaderMap, Uri};
use std::net::SocketAddr;
use thiserror::Error;

/// Header attached to 502 responses and recorded events when the upstream app is unreachable.
pub const PROXY_ERROR_HEADER: &str = "x-vein-proxy-error";

/// Value recorded in [`PROXY_ERROR_HEADER`] for unreachable upstream failures.
pub const UPSTREAM_UNREACHABLE_CODE: &str = "upstream_unreachable";

const HOP_BY_HOP_HEADERS: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Error returned when an `upstream.app` URL cannot be parsed.
#[derive(Debug, Error)]
pub enum UpstreamParseError {
    #[error("invalid upstream URL `{url}`: {reason}")]
    InvalidUrl { url: String, reason: String },
}

/// Pre-parsed upstream HTTP target derived from `vein.yml` `upstream.app`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    pub raw_url: String,
    pub scheme: String,
    pub authority: String,
    pub host: String,
    pub port: u16,
    pub origin: String,
}

impl UpstreamTarget {
    /// Parses an `http://` or `https://` upstream URL once at startup.
    pub fn parse(raw: &str) -> Result<Self, UpstreamParseError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let uri: Uri = trimmed
            .parse()
            .map_err(|err| UpstreamParseError::InvalidUrl {
                url: raw.to_owned(),
                reason: format!("{err}"),
            })?;

        let scheme = uri
            .scheme_str()
            .filter(|s| *s == "http" || *s == "https")
            .ok_or_else(|| UpstreamParseError::InvalidUrl {
                url: raw.to_owned(),
                reason: "scheme must be `http` or `https`".to_owned(),
            })?
            .to_owned();

        let authority = uri
            .authority()
            .ok_or_else(|| UpstreamParseError::InvalidUrl {
                url: raw.to_owned(),
                reason: "missing host/authority".to_owned(),
            })?;

        let host = authority.host().to_owned();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = authority.port_u16().unwrap_or(default_port);
        let authority_str = authority.as_str().to_owned();
        let origin = format!("{scheme}://{authority_str}");

        Ok(Self {
            raw_url: trimmed.to_owned(),
            scheme,
            authority: authority_str,
            host,
            port,
            origin,
        })
    }

    /// Builds the full upstream URI for an incoming path-and-query.
    pub fn build_uri(&self, path_and_query: &str) -> Result<Uri, http::Error> {
        let normalized_pq = if path_and_query.starts_with('/') {
            path_and_query
        } else {
            "/"
        };
        Uri::builder()
            .scheme(self.scheme.as_str())
            .authority(self.authority.as_str())
            .path_and_query(normalized_pq)
            .build()
    }
}

/// Returns `true` when headers request an HTTP/1.1 WebSocket upgrade.
#[must_use]
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_ws_upgrade = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));

    if !has_ws_upgrade {
        return false;
    }

    headers.get_all(CONNECTION).iter().any(|val| {
        val.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

/// Copies an [`http::HeaderMap`] into owned `(name, value)` pairs for event recording.
#[must_use]
pub fn capture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// Extracts the incoming `Host` header, falling back to `127.0.0.1:<proxy_port>`.
#[must_use]
pub fn extract_proxy_host(headers: &HeaderMap, proxy_port: u16) -> String {
    headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("127.0.0.1:{proxy_port}"), str::to_owned)
}

/// Forwarding behavior for request header rewriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardKind {
    /// Regular HTTP/1.1 request: strip hop-by-hop headers and rewrite proxy `Origin` to upstream.
    Standard,
    /// Next.js Server Action (`Next-Action` header): keep `Origin` aligned with `X-Forwarded-Host`.
    NextServerAction,
    /// WebSocket upgrade handshake: preserve `Connection: Upgrade`, `Upgrade`, and `Sec-WebSocket-*`.
    WebSocketUpgrade,
}

/// Hop-by-hop handling mode for upstream response headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseUpgradeMode {
    StripHopByHop,
    PreserveUpgrade,
}

/// Bundled context for rewriting outgoing upstream request headers.
#[derive(Debug, Clone, Copy)]
pub struct UpstreamHeaderContext<'a> {
    pub peer_addr: SocketAddr,
    pub proxy_host: &'a str,
    pub proxy_port: u16,
    pub kind: ForwardKind,
}

/// Rewrites request headers before forwarding to `upstream`.
///
/// - Strips hop-by-hop headers unless `ctx.kind == ForwardKind::WebSocketUpgrade`.
/// - Rewrites `Host` to `upstream.authority`.
/// - Sets/appends `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`.
/// - Rewrites `Origin` pointing at Vein's proxy to `upstream.origin`, EXCEPT on Next.js Server
///   Actions where Next.js strictly compares `Origin` against `X-Forwarded-Host`.
#[must_use]
pub fn build_upstream_headers(
    incoming: &HeaderMap,
    upstream: &UpstreamTarget,
    ctx: UpstreamHeaderContext<'_>,
) -> HeaderMap {
    let connection_tokens = collect_connection_header_tokens(incoming);
    let preserve_upgrade = matches!(ctx.kind, ForwardKind::WebSocketUpgrade);
    let keep_origin_for_next_action = matches!(ctx.kind, ForwardKind::NextServerAction);
    let mut out = HeaderMap::with_capacity(incoming.len() + 4);

    for (name, value) in incoming {
        let lower = name.as_str();
        if !preserve_upgrade && is_hop_by_hop(lower, &connection_tokens) {
            continue;
        }
        if name == HOST {
            continue;
        }
        if name == ORIGIN
            && !keep_origin_for_next_action
            && let Ok(origin_str) = value.to_str()
            && is_proxy_origin(origin_str, ctx.proxy_host, ctx.proxy_port)
            && let Ok(rewritten) = HeaderValue::from_str(&upstream.origin)
        {
            out.append(ORIGIN, rewritten);
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    if let Ok(host_val) = HeaderValue::from_str(&upstream.authority) {
        out.insert(HOST, host_val);
    }

    // X-Forwarded-For
    let client_ip = ctx.peer_addr.ip().to_string();
    let xff_name = HeaderName::from_static("x-forwarded-for");
    let xff_val = match out.get(&xff_name).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {client_ip}"),
        _ => client_ip,
    };
    if let Ok(val) = HeaderValue::from_str(&xff_val) {
        out.insert(xff_name, val);
    }

    // X-Forwarded-Proto
    let xfproto = HeaderName::from_static("x-forwarded-proto");
    if !out.contains_key(&xfproto) {
        out.insert(xfproto, HeaderValue::from_static("http"));
    }

    // X-Forwarded-Host
    let xfhost = HeaderName::from_static("x-forwarded-host");
    if !out.contains_key(&xfhost)
        && let Ok(val) = HeaderValue::from_str(ctx.proxy_host)
    {
        out.insert(xfhost, val);
    }

    // X-Forwarded-Port
    let xfport = HeaderName::from_static("x-forwarded-port");
    if !out.contains_key(&xfport)
        && let Ok(val) = HeaderValue::from_str(&ctx.proxy_port.to_string())
    {
        out.insert(xfport, val);
    }

    out
}

/// Copies upstream response headers for the client, stripping hop-by-hop headers (unless
/// `mode == ResponseUpgradeMode::PreserveUpgrade`) and rewriting `Location` headers that
/// point at `upstream`.
#[must_use]
pub fn build_client_response_headers(
    upstream_headers: &HeaderMap,
    upstream: &UpstreamTarget,
    proxy_host: &str,
    mode: ResponseUpgradeMode,
) -> HeaderMap {
    let connection_tokens = collect_connection_header_tokens(upstream_headers);
    let preserve_upgrade = matches!(mode, ResponseUpgradeMode::PreserveUpgrade);
    let mut out = HeaderMap::with_capacity(upstream_headers.len());

    for (name, value) in upstream_headers {
        let lower = name.as_str();
        if !preserve_upgrade && is_hop_by_hop(lower, &connection_tokens) {
            continue;
        }
        if name == LOCATION
            && let Ok(loc_str) = value.to_str()
            && let Some(rewritten) = rewrite_location(loc_str, upstream, proxy_host)
            && let Ok(hdr) = HeaderValue::from_str(&rewritten)
        {
            out.append(LOCATION, hdr);
            continue;
        }
        out.append(name.clone(), value.clone());
    }

    out
}

/// Rewrites an upstream `Location` header pointing at `upstream` so it points at `proxy_host`.
///
/// Returns `None` when the `Location` is relative or points to an unrelated host.
#[must_use]
pub fn rewrite_location(
    location: &str,
    upstream: &UpstreamTarget,
    proxy_host: &str,
) -> Option<String> {
    let trimmed = location.trim();

    if let Some(rest) = trimmed.strip_prefix("//") {
        let (authority, suffix) = split_authority_and_suffix(rest);
        if authority_matches_upstream(authority, upstream) {
            return Some(format!("//{proxy_host}{suffix}"));
        }
        return None;
    }

    let (scheme, after_scheme) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }

    let (authority, suffix) = split_authority_and_suffix(after_scheme);
    if authority_matches_upstream(authority, upstream) {
        return Some(format!("http://{proxy_host}{suffix}"));
    }

    None
}

/// Renders a short, HTML-escaped 502 Bad Gateway page naming the upstream and how to fix it.
#[must_use]
pub fn render_upstream_unreachable_html(upstream_label: Option<&str>, reason: &str) -> String {
    let escaped_reason = html_escape(reason);
    match upstream_label {
        Some(url) => {
            let escaped_url = html_escape(url);
            format!(
                "<!doctype html>\n\
                 <html lang=\"en\">\n\
                 <head><meta charset=\"utf-8\"><title>502 Bad Gateway - Vein</title></head>\n\
                 <body>\n\
                 <h1>502 Bad Gateway ({UPSTREAM_UNREACHABLE_CODE})</h1>\n\
                 <p>Vein could not reach the configured upstream app: <code>{escaped_url}</code></p>\n\
                 <p>Error: <code>{escaped_reason}</code></p>\n\
                 <p>How to fix: start your application server at <code>{escaped_url}</code>, \
                 or update <code>upstream.app</code> in <code>vein.yml</code> and restart Vein.</p>\n\
                 </body>\n\
                 </html>\n"
            )
        }
        None => format!(
            "<!doctype html>\n\
             <html lang=\"en\">\n\
             <head><meta charset=\"utf-8\"><title>502 Bad Gateway - Vein</title></head>\n\
             <body>\n\
             <h1>502 Bad Gateway ({UPSTREAM_UNREACHABLE_CODE})</h1>\n\
             <p>No upstream app is configured in <code>vein.yml</code>.</p>\n\
             <p>Error: <code>{escaped_reason}</code></p>\n\
             <p>How to fix: set <code>upstream.app</code> (for example <code>http://127.0.0.1:3000</code>) \
             in <code>vein.yml</code> and restart Vein.</p>\n\
             </body>\n\
             </html>\n"
        ),
    }
}

fn collect_connection_header_tokens(headers: &HeaderMap) -> Vec<String> {
    let mut tokens = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let token = part.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    tokens.push(token);
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop(header_name_lower: &str, connection_tokens: &[String]) -> bool {
    HOP_BY_HOP_HEADERS.contains(&header_name_lower)
        || connection_tokens.iter().any(|t| t == header_name_lower)
}

fn is_proxy_origin(origin: &str, proxy_host: &str, proxy_port: u16) -> bool {
    let Some((_, after_scheme)) = origin.trim().split_once("://") else {
        return false;
    };
    let (authority, _) = split_authority_and_suffix(after_scheme);
    if authority.eq_ignore_ascii_case(proxy_host) {
        return true;
    }
    let (host, port) = split_host_and_port(authority, 80);
    is_loopback_host(host) && port == proxy_port
}

fn split_authority_and_suffix(input: &str) -> (&str, &str) {
    match input.find(['/', '?', '#']) {
        Some(idx) => (&input[..idx], &input[idx..]),
        None => (input, ""),
    }
}

fn authority_matches_upstream(authority: &str, upstream: &UpstreamTarget) -> bool {
    if authority.eq_ignore_ascii_case(&upstream.authority) {
        return true;
    }
    let default_port = if upstream.scheme == "https" { 443 } else { 80 };
    let (host, port) = split_host_and_port(authority, default_port);
    if port != upstream.port {
        return false;
    }
    host.eq_ignore_ascii_case(&upstream.host)
        || (is_loopback_host(host) && is_loopback_host(&upstream.host))
}

fn split_host_and_port(authority: &str, default_port: u16) -> (&str, u16) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (host, port);
    }

    if let Some((host, port_str)) = authority.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, port);
    }

    (authority, default_port)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
