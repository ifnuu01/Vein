//! PostgreSQL upstream endpoint parsing, cached `SSLRequest` capability probing,
//! and upstream TCP / `rustls` TLS connection setup.
//!
//! Vein always populates TLS SNI using `sni_host` parsed from `upstream.postgres`
//! (e.g. `ep-xxx.us-east-2.aws.neon.tech`), which satisfies Neon's primary SNI
//! routing. For clients or environments where SNI cannot be forwarded end-to-end,
//! Neon also supports `options=endpoint%3D<id>` in the PostgreSQL connection
//! query string, which is parsed here and forwarded verbatim in `StartupMessage`.

mod connect;

pub use connect::{
    ProbeOutcome, UpstreamStream, connect_upstream_session, probe_upstream_and_keep_stream,
    send_cancel_request,
};

use crate::tls::TlsError;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;
use thiserror::Error;
use url::{Host, Url};

/// Default PostgreSQL port when omitted from `upstream.postgres`.
pub const DEFAULT_PG_PORT: u16 = 5432;

/// Timeout for establishing a TCP connection to the upstream PostgreSQL server.
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for upstream `SSLRequest` probe and TLS handshake I/O.
pub const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum cached `(host, port)` TLS capability entries in [`UpstreamProbeCache`].
pub const MAX_PROBE_CACHE_ENTRIES: usize = 256;

/// Wire bytes for PostgreSQL `SSLRequest` (length = 8, code = `80877103`).
pub const SSL_REQUEST_PACKET: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];

/// Errors produced when parsing `upstream.postgres`.
#[derive(Debug, Error)]
pub enum UpstreamParseError {
    #[error("upstream.postgres URL cannot be empty")]
    EmptyUrl,
    #[error("invalid upstream.postgres URL: {0}")]
    InvalidUrl(String),
    #[error("invalid upstream.postgres scheme `{scheme}` (expected `postgres` or `postgresql`)")]
    InvalidScheme { scheme: String },
    #[error("upstream.postgres URL is missing a host")]
    MissingHost,
}

/// Errors produced while probing or connecting to the upstream PostgreSQL server.
#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("failed to connect to PostgreSQL upstream `{upstream}`: {source}")]
    Connect {
        upstream: String,
        #[source]
        source: std::io::Error,
    },
    #[error("timed out connecting to PostgreSQL upstream `{upstream}` after {timeout:?}")]
    ConnectTimeout { upstream: String, timeout: Duration },
    #[error("I/O error communicating with PostgreSQL upstream `{upstream}`: {source}")]
    Io {
        upstream: String,
        #[source]
        source: std::io::Error,
    },
    #[error("timed out waiting for PostgreSQL upstream `{upstream}` after {timeout:?}")]
    IoTimeout { upstream: String, timeout: Duration },
    #[error("upstream PostgreSQL `{upstream}` rejected TLS (`SSLRequest` returned 'N')")]
    TlsRequiredButRejected { upstream: String },
    #[error("upstream PostgreSQL `{upstream}` returned unexpected SSL probe byte 0x{byte:02x}")]
    UnexpectedProbeByte { upstream: String, byte: u8 },
    #[error("TLS handshake with PostgreSQL upstream `{upstream}` failed: {reason}")]
    TlsHandshake { upstream: String, reason: String },
    #[error(transparent)]
    Tls(#[from] TlsError),
}

/// Sanitized PostgreSQL upstream target parsed from `upstream.postgres`.
///
/// Credentials (`user`/`password`) are intentionally excluded so they can never
/// leak into logs, `Debug` output, or client-facing `ErrorResponse` messages.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    connect_host: String,
    sni_host: String,
    port: u16,
    options: Option<String>,
}

impl fmt::Debug for UpstreamEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamEndpoint")
            .field("sni_host", &self.sni_host)
            .field("port", &self.port)
            .field("has_options", &self.options.is_some())
            .finish()
    }
}

impl fmt::Display for UpstreamEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_target())
    }
}

impl UpstreamEndpoint {
    /// Parses a `postgres://` or `postgresql://` URL without retaining credentials.
    pub fn parse(raw: &str) -> Result<Self, UpstreamParseError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(UpstreamParseError::EmptyUrl);
        }

        let parsed = Url::parse(trimmed).map_err(|_| {
            UpstreamParseError::InvalidUrl("malformed PostgreSQL connection URL".to_owned())
        })?;

        let scheme = parsed.scheme();
        if scheme != "postgres" && scheme != "postgresql" {
            return Err(UpstreamParseError::InvalidScheme {
                scheme: scheme.to_owned(),
            });
        }

        let Some(host) = parsed.host() else {
            return Err(UpstreamParseError::MissingHost);
        };

        let (connect_host, sni_host) = match host {
            Host::Domain(domain) => (domain.to_owned(), domain.to_owned()),
            Host::Ipv4(ip) => {
                let s = ip.to_string();
                (s.clone(), s)
            }
            Host::Ipv6(ip) => {
                let s = ip.to_string();
                (s.clone(), s)
            }
        };

        if connect_host.is_empty() {
            return Err(UpstreamParseError::MissingHost);
        }

        let port = parsed.port().unwrap_or(DEFAULT_PG_PORT);
        let options = parsed
            .query_pairs()
            .find(|(k, _)| k == "options")
            .map(|(_, v)| v.into_owned());

        Ok(Self {
            connect_host,
            sni_host,
            port,
            options,
        })
    }

    /// Hostname or IP address used for TCP dialing.
    #[must_use]
    pub fn connect_host(&self) -> &str {
        &self.connect_host
    }

    /// Server Name Indication (SNI) hostname used for upstream `rustls` verification.
    #[must_use]
    pub fn sni_host(&self) -> &str {
        &self.sni_host
    }

    /// TCP port of the upstream PostgreSQL server.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Optional `options` query value (e.g. Neon's `endpoint=<id>` fallback).
    #[must_use]
    pub fn options(&self) -> Option<&str> {
        self.options.as_deref()
    }

    /// Safe `host:port` string suitable for error messages and logs.
    #[must_use]
    pub fn display_target(&self) -> String {
        if self.connect_host.contains(':') {
            format!("[{}]:{}", self.connect_host, self.port)
        } else {
            format!("{}:{}", self.connect_host, self.port)
        }
    }

    /// Cache key `(sni_host, port)` used by [`UpstreamProbeCache`].
    #[must_use]
    pub fn probe_key(&self) -> (String, u16) {
        (self.sni_host.clone(), self.port)
    }
}

#[derive(Debug, Default)]
struct ProbeCacheState {
    entries: HashMap<(String, u16), bool>,
    order: VecDeque<(String, u16)>,
}

/// Bounded thread-safe cache of `SSLRequest` probe results per upstream `(host, port)`.
///
/// Locks are acquired only synchronously and never held across `.await`.
#[derive(Debug, Default)]
pub struct UpstreamProbeCache {
    state: Mutex<ProbeCacheState>,
}

impl UpstreamProbeCache {
    /// Creates an empty upstream TLS probe cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the cached `SSLRequest` capability (`Some(true)` = `'S'`, `Some(false)` = `'N'`), if any.
    #[must_use]
    pub fn get(&self, key: &(String, u16)) -> Option<bool> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.entries.get(key).copied())
    }

    /// Records the `SSLRequest` capability for an upstream, evicting the oldest entry if full.
    pub fn insert(&self, key: (String, u16), supports_tls: bool) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if let Some(slot) = guard.entries.get_mut(&key) {
            *slot = supports_tls;
            return;
        }
        if guard.entries.len() >= MAX_PROBE_CACHE_ENTRIES
            && let Some(oldest) = guard.order.pop_front()
        {
            guard.entries.remove(&oldest);
        }
        guard.order.push_back(key.clone());
        guard.entries.insert(key, supports_tls);
    }

    /// Invalidates a cached upstream entry so the next connection re-probes.
    pub fn invalidate(&self, key: &(String, u16)) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if guard.entries.remove(key).is_some() {
            guard.order.retain(|existing| existing != key);
        }
    }

    /// Returns the number of cached upstream entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |guard| guard.entries.len())
    }

    /// Returns true if the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_neon_url_extracts_sni_options_and_scrubs_credentials() {
        let ep = UpstreamEndpoint::parse(
            "postgres://appuser:SUPER_SECRET_PASSWORD@ep-cool-rain-123.us-east-2.aws.neon.tech/mydb?sslmode=require&options=endpoint%3Dep-cool-rain-123",
        )
        .unwrap();

        assert_eq!(
            ep.connect_host(),
            "ep-cool-rain-123.us-east-2.aws.neon.tech"
        );
        assert_eq!(ep.sni_host(), "ep-cool-rain-123.us-east-2.aws.neon.tech");
        assert_eq!(ep.port(), 5432);
        assert_eq!(ep.options(), Some("endpoint=ep-cool-rain-123"));
        assert_eq!(
            ep.display_target(),
            "ep-cool-rain-123.us-east-2.aws.neon.tech:5432"
        );

        let dbg = format!("{ep:?}");
        let disp = ep.to_string();
        assert!(!dbg.contains("SUPER_SECRET_PASSWORD"));
        assert!(!disp.contains("SUPER_SECRET_PASSWORD"));
        assert!(!dbg.contains("appuser"));
    }

    #[test]
    fn parses_postgresql_scheme_and_ipv6_and_rejects_invalid_urls() {
        let ep = UpstreamEndpoint::parse("postgresql://[::1]:5439/app").unwrap();
        assert_eq!(ep.connect_host(), "::1");
        assert_eq!(ep.sni_host(), "::1");
        assert_eq!(ep.port(), 5439);
        assert_eq!(ep.display_target(), "[::1]:5439");

        assert!(matches!(
            UpstreamEndpoint::parse("   "),
            Err(UpstreamParseError::EmptyUrl)
        ));
        assert!(matches!(
            UpstreamEndpoint::parse("http://localhost:5432/db"),
            Err(UpstreamParseError::InvalidScheme { .. })
        ));
        assert!(matches!(
            UpstreamEndpoint::parse("postgres:///only_db"),
            Err(UpstreamParseError::MissingHost)
        ));
    }

    #[test]
    fn probe_cache_bounds_entries_and_supports_invalidation() {
        let cache = UpstreamProbeCache::new();
        for i in 0..=(MAX_PROBE_CACHE_ENTRIES + 10) {
            let port = u16::try_from(10_000 + i).unwrap();
            cache.insert((format!("host-{i}.internal"), port), i % 2 == 0);
        }
        assert_eq!(cache.len(), MAX_PROBE_CACHE_ENTRIES);
        assert_eq!(cache.get(&("host-0.internal".to_owned(), 10_000)), None);

        let last_key = (
            format!("host-{}.internal", MAX_PROBE_CACHE_ENTRIES + 10),
            u16::try_from(10_000 + MAX_PROBE_CACHE_ENTRIES + 10).unwrap(),
        );
        assert!(cache.get(&last_key).is_some());
        cache.invalidate(&last_key);
        assert_eq!(cache.get(&last_key), None);
    }
}
