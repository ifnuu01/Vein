//! Upstream TCP dialing, `SSLRequest` probing, `rustls` TLS upgrade, and `CancelRequest` dispatch.

use super::{
    SSL_REQUEST_PACKET, UPSTREAM_CONNECT_TIMEOUT, UPSTREAM_IO_TIMEOUT, UpstreamEndpoint,
    UpstreamError, UpstreamProbeCache,
};
use crate::tls::server_name_for_host;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::debug;
use vein_core::config::TlsMode;

/// Active upstream socket, either plaintext TCP or `rustls` TLS.
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Result of probing an upstream TCP socket with PostgreSQL `SSLRequest`.
pub enum ProbeOutcome {
    /// Upstream answered `'S'` and expects a TLS ClientHello next on this socket.
    Supported(TcpStream),
    /// Upstream answered `'N'` and expects a cleartext `StartupMessage` next on this socket.
    Unsupported(TcpStream),
}

impl ProbeOutcome {
    /// Returns true if the upstream accepted `SSLRequest`.
    #[must_use]
    pub const fn supports_tls(&self) -> bool {
        match self {
            Self::Supported(_) => true,
            Self::Unsupported(_) => false,
        }
    }
}

/// Connects to `endpoint`, sends `SSLRequest`, caches the `'S'` / `'N'` capability,
/// and returns the live TCP stream ready to continue.
pub async fn probe_upstream_and_keep_stream(
    endpoint: &UpstreamEndpoint,
    probe_cache: &UpstreamProbeCache,
) -> Result<ProbeOutcome, UpstreamError> {
    let mut tcp = connect_tcp_with_timeout(endpoint).await?;
    let reply = send_ssl_request(&mut tcp, endpoint).await?;
    match reply {
        b'S' => {
            probe_cache.insert(endpoint.probe_key(), true);
            debug!(upstream = %endpoint.display_target(), "upstream SSLRequest probe returned 'S' (cached)");
            Ok(ProbeOutcome::Supported(tcp))
        }
        b'N' => {
            probe_cache.insert(endpoint.probe_key(), false);
            debug!(upstream = %endpoint.display_target(), "upstream SSLRequest probe returned 'N' (cached)");
            Ok(ProbeOutcome::Unsupported(tcp))
        }
        other => Err(UpstreamError::UnexpectedProbeByte {
            upstream: endpoint.display_target(),
            byte: other,
        }),
    }
}

/// Opens an upstream PostgreSQL session stream according to `tls_mode`, reusing a
/// pre-probed socket when available and caching `Auto` probe results.
///
/// Returns `(stream, uses_tls)`. Never silently downgrades on an invalid upstream certificate.
pub async fn connect_upstream_session(
    endpoint: &UpstreamEndpoint,
    tls_mode: TlsMode,
    connector: &TlsConnector,
    probe_cache: &UpstreamProbeCache,
    preprobed: Option<ProbeOutcome>,
) -> Result<(UpstreamStream, bool), UpstreamError> {
    if let Some(outcome) = preprobed {
        return finish_probe_outcome(outcome, endpoint, connector, probe_cache).await;
    }

    match tls_mode {
        TlsMode::Disable => {
            let tcp = connect_tcp_invalidate_on_err(endpoint, probe_cache).await?;
            Ok((UpstreamStream::Plain(tcp), false))
        }
        TlsMode::Require => {
            let tcp = connect_and_negotiate_tls_tcp(endpoint, probe_cache).await?;
            let tls = upgrade_upstream_tls(tcp, endpoint, connector, probe_cache).await?;
            Ok((tls, true))
        }
        TlsMode::Auto => match probe_cache.get(&endpoint.probe_key()) {
            Some(true) => {
                let tcp = connect_and_negotiate_tls_tcp(endpoint, probe_cache).await?;
                let tls = upgrade_upstream_tls(tcp, endpoint, connector, probe_cache).await?;
                Ok((tls, true))
            }
            Some(false) => {
                let tcp = connect_tcp_invalidate_on_err(endpoint, probe_cache).await?;
                Ok((UpstreamStream::Plain(tcp), false))
            }
            None => {
                let outcome = probe_upstream_and_keep_stream(endpoint, probe_cache).await?;
                finish_probe_outcome(outcome, endpoint, connector, probe_cache).await
            }
        },
    }
}

/// Routes a raw PostgreSQL `CancelRequest` packet to the specified upstream endpoint.
pub async fn send_cancel_request(
    endpoint: &UpstreamEndpoint,
    use_tls: bool,
    connector: &TlsConnector,
    probe_cache: &UpstreamProbeCache,
    packet: &[u8],
) -> Result<(), UpstreamError> {
    let mut stream = if use_tls {
        let tcp = connect_and_negotiate_tls_tcp(endpoint, probe_cache).await?;
        upgrade_upstream_tls(tcp, endpoint, connector, probe_cache).await?
    } else {
        let tcp = connect_tcp_invalidate_on_err(endpoint, probe_cache).await?;
        UpstreamStream::Plain(tcp)
    };

    io_with_timeout(endpoint, async {
        stream.write_all(packet).await?;
        stream.flush().await
    })
    .await
}

async fn finish_probe_outcome(
    outcome: ProbeOutcome,
    endpoint: &UpstreamEndpoint,
    connector: &TlsConnector,
    probe_cache: &UpstreamProbeCache,
) -> Result<(UpstreamStream, bool), UpstreamError> {
    match outcome {
        ProbeOutcome::Supported(tcp) => {
            let tls = upgrade_upstream_tls(tcp, endpoint, connector, probe_cache).await?;
            Ok((tls, true))
        }
        ProbeOutcome::Unsupported(tcp) => Ok((UpstreamStream::Plain(tcp), false)),
    }
}

async fn connect_tcp_invalidate_on_err(
    endpoint: &UpstreamEndpoint,
    probe_cache: &UpstreamProbeCache,
) -> Result<TcpStream, UpstreamError> {
    match connect_tcp_with_timeout(endpoint).await {
        Ok(stream) => Ok(stream),
        Err(err) => {
            probe_cache.invalidate(&endpoint.probe_key());
            Err(err)
        }
    }
}

async fn connect_and_negotiate_tls_tcp(
    endpoint: &UpstreamEndpoint,
    probe_cache: &UpstreamProbeCache,
) -> Result<TcpStream, UpstreamError> {
    let mut tcp = connect_tcp_invalidate_on_err(endpoint, probe_cache).await?;
    let reply = match send_ssl_request(&mut tcp, endpoint).await {
        Ok(b) => b,
        Err(err) => {
            probe_cache.invalidate(&endpoint.probe_key());
            return Err(err);
        }
    };

    match reply {
        b'S' => Ok(tcp),
        b'N' => {
            probe_cache.invalidate(&endpoint.probe_key());
            Err(UpstreamError::TlsRequiredButRejected {
                upstream: endpoint.display_target(),
            })
        }
        other => {
            probe_cache.invalidate(&endpoint.probe_key());
            Err(UpstreamError::UnexpectedProbeByte {
                upstream: endpoint.display_target(),
                byte: other,
            })
        }
    }
}

async fn connect_tcp_with_timeout(endpoint: &UpstreamEndpoint) -> Result<TcpStream, UpstreamError> {
    let target = (endpoint.connect_host(), endpoint.port());
    let addrs: Vec<SocketAddr> = connect_timeout(endpoint, tokio::net::lookup_host(target))
        .await?
        .take(8)
        .collect();

    if addrs.is_empty() {
        return Err(UpstreamError::Connect {
            upstream: endpoint.display_target(),
            source: std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "DNS lookup returned no addresses",
            ),
        });
    }

    if addrs.len() == 1 {
        let stream = connect_timeout(endpoint, TcpStream::connect(addrs[0])).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    // Race multiple resolved addresses (e.g. `::1` vs `127.0.0.1` for `localhost`)
    // so an unreachable family never stalls connection setup.
    let mut set = JoinSet::new();
    for addr in addrs {
        set.spawn(async move { TcpStream::connect(addr).await });
    }

    let deadline = tokio::time::Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    let mut last_err: Option<std::io::Error> = None;
    while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        match joined {
            Ok(Ok(stream)) => {
                set.abort_all();
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {}
        }
    }
    set.abort_all();

    match last_err {
        Some(source) => Err(UpstreamError::Connect {
            upstream: endpoint.display_target(),
            source,
        }),
        None => Err(UpstreamError::ConnectTimeout {
            upstream: endpoint.display_target(),
            timeout: UPSTREAM_CONNECT_TIMEOUT,
        }),
    }
}

async fn send_ssl_request(
    tcp: &mut TcpStream,
    endpoint: &UpstreamEndpoint,
) -> Result<u8, UpstreamError> {
    io_with_timeout(endpoint, async {
        tcp.write_all(&SSL_REQUEST_PACKET).await?;
        tcp.flush().await?;
        let mut byte = [0_u8; 1];
        tcp.read_exact(&mut byte).await?;
        Ok(byte[0])
    })
    .await
}

async fn upgrade_upstream_tls(
    tcp: TcpStream,
    endpoint: &UpstreamEndpoint,
    connector: &TlsConnector,
    probe_cache: &UpstreamProbeCache,
) -> Result<UpstreamStream, UpstreamError> {
    let server_name = server_name_for_host(endpoint.sni_host())?;
    let tls_res = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            probe_cache.invalidate(&endpoint.probe_key());
            UpstreamError::IoTimeout {
                upstream: endpoint.display_target(),
                timeout: UPSTREAM_IO_TIMEOUT,
            }
        })?;

    match tls_res {
        Ok(tls_stream) => Ok(UpstreamStream::Tls(Box::new(tls_stream))),
        Err(err) => {
            probe_cache.invalidate(&endpoint.probe_key());
            Err(UpstreamError::TlsHandshake {
                upstream: endpoint.display_target(),
                reason: err.to_string(),
            })
        }
    }
}

async fn connect_timeout<T, F>(endpoint: &UpstreamEndpoint, fut: F) -> Result<T, UpstreamError>
where
    F: Future<Output = std::io::Result<T>>,
{
    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, fut)
        .await
        .map_err(|_| UpstreamError::ConnectTimeout {
            upstream: endpoint.display_target(),
            timeout: UPSTREAM_CONNECT_TIMEOUT,
        })?
        .map_err(|source| UpstreamError::Connect {
            upstream: endpoint.display_target(),
            source,
        })
}

async fn io_with_timeout<T, F>(endpoint: &UpstreamEndpoint, fut: F) -> Result<T, UpstreamError>
where
    F: Future<Output = std::io::Result<T>>,
{
    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, fut)
        .await
        .map_err(|_| UpstreamError::IoTimeout {
            upstream: endpoint.display_target(),
            timeout: UPSTREAM_IO_TIMEOUT,
        })?
        .map_err(|source| UpstreamError::Io {
            upstream: endpoint.display_target(),
            source,
        })
}
