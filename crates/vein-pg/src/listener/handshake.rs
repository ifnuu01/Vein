//! Client startup negotiation (`SSLRequest`, `GSSENCRequest`, `CancelRequest`,
//! `StartupMessage`, and PG17 Direct TLS `0x16` sniffing) and `ErrorResponse` encoding.

use super::ProxySharedState;
use crate::codec::{
    CANCEL_REQUEST_CODE, GSSENC_REQUEST_CODE, MAX_STARTUP_PACKET_LEN, SSL_REQUEST_CODE,
};
use crate::upstream::{ProbeOutcome, probe_upstream_and_keep_stream};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tracing::debug;
use vein_core::config::TlsMode;

/// Timeout for reading startup / negotiation packets from the client.
pub(super) const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for completing a TLS handshake with the client.
pub(super) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of pre-startup negotiation packets (`GSSENCRequest`/`SSLRequest`).
const MAX_NEGOTIATION_ROUNDS: usize = 4;

/// Active client-side stream, either plaintext TCP or terminated `rustls` TLS.
pub(super) enum ClientStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ClientStream {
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

impl AsyncWrite for ClientStream {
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

pub(super) enum StartupHandshake {
    Startup {
        client: ClientStream,
        startup_bytes: Vec<u8>,
        preprobed: Option<ProbeOutcome>,
    },
    Cancel {
        process_id: i32,
        secret_key: Vec<u8>,
        raw_packet: Vec<u8>,
    },
    HandledAndClosed,
}

pub(super) async fn perform_client_handshake(
    tcp: TcpStream,
    state: &ProxySharedState,
) -> std::io::Result<StartupHandshake> {
    let _ = tcp.set_nodelay(true);

    let mut first_byte = [0_u8; 1];
    let peeked = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, tcp.peek(&mut first_byte))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "client peek timed out")
        })??;
    if peeked == 0 {
        return Ok(StartupHandshake::HandledAndClosed);
    }

    // PostgreSQL 17 Direct TLS (`sslnegotiation=direct`) starts immediately with TLS ClientHello (0x16).
    let mut client = if first_byte[0] == 0x16 {
        debug!("detected Direct TLS (0x16) client handshake");
        let tls_stream = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            state.client_identity.acceptor().accept(tcp),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "client TLS handshake timed out",
            )
        })??;
        ClientStream::Tls(Box::new(tls_stream))
    } else {
        ClientStream::Plain(tcp)
    };

    let mut preprobed: Option<ProbeOutcome> = None;

    for _ in 0..MAX_NEGOTIATION_ROUNDS {
        let Some(packet) = read_startup_packet(&mut client).await? else {
            return Ok(StartupHandshake::HandledAndClosed);
        };
        let code = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);

        match code {
            GSSENC_REQUEST_CODE => {
                if packet.len() != 8 {
                    send_pg_error_and_shutdown(
                        &mut client,
                        "08P01",
                        "invalid GSSENCRequest packet length",
                        None,
                        None,
                    )
                    .await;
                    return Ok(StartupHandshake::HandledAndClosed);
                }
                write_all_flush_timeout(&mut client, b"N").await?;
            }
            SSL_REQUEST_CODE => {
                if packet.len() != 8 {
                    send_pg_error_and_shutdown(
                        &mut client,
                        "08P01",
                        "invalid SSLRequest packet length",
                        None,
                        None,
                    )
                    .await;
                    return Ok(StartupHandshake::HandledAndClosed);
                }

                if matches!(client, ClientStream::Tls(_)) {
                    write_all_flush_timeout(&mut client, b"N").await?;
                    continue;
                }

                let accept_tls = match decide_ssl_negotiation(state, &mut client).await {
                    NegotiationDecision::Accept(outcome) => {
                        preprobed = outcome;
                        true
                    }
                    NegotiationDecision::Reject(outcome) => {
                        preprobed = outcome;
                        false
                    }
                    NegotiationDecision::RespondedWithError => {
                        return Ok(StartupHandshake::HandledAndClosed);
                    }
                };

                if accept_tls {
                    write_all_flush_timeout(&mut client, b"S").await?;
                    client = upgrade_client_tls(client, state).await?;
                } else {
                    write_all_flush_timeout(&mut client, b"N").await?;
                }
            }
            CANCEL_REQUEST_CODE => {
                if packet.len() < 16 {
                    return Ok(StartupHandshake::HandledAndClosed);
                }
                let process_id = i32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
                let secret_key = packet[12..].to_vec();
                return Ok(StartupHandshake::Cancel {
                    process_id,
                    secret_key,
                    raw_packet: packet,
                });
            }
            version if (version >> 16) == 3 => {
                return Ok(StartupHandshake::Startup {
                    client,
                    startup_bytes: packet,
                    preprobed,
                });
            }
            _ => {
                send_pg_error_and_shutdown(
                    &mut client,
                    "08P01",
                    "unsupported PostgreSQL startup protocol version",
                    None,
                    None,
                )
                .await;
                return Ok(StartupHandshake::HandledAndClosed);
            }
        }
    }

    send_pg_error_and_shutdown(
        &mut client,
        "08P01",
        "too many startup negotiation packets",
        None,
        None,
    )
    .await;
    Ok(StartupHandshake::HandledAndClosed)
}

enum NegotiationDecision {
    Accept(Option<ProbeOutcome>),
    Reject(Option<ProbeOutcome>),
    RespondedWithError,
}

async fn decide_ssl_negotiation(
    state: &ProxySharedState,
    client: &mut ClientStream,
) -> NegotiationDecision {
    match state.tls_mode {
        TlsMode::Disable => NegotiationDecision::Reject(None),
        TlsMode::Require => NegotiationDecision::Accept(None),
        TlsMode::Auto => {
            let Some(endpoint) = state.endpoint.as_ref() else {
                send_pg_error_and_shutdown(
                    client,
                    "08006",
                    "Vein upstream.postgres is not configured",
                    None,
                    Some("configure `upstream.postgres` in vein.yml"),
                )
                .await;
                return NegotiationDecision::RespondedWithError;
            };

            if let Some(cached) = state.probe_cache.get(&endpoint.probe_key()) {
                return if cached {
                    NegotiationDecision::Accept(None)
                } else {
                    NegotiationDecision::Reject(None)
                };
            }

            match probe_upstream_and_keep_stream(endpoint, &state.probe_cache).await {
                Ok(outcome) => {
                    if outcome.supports_tls() {
                        NegotiationDecision::Accept(Some(outcome))
                    } else {
                        NegotiationDecision::Reject(Some(outcome))
                    }
                }
                Err(err) => {
                    state.metrics.inc_upstream_errors();
                    let msg = err.to_string();
                    send_pg_error_and_shutdown(client, "08006", &msg, None, None).await;
                    NegotiationDecision::RespondedWithError
                }
            }
        }
    }
}

async fn upgrade_client_tls(
    client: ClientStream,
    state: &ProxySharedState,
) -> std::io::Result<ClientStream> {
    let ClientStream::Plain(tcp) = client else {
        return Ok(client);
    };
    let tls_stream = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        state.client_identity.acceptor().accept(tcp),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "client TLS handshake timed out",
        )
    })??;
    Ok(ClientStream::Tls(Box::new(tls_stream)))
}

async fn read_startup_packet(client: &mut ClientStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0_u8; 4];
    let first = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, client.read(&mut len_buf[..1]))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "startup read timed out")
        })??;
    if first == 0 {
        return Ok(None);
    }

    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, client.read_exact(&mut len_buf[1..]))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "startup read timed out")
        })??;

    let raw_len = i32::from_be_bytes(len_buf);
    let Ok(total_len) = usize::try_from(raw_len) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "negative startup packet length",
        ));
    };
    if !(8..=MAX_STARTUP_PACKET_LEN).contains(&total_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("startup packet length {total_len} out of bounds"),
        ));
    }

    let mut packet = vec![0_u8; total_len];
    packet[..4].copy_from_slice(&len_buf);
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, client.read_exact(&mut packet[4..]))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "startup body timed out")
        })??;
    Ok(Some(packet))
}

pub(super) async fn write_all_flush_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socket write timed out"))?
}

/// Encodes a PostgreSQL v3 `ErrorResponse` (`'E'`) wire frame.
#[must_use]
pub fn encode_pg_error_response(
    sqlstate: &str,
    message: &str,
    detail: Option<&str>,
    hint: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + message.len());
    push_error_field(&mut body, b'S', "ERROR");
    push_error_field(&mut body, b'V', "ERROR");
    push_error_field(&mut body, b'C', sqlstate);
    push_error_field(&mut body, b'M', message);
    if let Some(d) = detail {
        push_error_field(&mut body, b'D', d);
    }
    if let Some(h) = hint {
        push_error_field(&mut body, b'H', h);
    }
    body.push(0);

    let frame_len = i32::try_from(4 + body.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(b'E');
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn push_error_field(buf: &mut Vec<u8>, code: u8, value: &str) {
    buf.push(code);
    let clean = value.replace('\0', " ");
    buf.extend_from_slice(clean.as_bytes());
    buf.push(0);
}

pub(super) async fn send_pg_error_and_shutdown<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sqlstate: &str,
    message: &str,
    detail: Option<&str>,
    hint: Option<&str>,
) {
    let frame = encode_pg_error_response(sqlstate, message, detail, hint);
    let _ = write_all_flush_timeout(writer, &frame).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
}
