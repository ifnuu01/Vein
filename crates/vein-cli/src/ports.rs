//! Strictly loopback (`127.0.0.1`) port selection with collision-free fallback.

use std::net::{Ipv4Addr, SocketAddr};
use thiserror::Error;
use tokio::net::TcpListener;

/// Default local HTTP reverse-proxy port.
pub const DEFAULT_HTTP_PORT: u16 = 4710;

/// Default local PostgreSQL wire-proxy port.
pub const DEFAULT_PG_PORT: u16 = 5433;

/// Default local UI + daemon HTTP API port.
pub const DEFAULT_UI_PORT: u16 = 4711;

/// Errors returned while binding loopback listeners.
#[derive(Debug, Error)]
pub enum PortError {
    #[error("failed to bind loopback listener on 127.0.0.1:{port}: {source}")]
    Bind {
        port: u16,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read bound local address: {0}")]
    LocalAddr(#[source] std::io::Error),
}

/// Active TCP listeners bound strictly to `127.0.0.1`.
pub struct BoundListeners {
    pub http: TcpListener,
    pub http_port: u16,
    pub pg: TcpListener,
    pub pg_port: u16,
    pub ui: TcpListener,
    pub ui_port: u16,
}

/// Attempts to bind `127.0.0.1:<preferred>`, falling back to an OS-chosen free
/// loopback port (`127.0.0.1:0`) if the preferred port is unavailable.
pub async fn bind_loopback_or_fallback(preferred: u16) -> Result<(TcpListener, u16), PortError> {
    let preferred_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, preferred));
    if preferred != 0
        && let Ok(listener) = TcpListener::bind(preferred_addr).await
    {
        let port = listener.local_addr().map_err(PortError::LocalAddr)?.port();
        return Ok((listener, port));
    }

    let fallback_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(fallback_addr)
        .await
        .map_err(|source| PortError::Bind { port: 0, source })?;
    let port = listener.local_addr().map_err(PortError::LocalAddr)?.port();
    Ok((listener, port))
}

/// Binds HTTP proxy, PG proxy, and UI/API listeners on `127.0.0.1`.
pub async fn bind_all(
    preferred_http: Option<u16>,
    preferred_pg: Option<u16>,
    preferred_ui: Option<u16>,
) -> Result<BoundListeners, PortError> {
    let (http, http_port) =
        bind_loopback_or_fallback(preferred_http.unwrap_or(DEFAULT_HTTP_PORT)).await?;
    let (pg, pg_port) = bind_loopback_or_fallback(preferred_pg.unwrap_or(DEFAULT_PG_PORT)).await?;
    let (ui, ui_port) = bind_loopback_or_fallback(preferred_ui.unwrap_or(DEFAULT_UI_PORT)).await?;

    Ok(BoundListeners {
        http,
        http_port,
        pg,
        pg_port,
        ui,
        ui_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn falls_back_to_free_port_when_preferred_port_is_occupied() {
        let blocker = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let occupied_port = blocker.local_addr().unwrap().port();

        let (listener, chosen_port) = bind_loopback_or_fallback(occupied_port).await.unwrap();
        assert_ne!(chosen_port, occupied_port);
        assert_eq!(listener.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        drop(blocker);
    }

    #[tokio::test]
    async fn binds_preferred_port_when_free() {
        let probe = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let free_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (listener, chosen_port) = bind_loopback_or_fallback(free_port).await.unwrap();
        assert_eq!(chosen_port, free_port);
        assert_eq!(listener.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }
}
