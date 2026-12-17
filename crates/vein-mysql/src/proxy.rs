//! Live MySQL & MariaDB bidirectional TCP wire proxy.

use crate::session::MysqlSession;
use chrono::Utc;
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};
use vein_core::event::{ConnectionStateEvent, EventSink, QueryEvent};
use vein_core::sql::SqlAnalyzer;

/// Default bounded capacity for async MySQL telemetry forwarding.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 4_096;

const IO_BUF_BYTES: usize = 16 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

enum MysqlSinkMsg {
    Query(Box<QueryEvent>),
    ConnectionState(ConnectionStateEvent),
}

/// Parsed upstream MySQL/MariaDB endpoint without exposing raw password in logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlUpstream {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Error)]
pub enum UpstreamParseError {
    #[error("MySQL upstream URL `{0}` must start with `mysql://` or `mariadb://`")]
    InvalidScheme(String),
    #[error("MySQL upstream URL `{0}` is missing a host")]
    MissingHost(String),
    #[error("MySQL upstream URL `{0}` has an invalid port")]
    InvalidPort(String),
}

impl MysqlUpstream {
    /// Parses `mysql://[user[:pass]@]host[:port][/db]` or `mariadb://...` into host & port.
    pub fn parse(raw: &str) -> Result<Self, UpstreamParseError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("mysql://")
            .or_else(|| trimmed.strip_prefix("mariadb://"))
            .ok_or_else(|| UpstreamParseError::InvalidScheme(trimmed.to_owned()))?;

        let authority = rest.split('/').next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, hp)| hp)
            .trim();
        if host_port.is_empty() {
            return Err(UpstreamParseError::MissingHost(trimmed.to_owned()));
        }

        let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
            let Some((v6_host, rem)) = after_bracket.split_once(']') else {
                return Err(UpstreamParseError::InvalidPort(host_port.to_owned()));
            };
            let port = if let Some(p) = rem.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| UpstreamParseError::InvalidPort(p.to_owned()))?
            } else if rem.is_empty() {
                3306
            } else {
                return Err(UpstreamParseError::InvalidPort(rem.to_owned()));
            };
            (v6_host.to_owned(), port)
        } else if let Some((h, p)) = host_port.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| UpstreamParseError::InvalidPort(p.to_owned()))?;
            (h.to_owned(), port)
        } else {
            (host_port.to_owned(), 3306)
        };

        if host.is_empty() {
            return Err(UpstreamParseError::MissingHost(trimmed.to_owned()));
        }

        Ok(Self { host, port })
    }

    #[must_use]
    pub fn socket_target(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    #[must_use]
    pub fn display_target(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Errors emitted while starting [`spawn_mysql_proxy`].
#[derive(Debug, Error)]
pub enum MysqlProxyError {
    #[error("failed to read local MySQL listener address: {0}")]
    ListenerAddr(#[source] std::io::Error),
    #[error(transparent)]
    Upstream(#[from] UpstreamParseError),
}

/// Configuration for [`spawn_mysql_proxy`].
#[derive(Debug, Clone)]
pub struct MysqlProxyConfig {
    pub upstream_mysql: Option<String>,
    pub capture_id: Option<String>,
    pub event_channel_capacity: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MysqlProxyMetricsSnapshot {
    pub connections_accepted: u64,
    pub queries_recorded: u64,
    pub upstream_errors: u64,
    pub dropped_events: u64,
}

#[derive(Debug, Default)]
pub struct MysqlProxyMetrics {
    connections_accepted: AtomicU64,
    queries_recorded: AtomicU64,
    upstream_errors: AtomicU64,
    dropped_events: AtomicU64,
}

impl MysqlProxyMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn snapshot(&self) -> MysqlProxyMetricsSnapshot {
        MysqlProxyMetricsSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            queries_recorded: self.queries_recorded.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
        }
    }
}

/// Handle returned by [`spawn_mysql_proxy`].
pub struct MysqlProxyHandle {
    pub local_addr: SocketAddr,
    pub analyzer: Arc<SqlAnalyzer>,
    pub metrics: Arc<MysqlProxyMetrics>,
    pub task: JoinHandle<()>,
}

struct SharedState {
    upstream: Option<MysqlUpstream>,
    capture_id: Option<String>,
    analyzer: Arc<SqlAnalyzer>,
    event_tx: mpsc::Sender<MysqlSinkMsg>,
    metrics: Arc<MysqlProxyMetrics>,
}

/// Spawns the live MySQL/MariaDB wire proxy on `listener`.
pub async fn spawn_mysql_proxy(
    listener: TcpListener,
    config: MysqlProxyConfig,
    sink: Arc<dyn EventSink>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<MysqlProxyHandle, MysqlProxyError> {
    let local_addr = listener
        .local_addr()
        .map_err(MysqlProxyError::ListenerAddr)?;
    let upstream = config
        .upstream_mysql
        .as_deref()
        .map(MysqlUpstream::parse)
        .transpose()?;

    let analyzer = Arc::new(SqlAnalyzer::new());
    let metrics = Arc::new(MysqlProxyMetrics::new());
    let (event_tx, mut event_rx) =
        mpsc::channel::<MysqlSinkMsg>(config.event_channel_capacity.max(16));

    let sink_metrics = Arc::clone(&metrics);
    let event_worker = tokio::spawn(async move {
        while let Some(msg) = event_rx.recv().await {
            match msg {
                MysqlSinkMsg::ConnectionState(ev) => {
                    if sink.record_connection_state(ev).await.is_err() {
                        sink_metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
                    }
                }
                MysqlSinkMsg::Query(ev) => {
                    if sink.record_query(*ev).await.is_ok() {
                        sink_metrics
                            .queries_recorded
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        sink_metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    let state = Arc::new(SharedState {
        upstream,
        capture_id: config.capture_id,
        analyzer: Arc::clone(&analyzer),
        event_tx,
        metrics: Arc::clone(&metrics),
    });

    let task = tokio::spawn(async move {
        let mut connections: JoinSet<()> = JoinSet::new();
        let mut conn_seq: u64 = 0;
        let run_tag = rand::rng().next_u64() & 0x0000_ffff_ffff_ffff;

        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            conn_seq = conn_seq.saturating_add(1);
                            let conn_id = format!("mysql-{run_tag:012x}-{conn_seq}");
                            state.metrics.connections_accepted.fetch_add(1, Ordering::Relaxed);
                            let conn_state = Arc::clone(&state);
                            let conn_shutdown = shutdown.clone();
                            connections.spawn(async move {
                                handle_connection(stream, conn_id, conn_state, conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "MySQL listener accept failed");
                            break;
                        }
                    }
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        drop(state);
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, event_worker).await;
    });

    Ok(MysqlProxyHandle {
        local_addr,
        analyzer,
        metrics,
        task,
    })
}

async fn handle_connection(
    mut client: TcpStream,
    conn_id: String,
    state: Arc<SharedState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(upstream_cfg) = &state.upstream else {
        let _ = client.shutdown().await;
        return;
    };

    let upstream_stream = match TcpStream::connect(upstream_cfg.socket_target()).await {
        Ok(s) => s,
        Err(err) => {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                target = %upstream_cfg.display_target(),
                error = %err,
                "failed to connect to upstream MySQL/MariaDB server"
            );
            let _ = client.shutdown().await;
            return;
        }
    };

    let _ = client.set_nodelay(true);
    let _ = upstream_stream.set_nodelay(true);

    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = upstream_stream.into_split();

    let mut session = MysqlSession::new(
        conn_id.clone(),
        state.capture_id.clone(),
        Arc::clone(&state.analyzer),
    );
    let mut cbuf = vec![0_u8; IO_BUF_BYTES];
    let mut sbuf = vec![0_u8; IO_BUF_BYTES];
    let mut client_closed = false;
    let mut server_closed = false;

    while !(client_closed && server_closed) {
        tokio::select! {
            res = client_read.read(&mut cbuf), if !client_closed => {
                match res {
                    Ok(0) => {
                        client_closed = true;
                        let _ = server_write.shutdown().await;
                    }
                    Ok(n) => {
                        let ts_ms = Utc::now().timestamp_millis();
                        let evs = session.on_client_bytes(&cbuf[..n], ts_ms);
                        enqueue_session_events(&state, evs);
                        if server_write.write_all(&cbuf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(conn_id = %conn_id, error = %err, "MySQL client read error");
                        break;
                    }
                }
            }
            res = server_read.read(&mut sbuf), if !server_closed => {
                match res {
                    Ok(0) => {
                        server_closed = true;
                        let _ = client_write.shutdown().await;
                    }
                    Ok(n) => {
                        let ts_ms = Utc::now().timestamp_millis();
                        let evs = session.on_server_bytes(&sbuf[..n], ts_ms);
                        enqueue_session_events(&state, evs);
                        if client_write.write_all(&sbuf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(conn_id = %conn_id, error = %err, "MySQL server read error");
                        break;
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    session.on_close();
}

fn enqueue_session_events(state: &SharedState, evs: crate::session::SessionEvents) {
    for cs in evs.connection_states {
        if state
            .event_tx
            .try_send(MysqlSinkMsg::ConnectionState(cs))
            .is_err()
        {
            state.metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
    for q in evs.queries {
        if state
            .event_tx
            .try_send(MysqlSinkMsg::Query(Box::new(q)))
            .is_err()
        {
            state.metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mysql_and_mariadb_urls_without_leaking_credentials() {
        let up =
            MysqlUpstream::parse("mysql://admin:secret_pw@127.0.0.1:3307/shop?ssl-mode=DISABLED")
                .expect("valid mysql url");
        assert_eq!(up.host, "127.0.0.1");
        assert_eq!(up.port, 3307);
        assert_eq!(up.display_target(), "127.0.0.1:3307");

        let maria = MysqlUpstream::parse("mariadb://[::1]/app").expect("valid mariadb url");
        assert_eq!(maria.host, "::1");
        assert_eq!(maria.port, 3306);

        let err = MysqlUpstream::parse("postgres://localhost:5432/app").unwrap_err();
        assert!(err.to_string().contains("mysql://"));
    }
}
