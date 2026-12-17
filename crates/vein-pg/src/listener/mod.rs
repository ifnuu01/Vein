//! Live PostgreSQL wire-protocol TCP/TLS proxy listener.

mod connection;
mod events;
mod handshake;

pub use connection::SCRAM_PLUS_ERROR_MESSAGE;
pub use events::{
    DEFAULT_EVENT_CHANNEL_CAPACITY, PgProxyMetrics, PgProxyMetricsSnapshot, RedactionMode,
};
pub use handshake::encode_pg_error_response;

use self::connection::handle_client_connection;
use self::events::{CancelRegistry, PgEventSender, spawn_pg_event_channel};
use crate::tls::{
    ClientTlsConfig, LocalCaIdentity, TlsError, UpstreamTlsVerification, build_upstream_connector,
};
use crate::upstream::{UpstreamEndpoint, UpstreamParseError, UpstreamProbeCache};
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use vein_core::config::{PgStripChannelBinding, TlsMode};
use vein_core::event::EventSink;
use vein_core::sql::SqlAnalyzer;

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Errors emitted when initializing [`spawn_proxy`].
#[derive(Debug, Error)]
pub enum PgProxyError {
    #[error("failed to read local PG listener address: {0}")]
    ListenerAddr(#[source] std::io::Error),
    #[error(transparent)]
    Upstream(#[from] UpstreamParseError),
    #[error(transparent)]
    Tls(#[from] TlsError),
}

/// Configuration for [`spawn_proxy`].
#[derive(Debug, Clone)]
pub struct PgProxyConfig {
    /// Upstream PostgreSQL URL (`postgres://...`), or `None` if not configured.
    pub upstream_postgres: Option<String>,
    /// Upstream TLS negotiation policy (`auto`, `require`, `disable`).
    pub tls_mode: TlsMode,
    /// Upstream TLS certificate verification mode.
    pub upstream_verify: UpstreamTlsVerification,
    /// Local CA material used to sign Vein's client-facing leaf certificate.
    pub client_tls: ClientTlsConfig,
    /// Capacity of the bounded event channel before dropping oldest events.
    pub event_channel_capacity: usize,
    /// Whether `vein-pg` redacts events on emit or delegates to `EventSink`.
    pub redaction_mode: RedactionMode,
    /// Optional initial capture ID stamped on recorded events.
    pub capture_id: Option<String>,
    /// Policy for stripping `SCRAM-SHA-256-PLUS` when proxying TLS.
    pub strip_channel_binding: PgStripChannelBinding,
}

/// Handle returned by [`spawn_proxy`], exposing metrics, SQL analyzer, and task lifecycle.
pub struct PgProxyHandle {
    pub local_addr: SocketAddr,
    pub analyzer: Arc<SqlAnalyzer>,
    pub metrics: Arc<PgProxyMetrics>,
    pub probe_cache: Arc<UpstreamProbeCache>,
    pub task: JoinHandle<()>,
}

struct ProxySharedState {
    endpoint: Option<UpstreamEndpoint>,
    tls_mode: TlsMode,
    strip_channel_binding: PgStripChannelBinding,
    client_identity: LocalCaIdentity,
    upstream_connector: TlsConnector,
    probe_cache: Arc<UpstreamProbeCache>,
    analyzer: Arc<SqlAnalyzer>,
    cancel_registry: CancelRegistry,
    event_tx: PgEventSender,
    metrics: Arc<PgProxyMetrics>,
    capture_id: Option<String>,
}

/// Spawns the live PostgreSQL wire proxy on an already-bound [`TcpListener`].
///
/// Stops accepting new connections when `shutdown` becomes `true` (or its sender
/// drops), drains active sessions briefly, and flushes queued events to `sink`.
pub async fn spawn_proxy(
    listener: TcpListener,
    config: PgProxyConfig,
    sink: Arc<dyn EventSink>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<PgProxyHandle, PgProxyError> {
    let local_addr = listener.local_addr().map_err(PgProxyError::ListenerAddr)?;

    let endpoint = config
        .upstream_postgres
        .as_deref()
        .map(UpstreamEndpoint::parse)
        .transpose()?;

    let client_identity = config.client_tls.load_identity().await?;
    let upstream_connector = build_upstream_connector(&config.upstream_verify)?;
    let analyzer = Arc::new(SqlAnalyzer::new());
    let metrics = Arc::new(PgProxyMetrics::new());
    let probe_cache = Arc::new(UpstreamProbeCache::new());

    let (event_tx, event_worker) = spawn_pg_event_channel(
        sink,
        config.event_channel_capacity,
        config.redaction_mode,
        Arc::clone(&metrics),
    );

    let state = Arc::new(ProxySharedState {
        endpoint,
        tls_mode: config.tls_mode,
        strip_channel_binding: config.strip_channel_binding,
        client_identity,
        upstream_connector,
        probe_cache: Arc::clone(&probe_cache),
        analyzer: Arc::clone(&analyzer),
        cancel_registry: CancelRegistry::default(),
        event_tx: event_tx.clone(),
        metrics: Arc::clone(&metrics),
        capture_id: config.capture_id,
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
                            let conn_id = format!("pg-{run_tag:012x}-{conn_seq}");
                            state.metrics.inc_connections_accepted();
                            let conn_state = Arc::clone(&state);
                            let conn_shutdown = shutdown.clone();
                            connections.spawn(async move {
                                handle_client_connection(stream, conn_id, conn_state, conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "PG listener accept failed");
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
        connections.abort_all();

        event_tx.close();
        let _ = event_worker.await;
        debug!("PG proxy listener shut down cleanly");
    });

    Ok(PgProxyHandle {
        local_addr,
        analyzer,
        metrics,
        probe_cache,
        task,
    })
}
