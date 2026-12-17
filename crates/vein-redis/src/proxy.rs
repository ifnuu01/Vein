//! Live Redis RESP2/RESP3 bidirectional TCP wire proxy with FIFO pipeline pairing.

use crate::resp::{ParsedCommand, ParsedResponse, RespClientDecoder, RespServerDecoder};
use chrono::Utc;
use rand::RngCore;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};
use vein_core::event::{Attribution, EventSink, RedisEvent};

/// Default bounded capacity for async Redis event recording.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 4_096;

const IO_BUF_BYTES: usize = 16 * 1024;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PIPELINED_COMMANDS: usize = 8_192;

/// Parsed upstream Redis endpoint without exposing raw password in logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisUpstream {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Error)]
pub enum UpstreamParseError {
    #[error("Redis upstream URL `{0}` must start with `redis://` or `rediss://`")]
    InvalidScheme(String),
    #[error("Redis upstream URL `{0}` is missing a host")]
    MissingHost(String),
    #[error("Redis upstream URL `{0}` has an invalid port")]
    InvalidPort(String),
}

impl RedisUpstream {
    pub fn parse(raw: &str) -> Result<Self, UpstreamParseError> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("redis://")
            .or_else(|| trimmed.strip_prefix("rediss://"))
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
                6379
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
            (host_port.to_owned(), 6379)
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

/// Errors emitted while starting [`spawn_redis_proxy`].
#[derive(Debug, Error)]
pub enum RedisProxyError {
    #[error("failed to read local Redis listener address: {0}")]
    ListenerAddr(#[source] std::io::Error),
    #[error(transparent)]
    Upstream(#[from] UpstreamParseError),
}

/// Configuration for [`spawn_redis_proxy`].
#[derive(Debug, Clone)]
pub struct RedisProxyConfig {
    pub upstream_redis: Option<String>,
    pub capture_id: Option<String>,
    pub event_channel_capacity: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedisProxyMetricsSnapshot {
    pub connections_accepted: u64,
    pub commands_recorded: u64,
    pub upstream_errors: u64,
    pub dropped_events: u64,
}

#[derive(Debug, Default)]
pub struct RedisProxyMetrics {
    connections_accepted: AtomicU64,
    commands_recorded: AtomicU64,
    upstream_errors: AtomicU64,
    dropped_events: AtomicU64,
}

impl RedisProxyMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn snapshot(&self) -> RedisProxyMetricsSnapshot {
        RedisProxyMetricsSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            commands_recorded: self.commands_recorded.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
        }
    }
}

/// Handle returned by [`spawn_redis_proxy`].
pub struct RedisProxyHandle {
    pub local_addr: SocketAddr,
    pub metrics: Arc<RedisProxyMetrics>,
    pub task: JoinHandle<()>,
}

struct SharedState {
    upstream: Option<RedisUpstream>,
    capture_id: Option<String>,
    event_tx: mpsc::Sender<RedisEvent>,
    metrics: Arc<RedisProxyMetrics>,
}

struct PendingCmd {
    parsed: ParsedCommand,
    started_at: Instant,
    start_ts_ms: i64,
}

/// Spawns the live Redis RESP2/RESP3 wire proxy on `listener`.
pub async fn spawn_redis_proxy(
    listener: TcpListener,
    config: RedisProxyConfig,
    sink: Arc<dyn EventSink>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<RedisProxyHandle, RedisProxyError> {
    let local_addr = listener
        .local_addr()
        .map_err(RedisProxyError::ListenerAddr)?;
    let upstream = config
        .upstream_redis
        .as_deref()
        .map(RedisUpstream::parse)
        .transpose()?;

    let metrics = Arc::new(RedisProxyMetrics::new());
    let (event_tx, mut event_rx) =
        mpsc::channel::<RedisEvent>(config.event_channel_capacity.max(16));

    let sink_metrics = Arc::clone(&metrics);
    let event_worker = tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            if sink.record_redis(ev).await.is_ok() {
                sink_metrics
                    .commands_recorded
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                sink_metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let state = Arc::new(SharedState {
        upstream,
        capture_id: config.capture_id,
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
                            let conn_id = format!("redis-{run_tag:012x}-{conn_seq}");
                            state.metrics.connections_accepted.fetch_add(1, Ordering::Relaxed);
                            let conn_state = Arc::clone(&state);
                            let conn_shutdown = shutdown.clone();
                            connections.spawn(async move {
                                handle_connection(stream, conn_id, conn_state, conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "Redis listener accept failed");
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

        drop(state);
        let _ = event_worker.await;
        debug!("Redis proxy listener shut down cleanly");
    });

    Ok(RedisProxyHandle {
        local_addr,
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
    let _ = client.set_nodelay(true);
    let Some(upstream_cfg) = state.upstream.as_ref() else {
        let _ = client
            .write_all(b"-ERR Vein redis.upstream is not configured\r\n")
            .await;
        return;
    };

    let upstream = match TcpStream::connect(upstream_cfg.socket_target()).await {
        Ok(s) => s,
        Err(err) => {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                connection_id = %conn_id,
                upstream = %upstream_cfg.display_target(),
                error = %err,
                "failed to connect Redis upstream"
            );
            let _ = client
                .write_all(b"-ERR Vein failed to reach Redis upstream\r\n")
                .await;
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let mut client_decoder = RespClientDecoder::new();
    let mut server_decoder = RespServerDecoder::new();
    let mut pending: VecDeque<PendingCmd> = VecDeque::new();
    let mut pubsub_passthrough = false;
    let mut event_seq: u64 = 0;

    let mut client_buf = vec![0_u8; IO_BUF_BYTES];
    let mut server_buf = vec![0_u8; IO_BUF_BYTES];

    loop {
        tokio::select! {
            c_res = client_read.read(&mut client_buf) => {
                match c_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let bytes = &client_buf[..n];
                        if upstream_write.write_all(bytes).await.is_err() {
                            break;
                        }
                        if !pubsub_passthrough {
                            client_decoder.feed(bytes);
                            loop {
                                match client_decoder.next_command() {
                                    Ok(Some(cmd)) => {
                                        let entering_pubsub = cmd.enters_pubsub;
                                        let now_ms = Utc::now().timestamp_millis();
                                        let started_at = Instant::now();
                                        if entering_pubsub {
                                            event_seq = event_seq.saturating_add(1);
                                            let ev = make_redis_event(
                                                &conn_id,
                                                event_seq,
                                                state.capture_id.clone(),
                                                &cmd,
                                                now_ms,
                                                now_ms,
                                                None,
                                            );
                                            try_send_event(&state, ev);
                                            pubsub_passthrough = true;
                                            pending.clear();
                                            break;
                                        }
                                        if pending.len() >= MAX_PIPELINED_COMMANDS {
                                            pending.pop_front();
                                        }
                                        pending.push_back(PendingCmd {
                                            parsed: cmd,
                                            started_at,
                                            start_ts_ms: now_ms,
                                        });
                                    }
                                    Ok(None) => break,
                                    Err(err) => {
                                        debug!(connection_id = %conn_id, error = %err, "RESP client parse failed; switching to transparent stream");
                                        pubsub_passthrough = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            s_res = upstream_read.read(&mut server_buf) => {
                match s_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let bytes = &server_buf[..n];
                        if client_write.write_all(bytes).await.is_err() {
                            break;
                        }
                        if !pubsub_passthrough {
                            server_decoder.feed(bytes);
                            loop {
                                match server_decoder.next_response() {
                                    Ok(Some(resp)) => {
                                        if let Some(cmd) = pending.pop_front() {
                                            event_seq = event_seq.saturating_add(1);
                                            let duration_ms = u64::try_from(cmd.started_at.elapsed().as_millis())
                                                .unwrap_or(u64::MAX);
                                            let end_ts_ms = Utc::now().timestamp_millis().max(cmd.start_ts_ms);
                                            let ev = make_redis_event(
                                                &conn_id,
                                                event_seq,
                                                state.capture_id.clone(),
                                                &cmd.parsed,
                                                cmd.start_ts_ms,
                                                end_ts_ms.max(cmd.start_ts_ms.saturating_add(i64::try_from(duration_ms).unwrap_or(0))),
                                                Some(&resp),
                                            );
                                            try_send_event(&state, ev);
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(err) => {
                                        debug!(connection_id = %conn_id, error = %err, "RESP server parse failed; switching to transparent stream");
                                        pubsub_passthrough = true;
                                        break;
                                    }
                                }
                            }
                        }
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
}

fn try_send_event(state: &SharedState, ev: RedisEvent) {
    if state.event_tx.try_send(ev).is_err() {
        state.metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
    }
}

fn make_redis_event(
    conn_id: &str,
    seq: u64,
    capture_id: Option<String>,
    cmd: &ParsedCommand,
    start_ts_ms: i64,
    end_ts_ms: i64,
    resp: Option<&ParsedResponse>,
) -> RedisEvent {
    let payload_bytes = cmd.request_bytes.max(resp.map_or(0, |r| r.response_bytes));
    let is_hit = if cmd.tracks_hit_miss {
        resp.map(|r| !r.is_null && r.error_message.is_none())
    } else {
        None
    };
    let duration_ms = u64::try_from(end_ts_ms.saturating_sub(start_ts_ms).max(0)).unwrap_or(0);

    RedisEvent {
        id: format!("{conn_id}-r-{seq}"),
        capture_id,
        connection_id: conn_id.to_owned(),
        request_id: None,
        attribution: Attribution::Background,
        command: cmd.command.clone(),
        key_redacted: cmd.key_redacted.clone(),
        key_pattern: cmd.key_pattern.clone(),
        payload_bytes,
        has_ttl: cmd.has_ttl,
        has_count: cmd.has_count,
        is_hit,
        error_message: resp.and_then(|r| r.error_message.clone()),
        start_ts_ms,
        end_ts_ms,
        duration_ms,
    }
}
