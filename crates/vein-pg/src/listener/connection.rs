//! Per-connection PostgreSQL bidirectional proxy loop, `SCRAM-SHA-256-PLUS`
//! enforcement, `BackendKeyData` registration, and non-blocking event emission.

use super::ProxySharedState;
use super::events::{CancelTarget, PgEvent};
use super::handshake::{
    ClientStream, StartupHandshake, perform_client_handshake, send_pg_error_and_shutdown,
    write_all_flush_timeout,
};
use crate::codec::{AuthMessage, BackendDecoder, BackendMessage};
use crate::session::{PgSession, SessionOutput};
use crate::upstream::{UpstreamEndpoint, connect_upstream_session, send_cancel_request};
use chrono::Utc;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::{debug, warn};

/// Required Postgres `ErrorResponse` message when `SCRAM-SHA-256-PLUS` is used.
pub const SCRAM_PLUS_ERROR_MESSAGE: &str =
    "set channel_binding=disable for connections through Vein";

const IO_BUF_BYTES: usize = 16 * 1024;
const MAX_SASL_SNIFF_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthPhase {
    Negotiating,
    AwaitingSaslInitial,
    Authenticated,
}

enum BackendAuthOutcome {
    Forward,
    RejectScramPlus,
}

struct SaslInitialSniffer {
    buf: Vec<u8>,
}

enum SaslDecision {
    NeedMore,
    ForwardAll(Vec<u8>),
    RejectScramPlus,
}

impl SaslInitialSniffer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64),
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> SaslDecision {
        self.buf.extend_from_slice(chunk);
        if self.buf.is_empty() {
            return SaslDecision::NeedMore;
        }
        if self.buf[0] != b'p' {
            return SaslDecision::ForwardAll(std::mem::take(&mut self.buf));
        }
        if self.buf.len() < 5 {
            return SaslDecision::NeedMore;
        }
        if let Some(nul_pos) = self.buf[5..].iter().position(|&b| b == 0) {
            let mech = &self.buf[5..5 + nul_pos];
            if mech == b"SCRAM-SHA-256-PLUS" {
                self.buf.clear();
                return SaslDecision::RejectScramPlus;
            }
            return SaslDecision::ForwardAll(std::mem::take(&mut self.buf));
        }
        if self.buf.len() >= MAX_SASL_SNIFF_BYTES {
            return SaslDecision::ForwardAll(std::mem::take(&mut self.buf));
        }
        SaslDecision::NeedMore
    }
}

pub(super) async fn handle_client_connection(
    tcp: TcpStream,
    conn_id: String,
    state: Arc<ProxySharedState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let handshake = match perform_client_handshake(tcp, &state).await {
        Ok(h) => h,
        Err(err) => {
            debug!(connection_id = %conn_id, error = %err, "client handshake failed");
            return;
        }
    };

    let (mut client, startup_bytes, preprobed) = match handshake {
        StartupHandshake::HandledAndClosed => return,
        StartupHandshake::Cancel {
            process_id,
            secret_key,
            raw_packet,
        } => {
            route_cancel_request(process_id, &secret_key, &raw_packet, &state).await;
            return;
        }
        StartupHandshake::Startup {
            client,
            startup_bytes,
            preprobed,
        } => (client, startup_bytes, preprobed),
    };

    let Some(endpoint) = state.endpoint.clone() else {
        send_pg_error_and_shutdown(
            &mut client,
            "08006",
            "Vein upstream.postgres is not configured",
            None,
            Some("configure `upstream.postgres` in vein.yml"),
        )
        .await;
        return;
    };

    let (mut upstream, upstream_uses_tls) = match connect_upstream_session(
        &endpoint,
        state.tls_mode,
        &state.upstream_connector,
        &state.probe_cache,
        preprobed,
    )
    .await
    {
        Ok(conn) => conn,
        Err(err) => {
            state.metrics.inc_upstream_errors();
            let msg = err.to_string();
            warn!(connection_id = %conn_id, upstream = %endpoint.display_target(), error = %msg, "upstream connection failed");
            send_pg_error_and_shutdown(&mut client, "08006", &msg, None, None).await;
            return;
        }
    };

    let mut session = PgSession::new(conn_id.clone(), Arc::clone(&state.analyzer));
    session.set_capture_id(state.capture_id.clone());

    if let Err(err) = write_all_flush_timeout(&mut upstream, &startup_bytes).await {
        state.metrics.inc_upstream_errors();
        let msg = format!(
            "failed to send startup message to PostgreSQL upstream `{}`: {err}",
            endpoint.display_target()
        );
        send_pg_error_and_shutdown(&mut client, "08006", &msg, None, None).await;
        return;
    }

    let mut registered_key: Option<(i32, Vec<u8>)> = None;
    if let Ok(outputs) = session.feed_frontend(&startup_bytes, Utc::now().timestamp_millis()) {
        handle_session_outputs(
            outputs,
            &state,
            &endpoint,
            upstream_uses_tls,
            &mut registered_key,
        );
    }

    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);

    let mut ctx = RelayContext {
        conn_id: &conn_id,
        state: &state,
        endpoint: &endpoint,
        upstream_uses_tls,
        session: &mut session,
        registered_key: &mut registered_key,
        client_read,
        client_write,
        upstream_read,
        upstream_write,
        auth_phase: AuthPhase::Negotiating,
        auth_decoder: Some(BackendDecoder::new()),
        sasl_sniffer: None,
    };

    ctx.run_loop(&mut shutdown).await;

    let close_outputs = session.on_close(Utc::now().timestamp_millis());
    handle_session_outputs(
        close_outputs,
        &state,
        &endpoint,
        upstream_uses_tls,
        &mut registered_key,
    );

    if let Some((pid, secret)) = registered_key {
        state.cancel_registry.remove(pid, &secret);
    }
}

struct RelayContext<'a> {
    conn_id: &'a str,
    state: &'a Arc<ProxySharedState>,
    endpoint: &'a UpstreamEndpoint,
    upstream_uses_tls: bool,
    session: &'a mut PgSession,
    registered_key: &'a mut Option<(i32, Vec<u8>)>,
    client_read: ReadHalf<ClientStream>,
    client_write: WriteHalf<ClientStream>,
    upstream_read: ReadHalf<crate::upstream::UpstreamStream>,
    upstream_write: WriteHalf<crate::upstream::UpstreamStream>,
    auth_phase: AuthPhase,
    auth_decoder: Option<BackendDecoder>,
    sasl_sniffer: Option<SaslInitialSniffer>,
}

impl RelayContext<'_> {
    async fn run_loop(&mut self, shutdown: &mut watch::Receiver<bool>) {
        let mut client_buf = vec![0_u8; IO_BUF_BYTES];
        let mut upstream_buf = vec![0_u8; IO_BUF_BYTES];

        loop {
            tokio::select! {
                client_res = self.client_read.read(&mut client_buf) => {
                    match client_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if !self.handle_client_bytes(&client_buf[..n]).await {
                                break;
                            }
                        }
                    }
                }
                upstream_res = self.upstream_read.read(&mut upstream_buf) => {
                    match upstream_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if !self.handle_upstream_bytes(&upstream_buf[..n]).await {
                                break;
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

    async fn handle_client_bytes(&mut self, bytes: &[u8]) -> bool {
        let to_forward: Vec<u8>;
        let forward_slice = match self.auth_phase {
            AuthPhase::AwaitingSaslInitial => {
                let sniffer = self
                    .sasl_sniffer
                    .get_or_insert_with(SaslInitialSniffer::new);
                match sniffer.feed(bytes) {
                    SaslDecision::NeedMore => return true,
                    SaslDecision::RejectScramPlus => {
                        self.state.metrics.inc_scram_plus_rejections();
                        send_pg_error_and_shutdown(
                            &mut self.client_write,
                            "0A000",
                            SCRAM_PLUS_ERROR_MESSAGE,
                            None,
                            None,
                        )
                        .await;
                        let _ = self.upstream_write.shutdown().await;
                        return false;
                    }
                    SaslDecision::ForwardAll(collected) => {
                        self.sasl_sniffer = None;
                        self.auth_phase = AuthPhase::Negotiating;
                        to_forward = collected;
                        to_forward.as_slice()
                    }
                }
            }
            AuthPhase::Negotiating | AuthPhase::Authenticated => bytes,
        };

        if write_all_flush_timeout(&mut self.upstream_write, forward_slice)
            .await
            .is_err()
        {
            return false;
        }

        let now_ms = Utc::now().timestamp_millis();
        match self.session.feed_frontend(forward_slice, now_ms) {
            Ok(outputs) => {
                handle_session_outputs(
                    outputs,
                    self.state,
                    self.endpoint,
                    self.upstream_uses_tls,
                    self.registered_key,
                );
                true
            }
            Err(err) => {
                warn!(connection_id = %self.conn_id, error = %err, "frontend PG wire decode error");
                false
            }
        }
    }

    async fn handle_upstream_bytes(&mut self, bytes: &[u8]) -> bool {
        if self.auth_phase != AuthPhase::Authenticated
            && let BackendAuthOutcome::RejectScramPlus = self.inspect_backend_auth(bytes)
        {
            self.state.metrics.inc_scram_plus_rejections();
            send_pg_error_and_shutdown(
                &mut self.client_write,
                "0A000",
                SCRAM_PLUS_ERROR_MESSAGE,
                None,
                None,
            )
            .await;
            let _ = self.upstream_write.shutdown().await;
            return false;
        }

        if write_all_flush_timeout(&mut self.client_write, bytes)
            .await
            .is_err()
        {
            return false;
        }

        let now_ms = Utc::now().timestamp_millis();
        match self.session.feed_backend(bytes, now_ms) {
            Ok(outputs) => {
                handle_session_outputs(
                    outputs,
                    self.state,
                    self.endpoint,
                    self.upstream_uses_tls,
                    self.registered_key,
                );
                true
            }
            Err(err) => {
                warn!(connection_id = %self.conn_id, error = %err, "backend PG wire decode error");
                false
            }
        }
    }

    fn inspect_backend_auth(&mut self, bytes: &[u8]) -> BackendAuthOutcome {
        let Some(decoder) = self.auth_decoder.as_mut() else {
            return BackendAuthOutcome::Forward;
        };
        decoder.feed(bytes);
        loop {
            match decoder.next_message() {
                Ok(Some(BackendMessage::Authentication(AuthMessage::Sasl { mechanisms }))) => {
                    let has_plus = mechanisms.iter().any(|m| m == "SCRAM-SHA-256-PLUS");
                    let has_non_plus = mechanisms.iter().any(|m| m != "SCRAM-SHA-256-PLUS");
                    if has_plus && !has_non_plus {
                        return BackendAuthOutcome::RejectScramPlus;
                    }
                    if has_plus {
                        self.auth_phase = AuthPhase::AwaitingSaslInitial;
                    }
                }
                Ok(Some(
                    BackendMessage::Authentication(AuthMessage::Ok)
                    | BackendMessage::ReadyForQuery { .. },
                )) => {
                    self.auth_phase = AuthPhase::Authenticated;
                    self.auth_decoder = None;
                    return BackendAuthOutcome::Forward;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return BackendAuthOutcome::Forward,
            }
        }
    }
}

fn handle_session_outputs(
    outputs: Vec<SessionOutput>,
    state: &Arc<ProxySharedState>,
    endpoint: &UpstreamEndpoint,
    upstream_uses_tls: bool,
    registered_key: &mut Option<(i32, Vec<u8>)>,
) {
    for output in outputs {
        match output {
            SessionOutput::Query(query) => state.event_tx.emit(PgEvent::Query(query)),
            SessionOutput::ConnectionState(cs) => {
                state.event_tx.emit(PgEvent::ConnectionState(cs));
            }
            SessionOutput::BackendKey {
                process_id,
                secret_key,
            } => {
                state.cancel_registry.insert(
                    process_id,
                    secret_key.clone(),
                    CancelTarget {
                        endpoint: endpoint.clone(),
                        use_tls: upstream_uses_tls,
                    },
                );
                *registered_key = Some((process_id, secret_key));
            }
            SessionOutput::CancelRequested { process_id, .. } => {
                debug!(process_id, "unexpected post-startup CancelRequested frame");
            }
        }
    }
}

async fn route_cancel_request(
    process_id: i32,
    secret_key: &[u8],
    raw_packet: &[u8],
    state: &Arc<ProxySharedState>,
) {
    let Some(target) = state.cancel_registry.lookup(process_id, secret_key) else {
        debug!(
            process_id,
            "CancelRequest did not match any active BackendKeyData"
        );
        return;
    };

    match send_cancel_request(
        &target.endpoint,
        target.use_tls,
        &state.upstream_connector,
        &state.probe_cache,
        raw_packet,
    )
    .await
    {
        Ok(()) => {
            state.metrics.inc_cancel_requests_routed();
            debug!(
                process_id,
                upstream = %target.endpoint.display_target(),
                "routed CancelRequest to upstream"
            );
        }
        Err(err) => {
            warn!(
                process_id,
                upstream = %target.endpoint.display_target(),
                error = %err,
                "failed to route CancelRequest to upstream"
            );
        }
    }
}
