//! Pure PostgreSQL v3 session state machine over decoded frames or raw byte streams.
//!
//! Tracks prepared statements, bound portals, FIFO pending executions (Simple and
//! Extended protocols), transaction state transitions, `COPY` byte counts,
//! `BackendKeyData` / `CancelRequest` pairing, `params_hmac` computation, and
//! mid-query connection aborts without touching sockets or TLS.

mod backend;
mod frontend;

pub use backend::parse_command_tag_rows;

use crate::codec::{BackendDecoder, BackendMessage, CodecError, FrontendDecoder, FrontendMessage};
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, LazyLock};
use thiserror::Error;
use tracing::debug;
use vein_core::event::{ConnectionStateEvent, QueryEvent, TxState};
use vein_core::sql::{SqlAnalyzer, SqlCommenter, SqlFacts};

pub(super) const MAX_PREPARED_STATEMENTS: usize = 4_096;
pub(super) const MAX_PORTALS: usize = 4_096;
pub(super) const MAX_PENDING_OPS: usize = 16_384;

/// Process-wide ephemeral random 32-byte key held strictly in memory (never written to disk).
static PROCESS_HMAC_KEY: LazyLock<ParamsHmacKey> = LazyLock::new(ParamsHmacKey::ephemeral);

/// Ephemeral 32-byte HMAC key used to hash SQL parameters for `double-submit` detection.
///
/// Redacts itself in `Debug` output and is never persisted to disk.
#[derive(Clone)]
pub struct ParamsHmacKey([u8; 32]);

impl ParamsHmacKey {
    /// Generates a fresh cryptographically random 32-byte key in memory.
    #[must_use]
    pub fn ephemeral() -> Self {
        let mut bytes = [0_u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Returns the shared per-process ephemeral random key.
    #[must_use]
    pub fn process_default() -> Self {
        PROCESS_HMAC_KEY.clone()
    }

    /// Constructs a key from caller-supplied bytes (useful for deterministic unit tests).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ParamsHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ParamsHmacKey([REDACTED])")
    }
}

/// Errors returned when feeding raw byte streams into [`PgSession`].
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("frontend wire decode error: {0}")]
    FrontendCodec(#[from] CodecError),
    #[error("backend wire decode error: {0}")]
    BackendCodec(CodecError),
}

/// Events and protocol signals emitted by [`PgSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutput {
    Query(Box<QueryEvent>),
    ConnectionState(ConnectionStateEvent),
    BackendKey {
        process_id: i32,
        secret_key: Vec<u8>,
    },
    CancelRequested {
        process_id: i32,
        secret_key: Vec<u8>,
    },
}

/// Prepared statement metadata retained per connection (never stores raw bind values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedStatement {
    pub name: String,
    pub sql_normalized: String,
    pub sql_fingerprint: String,
    pub parse_failed: bool,
    pub traceparent: Option<String>,
    pub param_types: Option<Vec<u32>>,
    pub sql_facts: Option<SqlFacts>,
    pub sqlcommenter: Option<SqlCommenter>,
}

#[derive(Debug, Clone)]
pub(super) struct BoundPortal {
    pub(super) statement_name: String,
    pub(super) sql_normalized: String,
    pub(super) sql_fingerprint: String,
    pub(super) parse_failed: bool,
    pub(super) traceparent: Option<String>,
    pub(super) param_types: Option<Vec<u32>>,
    pub(super) sql_facts: Option<SqlFacts>,
    pub(super) sqlcommenter: Option<SqlCommenter>,
    pub(super) param_count: usize,
    pub(super) params_hmac: Option<String>,
}

#[derive(Debug)]
pub(super) struct PendingSimple {
    pub(super) sql_normalized: String,
    pub(super) sql_fingerprint: String,
    pub(super) parse_failed: bool,
    pub(super) traceparent: Option<String>,
    pub(super) sql_facts: Option<SqlFacts>,
    pub(super) sqlcommenter: Option<SqlCommenter>,
    pub(super) params_hmac: Option<String>,
    pub(super) start_ts_ms: i64,
    pub(super) command_tags: Vec<String>,
    pub(super) rows_affected: Option<u64>,
    pub(super) data_rows: u64,
    pub(super) copy_bytes_in: u64,
    pub(super) copy_bytes_out: u64,
}

#[derive(Debug)]
pub(super) struct PendingExtended {
    pub(super) statement_name: String,
    pub(super) sql_normalized: String,
    pub(super) sql_fingerprint: String,
    pub(super) parse_failed: bool,
    pub(super) traceparent: Option<String>,
    pub(super) param_types: Option<Vec<u32>>,
    pub(super) sql_facts: Option<SqlFacts>,
    pub(super) sqlcommenter: Option<SqlCommenter>,
    pub(super) param_count: usize,
    pub(super) params_hmac: Option<String>,
    pub(super) start_ts_ms: i64,
    pub(super) data_rows: u64,
    pub(super) copy_bytes_in: u64,
    pub(super) copy_bytes_out: u64,
}

#[derive(Debug)]
pub(super) enum PendingOp {
    Simple(PendingSimple),
    Extended(PendingExtended),
    SyncMarker,
}

#[derive(Debug, Clone)]
pub(super) struct LastParsedInBatch {
    pub(super) sql_normalized: String,
    pub(super) sql_fingerprint: String,
    pub(super) parse_failed: bool,
    pub(super) traceparent: Option<String>,
    pub(super) param_types: Option<Vec<u32>>,
    pub(super) sql_facts: Option<SqlFacts>,
    pub(super) sqlcommenter: Option<SqlCommenter>,
    pub(super) ts_ms: i64,
}

/// Pure PostgreSQL connection state machine pairing frontend and backend streams.
#[derive(Debug)]
pub struct PgSession {
    pub(super) connection_id: String,
    pub(super) capture_id: Option<String>,
    pub(super) analyzer: Arc<SqlAnalyzer>,
    pub(super) hmac_key: ParamsHmacKey,
    pub(super) frontend_decoder: FrontendDecoder,
    pub(super) backend_decoder: BackendDecoder,
    pub(super) tx_state: TxState,
    pub(super) startup_params: Vec<(String, String)>,
    pub(super) server_params: HashMap<String, String>,
    pub(super) backend_key: Option<(i32, Vec<u8>)>,
    pub(super) statements: HashMap<String, PreparedStatement>,
    pub(super) statement_order: VecDeque<String>,
    pub(super) portals: HashMap<String, BoundPortal>,
    pub(super) portal_order: VecDeque<String>,
    pub(super) pending: VecDeque<PendingOp>,
    pub(super) pending_describes: VecDeque<String>,
    pub(super) last_parse_in_batch: Option<LastParsedInBatch>,
    pub(super) in_error_skip: bool,
    pub(super) query_seq: u64,
    pub(super) state_seq: u64,
}

impl PgSession {
    /// Creates a new session using the shared process-wide ephemeral HMAC key.
    #[must_use]
    pub fn new(connection_id: impl Into<String>, analyzer: Arc<SqlAnalyzer>) -> Self {
        Self::with_hmac_key(connection_id, analyzer, ParamsHmacKey::process_default())
    }

    /// Creates a new session with an explicit HMAC key (useful for tests).
    #[must_use]
    pub fn with_hmac_key(
        connection_id: impl Into<String>,
        analyzer: Arc<SqlAnalyzer>,
        hmac_key: ParamsHmacKey,
    ) -> Self {
        Self {
            connection_id: connection_id.into(),
            capture_id: None,
            analyzer,
            hmac_key,
            frontend_decoder: FrontendDecoder::new(),
            backend_decoder: BackendDecoder::new(),
            tx_state: TxState::Idle,
            startup_params: Vec::new(),
            server_params: HashMap::new(),
            backend_key: None,
            statements: HashMap::new(),
            statement_order: VecDeque::new(),
            portals: HashMap::new(),
            portal_order: VecDeque::new(),
            pending: VecDeque::new(),
            pending_describes: VecDeque::new(),
            last_parse_in_batch: None,
            in_error_skip: false,
            query_seq: 0,
            state_seq: 0,
        }
    }

    /// Attaches or clears the active capture window ID stamped on emitted events.
    pub fn set_capture_id(&mut self, capture_id: Option<String>) {
        self.capture_id = capture_id;
    }

    /// Returns the connection identifier.
    #[must_use]
    pub fn connection_id(&self) -> &str {
        &self.connection_id
    }

    /// Returns the latest transaction state reported by `ReadyForQuery`.
    #[must_use]
    pub const fn tx_state(&self) -> TxState {
        self.tx_state
    }

    /// Returns the `(process_id, secret_key)` received in `BackendKeyData`, if any.
    #[must_use]
    pub fn backend_key(&self) -> Option<(i32, &[u8])> {
        self.backend_key
            .as_ref()
            .map(|(pid, key)| (*pid, key.as_slice()))
    }

    /// Returns startup parameters sent by the client in `StartupMessage`.
    #[must_use]
    pub fn startup_params(&self) -> &[(String, String)] {
        &self.startup_params
    }

    /// Returns a server runtime parameter received via `ParameterStatus`.
    #[must_use]
    pub fn server_param(&self, name: &str) -> Option<&str> {
        self.server_params.get(name).map(String::as_str)
    }

    /// Returns a prepared statement currently known on this connection.
    #[must_use]
    pub fn prepared_statement(&self, name: &str) -> Option<&PreparedStatement> {
        self.statements.get(name)
    }

    /// Returns the number of pending query operations awaiting backend completion.
    #[must_use]
    pub fn pending_query_count(&self) -> usize {
        self.pending
            .iter()
            .filter(|op| !matches!(op, PendingOp::SyncMarker))
            .count()
    }

    /// Feeds raw client → server bytes incrementally and returns any emitted outputs.
    pub fn feed_frontend(
        &mut self,
        bytes: &[u8],
        ts_ms: i64,
    ) -> Result<Vec<SessionOutput>, SessionError> {
        self.frontend_decoder.feed(bytes);
        let mut outputs = Vec::new();
        while let Some(msg) = self.frontend_decoder.next_message()? {
            outputs.extend(self.on_frontend_message(msg, ts_ms));
        }
        Ok(outputs)
    }

    /// Feeds raw server → client bytes incrementally and returns any emitted outputs.
    pub fn feed_backend(
        &mut self,
        bytes: &[u8],
        ts_ms: i64,
    ) -> Result<Vec<SessionOutput>, SessionError> {
        self.backend_decoder.feed(bytes);
        let mut outputs = Vec::new();
        while let Some(msg) = self
            .backend_decoder
            .next_message()
            .map_err(SessionError::BackendCodec)?
        {
            outputs.extend(self.on_backend_message(msg, ts_ms));
        }
        Ok(outputs)
    }

    /// Marks all pending in-flight queries as `aborted` when the connection drops mid-query.
    pub fn on_close(&mut self, ts_ms: i64) -> Vec<SessionOutput> {
        let mut outputs = Vec::new();
        while let Some(op) = self.pending.pop_front() {
            match op {
                PendingOp::Simple(simple) => {
                    let event = self.finish_simple_event(
                        simple,
                        self.tx_state,
                        ts_ms,
                        Some("aborted".to_owned()),
                        Some("aborted: connection closed mid-query".to_owned()),
                    );
                    outputs.push(SessionOutput::Query(Box::new(event)));
                }
                PendingOp::Extended(ext) => {
                    let event = self.finish_extended_event(
                        ext,
                        Some("aborted".to_owned()),
                        None,
                        self.tx_state,
                        Some("aborted: connection closed mid-query".to_owned()),
                        ts_ms,
                    );
                    outputs.push(SessionOutput::Query(Box::new(event)));
                }
                PendingOp::SyncMarker => {}
            }
        }
        if !outputs.is_empty() {
            debug!(
                connection_id = %self.connection_id,
                aborted_count = outputs.len(),
                "connection closed mid-query; marked pending operations aborted"
            );
        }
        self.pending_describes.clear();
        self.last_parse_in_batch = None;
        self.in_error_skip = false;
        outputs
    }

    /// Processes a single decoded frontend message.
    pub fn on_frontend_message(&mut self, msg: FrontendMessage, ts_ms: i64) -> Vec<SessionOutput> {
        self.dispatch_frontend(msg, ts_ms)
    }

    /// Processes a single decoded backend message.
    pub fn on_backend_message(&mut self, msg: BackendMessage, ts_ms: i64) -> Vec<SessionOutput> {
        self.dispatch_backend(msg, ts_ms)
    }
}
