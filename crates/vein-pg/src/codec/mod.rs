//! Incremental PostgreSQL wire-protocol v3 codec for frontend and backend streams.
//!
//! Both [`FrontendDecoder`] and [`BackendDecoder`] support arbitrary partial or
//! coalesced TCP reads without ever buffering `DataRow` or `CopyData` payloads
//! in memory.

mod backend;
mod frontend;
pub mod sasl;

pub use backend::BackendDecoder;
pub use frontend::FrontendDecoder;
pub use sasl::{AuthFrameDecision, BackendAuthRewriter, SaslRewriteError, encode_auth_sasl_frame};

use thiserror::Error;
use vein_core::event::TxState;

/// Maximum allowed length of a startup / negotiation packet (matches PostgreSQL's `MAX_STARTUP_PACKET_LENGTH`).
pub const MAX_STARTUP_PACKET_LEN: usize = 10_000;

/// Maximum allowed length of a regular buffered wire frame (16 MiB).
///
/// Streaming frames (`DataRow`, `CopyData`, `AuthResponse`, and unknown payloads)
/// are skipped in O(1) memory and are not subject to this buffering cap.
pub const MAX_BUFFERED_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Maximum allowed length reported by any single wire frame header (1 GiB).
pub const MAX_WIRE_FRAME_LEN: usize = 1024 * 1024 * 1024;

/// Protocol code for `CancelRequest` (`80877102`).
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// Protocol code for `SSLRequest` (`80877103`).
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
/// Protocol code for `GSSENCRequest` (`80877104`).
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;

/// Errors produced while decoding PostgreSQL wire-protocol frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("invalid frame length {len} (minimum required: {min})")]
    InvalidFrameLength { len: i32, min: usize },
    #[error("frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unexpected end of payload while decoding {context}")]
    TruncatedPayload { context: &'static str },
    #[error("missing null terminator in {context}")]
    MissingNullTerminator { context: &'static str },
    #[error("invalid target specifier byte 0x{0:02x} (expected 'S' or 'P')")]
    InvalidTargetKind(u8),
    #[error("invalid transaction state byte 0x{0:02x} (expected 'I', 'T', or 'E')")]
    InvalidTxState(u8),
    #[error("invalid negative count {count} in {context}")]
    NegativeCount { count: i32, context: &'static str },
    #[error("invalid startup protocol version code 0x{0:08x}")]
    UnsupportedStartupCode(u32),
    #[error("invalid negotiation response byte 0x{0:02x}")]
    InvalidNegotiationByte(u8),
}

/// Target object kind for `Describe` (`'D'`) and `Close` (`'C'`) frontend messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetKind {
    Statement,
    Portal,
}

impl TargetKind {
    pub(super) fn from_byte(byte: u8) -> Result<Self, CodecError> {
        match byte {
            b'S' => Ok(Self::Statement),
            b'P' => Ok(Self::Portal),
            other => Err(CodecError::InvalidTargetKind(other)),
        }
    }
}

/// Decoded PostgreSQL v3 frontend (client → server) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMessage {
    SslRequest,
    GssEncRequest,
    CancelRequest {
        process_id: i32,
        secret_key: Vec<u8>,
    },
    Startup {
        protocol_major: u16,
        protocol_minor: u16,
        params: Vec<(String, String)>,
    },
    Query {
        sql: String,
    },
    Parse {
        statement: String,
        sql: String,
        param_type_oids: Vec<u32>,
    },
    Bind {
        portal: String,
        statement: String,
        param_formats: Vec<i16>,
        params: Vec<Option<Vec<u8>>>,
        result_formats: Vec<i16>,
    },
    Execute {
        portal: String,
        max_rows: i32,
    },
    Describe {
        target: TargetKind,
        name: String,
    },
    Close {
        target: TargetKind,
        name: String,
    },
    Sync,
    Flush,
    Terminate,
    /// `CopyData` payload bytes are never buffered or parsed.
    CopyData {
        byte_len: usize,
    },
    CopyDone,
    CopyFail {
        message: String,
    },
    /// Password / SASL / GSS auth response (`'p'`). Secret bytes are never retained.
    AuthResponse {
        byte_len: usize,
    },
    Unknown {
        tag: u8,
        byte_len: usize,
    },
}

/// Single-byte response sent by PostgreSQL after `SSLRequest` or `GSSENCRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiationResponse {
    SslAccepted,
    Rejected,
    GssAccepted,
}

/// Decoded PostgreSQL `Authentication*` (`'R'`) backend message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMessage {
    Ok,
    KerberosV5,
    CleartextPassword,
    Md5Password { salt: [u8; 4] },
    Gss,
    GssContinue,
    Sspi,
    Sasl { mechanisms: Vec<String> },
    SaslContinue,
    SaslFinal,
    Other { code: i32 },
}

/// Column metadata entry inside `RowDescription` (`'T'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDescription {
    pub name: String,
    pub table_oid: u32,
    pub column_attr: i16,
    pub type_oid: u32,
    pub type_size: i16,
    pub type_modifier: i32,
    pub format_code: i16,
}

/// Structured fields carried by `ErrorResponse` (`'E'`) and `NoticeResponse` (`'N'`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorNoticeFields {
    pub severity: Option<String>,
    pub severity_non_localized: Option<String>,
    pub code: Option<String>,
    pub message: Option<String>,
    pub detail: Option<String>,
    pub hint: Option<String>,
    pub fields: Vec<(u8, String)>,
}

impl ErrorNoticeFields {
    /// Returns a compact human-readable error message preserving SQLSTATE when available.
    #[must_use]
    pub fn formatted_message(&self) -> String {
        let msg = self.message.as_deref().unwrap_or("PostgreSQL error");
        match self.code.as_deref() {
            Some(code) if !code.is_empty() => format!("[{code}] {msg}"),
            Some(_) | None => msg.to_owned(),
        }
    }
}

/// Decoded PostgreSQL v3 backend (server → client) message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMessage {
    Negotiation(NegotiationResponse),
    Authentication(AuthMessage),
    BackendKeyData {
        process_id: i32,
        secret_key: Vec<u8>,
    },
    ParameterStatus {
        name: String,
        value: String,
    },
    ReadyForQuery {
        tx_state: TxState,
    },
    RowDescription {
        fields: Vec<FieldDescription>,
    },
    ParameterDescription {
        param_type_oids: Vec<u32>,
    },
    /// Counted only; row bytes are skipped in O(1) memory and never buffered.
    DataRow {
        byte_len: usize,
    },
    CommandComplete {
        tag: String,
    },
    EmptyQueryResponse,
    PortalSuspended,
    ErrorResponse(ErrorNoticeFields),
    NoticeResponse(ErrorNoticeFields),
    NotificationResponse {
        process_id: i32,
        channel: String,
        payload: String,
    },
    ParseComplete,
    BindComplete,
    CloseComplete,
    NoData,
    CopyInResponse {
        format: u8,
        column_formats: Vec<i16>,
    },
    CopyOutResponse {
        format: u8,
        column_formats: Vec<i16>,
    },
    CopyBothResponse {
        format: u8,
        column_formats: Vec<i16>,
    },
    /// Streamed without parsing or buffering payload bytes.
    CopyData {
        byte_len: usize,
    },
    CopyDone,
    Unknown {
        tag: u8,
        byte_len: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ActiveSkip<K> {
    pub(super) kind: K,
    pub(super) total_payload_len: usize,
    pub(super) remaining: usize,
}

pub(super) fn compact_buffer(buf: &mut Vec<u8>, offset: &mut usize) {
    if *offset == buf.len() {
        buf.clear();
        *offset = 0;
    } else if *offset >= 4096 && *offset * 2 >= buf.len() {
        buf.drain(..*offset);
        *offset = 0;
    }
}

pub(super) fn validate_frame_len(len: i32, min: usize, max: usize) -> Result<usize, CodecError> {
    let Ok(len_usize) = usize::try_from(len) else {
        return Err(CodecError::InvalidFrameLength { len, min });
    };
    if len_usize < min {
        return Err(CodecError::InvalidFrameLength { len, min });
    }
    if len_usize > max {
        return Err(CodecError::FrameTooLarge {
            len: len_usize,
            max,
        });
    }
    Ok(len_usize)
}

pub(super) fn read_i32_be(bytes: &[u8]) -> i32 {
    i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(super) fn read_u32_be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(super) struct PayloadCursor<'a> {
    slice: &'a [u8],
    pos: usize,
}

impl<'a> PayloadCursor<'a> {
    pub(super) const fn new(slice: &'a [u8]) -> Self {
        Self { slice, pos: 0 }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.pos >= self.slice.len()
    }

    pub(super) fn rest(&self) -> &'a [u8] {
        &self.slice[self.pos..]
    }

    pub(super) fn read_bytes(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<&'a [u8], CodecError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CodecError::TruncatedPayload { context })?;
        let bytes = self
            .slice
            .get(self.pos..end)
            .ok_or(CodecError::TruncatedPayload { context })?;
        self.pos = end;
        Ok(bytes)
    }

    pub(super) fn read_u8(&mut self, context: &'static str) -> Result<u8, CodecError> {
        let bytes = self.read_bytes(1, context)?;
        Ok(bytes[0])
    }

    pub(super) fn read_i16(&mut self, context: &'static str) -> Result<i16, CodecError> {
        let bytes = self.read_bytes(2, context)?;
        Ok(i16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(super) fn read_nonneg_i16(&mut self, context: &'static str) -> Result<usize, CodecError> {
        let val = self.read_i16(context)?;
        usize::try_from(val).map_err(|_| CodecError::NegativeCount {
            count: i32::from(val),
            context,
        })
    }

    pub(super) fn read_i32(&mut self, context: &'static str) -> Result<i32, CodecError> {
        let bytes = self.read_bytes(4, context)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn read_u32(&mut self, context: &'static str) -> Result<u32, CodecError> {
        let bytes = self.read_bytes(4, context)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn read_cstr(&mut self, context: &'static str) -> Result<String, CodecError> {
        let remaining = &self.slice[self.pos..];
        let nul_pos = remaining
            .iter()
            .position(|&b| b == 0)
            .ok_or(CodecError::MissingNullTerminator { context })?;
        let text = String::from_utf8_lossy(&remaining[..nul_pos]).into_owned();
        self.pos += nul_pos + 1;
        Ok(text)
    }
}
