//! Incremental PostgreSQL v3 frontend (client → server) frame decoder.

use super::{
    ActiveSkip, CANCEL_REQUEST_CODE, CodecError, FrontendMessage, GSSENC_REQUEST_CODE,
    MAX_BUFFERED_FRAME_LEN, MAX_STARTUP_PACKET_LEN, MAX_WIRE_FRAME_LEN, PayloadCursor,
    SSL_REQUEST_CODE, TargetKind, compact_buffer, read_i32_be, read_u32_be, validate_frame_len,
};
use std::collections::VecDeque;

#[derive(Debug, Clone, Copy)]
enum FrontendSkipKind {
    CopyData,
    AuthResponse,
    Unknown(u8),
}

/// Incremental decoder for the client → server PostgreSQL v3 byte stream.
#[derive(Debug)]
pub struct FrontendDecoder {
    in_startup: bool,
    buf: Vec<u8>,
    offset: usize,
    skipping: Option<ActiveSkip<FrontendSkipKind>>,
    ready: VecDeque<FrontendMessage>,
}

impl Default for FrontendDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrontendDecoder {
    /// Creates a new decoder starting in the PostgreSQL startup negotiation phase.
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_startup: true,
            buf: Vec::new(),
            offset: 0,
            skipping: None,
            ready: VecDeque::new(),
        }
    }

    /// Creates a decoder already past the startup phase (expecting tagged v3 messages).
    #[must_use]
    pub fn post_startup() -> Self {
        Self {
            in_startup: false,
            buf: Vec::new(),
            offset: 0,
            skipping: None,
            ready: VecDeque::new(),
        }
    }

    /// Returns true while waiting for a `StartupMessage` (including `SSLRequest`/`GSSENCRequest`/`CancelRequest`).
    #[must_use]
    pub const fn is_in_startup(&self) -> bool {
        self.in_startup
    }

    /// Appends raw bytes from the client stream.
    ///
    /// If a `CopyData` or `AuthResponse` frame is currently being skipped, incoming
    /// payload bytes are discarded immediately without buffering.
    pub fn feed(&mut self, mut chunk: &[u8]) {
        if let Some(mut skip) = self.skipping {
            let take = chunk.len().min(skip.remaining);
            chunk = &chunk[take..];
            skip.remaining -= take;
            if skip.remaining == 0 {
                self.skipping = None;
                self.ready.push_back(finish_frontend_skip(skip));
            } else {
                self.skipping = Some(skip);
            }
        }
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
    }

    /// Decodes the next complete [`FrontendMessage`], or `Ok(None)` if more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<FrontendMessage>, CodecError> {
        loop {
            if let Some(msg) = self.ready.pop_front() {
                return Ok(Some(msg));
            }
            if let Some(skip) = self.skipping {
                return Ok(self.advance_skip(skip));
            }
            if self.in_startup {
                return self.decode_startup_frame();
            }

            let avail = self.available();
            if avail.len() < 5 {
                return Ok(None);
            }

            let tag = avail[0];
            let total_len = validate_frame_len(read_i32_be(&avail[1..5]), 4, MAX_WIRE_FRAME_LEN)?;
            let payload_len = total_len - 4;

            if let Some(skip_kind) = classify_frontend_skip(tag) {
                self.advance(5);
                if payload_len == 0 {
                    return Ok(Some(finish_frontend_skip(ActiveSkip {
                        kind: skip_kind,
                        total_payload_len: 0,
                        remaining: 0,
                    })));
                }
                self.skipping = Some(ActiveSkip {
                    kind: skip_kind,
                    total_payload_len: payload_len,
                    remaining: payload_len,
                });
                continue;
            }

            if total_len > MAX_BUFFERED_FRAME_LEN {
                return Err(CodecError::FrameTooLarge {
                    len: total_len,
                    max: MAX_BUFFERED_FRAME_LEN,
                });
            }

            let frame_bytes = 1 + total_len;
            if avail.len() < frame_bytes {
                return Ok(None);
            }

            let msg = parse_frontend_tagged(tag, &avail[5..frame_bytes])?;
            self.advance(frame_bytes);
            return Ok(Some(msg));
        }
    }

    fn advance_skip(&mut self, mut skip: ActiveSkip<FrontendSkipKind>) -> Option<FrontendMessage> {
        let avail = self.available().len();
        if avail == 0 {
            return None;
        }
        let take = avail.min(skip.remaining);
        self.advance(take);
        skip.remaining -= take;
        if skip.remaining == 0 {
            self.skipping = None;
            return Some(finish_frontend_skip(skip));
        }
        self.skipping = Some(skip);
        None
    }

    fn decode_startup_frame(&mut self) -> Result<Option<FrontendMessage>, CodecError> {
        let avail = self.available();
        if avail.len() < 8 {
            return Ok(None);
        }

        let len_i32 = read_i32_be(&avail[0..4]);
        let total_len = validate_frame_len(len_i32, 8, MAX_STARTUP_PACKET_LEN)?;
        if avail.len() < total_len {
            return Ok(None);
        }

        let code = read_u32_be(&avail[4..8]);
        let payload = &avail[8..total_len];
        let msg = parse_startup_packet(len_i32, total_len, code, payload)?;
        if matches!(msg, FrontendMessage::Startup { .. }) {
            self.in_startup = false;
        }
        self.advance(total_len);
        Ok(Some(msg))
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.offset..]
    }

    fn advance(&mut self, n: usize) {
        self.offset += n;
        compact_buffer(&mut self.buf, &mut self.offset);
    }
}

fn classify_frontend_skip(tag: u8) -> Option<FrontendSkipKind> {
    match tag {
        b'd' => Some(FrontendSkipKind::CopyData),
        b'p' => Some(FrontendSkipKind::AuthResponse),
        b'Q' | b'P' | b'B' | b'E' | b'D' | b'C' | b'S' | b'H' | b'X' | b'c' | b'f' => None,
        other => Some(FrontendSkipKind::Unknown(other)),
    }
}

fn finish_frontend_skip(skip: ActiveSkip<FrontendSkipKind>) -> FrontendMessage {
    match skip.kind {
        FrontendSkipKind::CopyData => FrontendMessage::CopyData {
            byte_len: skip.total_payload_len,
        },
        FrontendSkipKind::AuthResponse => FrontendMessage::AuthResponse {
            byte_len: skip.total_payload_len,
        },
        FrontendSkipKind::Unknown(tag) => FrontendMessage::Unknown {
            tag,
            byte_len: skip.total_payload_len,
        },
    }
}

fn parse_startup_packet(
    len_i32: i32,
    total_len: usize,
    code: u32,
    payload: &[u8],
) -> Result<FrontendMessage, CodecError> {
    match code {
        SSL_REQUEST_CODE => {
            if total_len != 8 {
                return Err(CodecError::InvalidFrameLength {
                    len: len_i32,
                    min: 8,
                });
            }
            Ok(FrontendMessage::SslRequest)
        }
        GSSENC_REQUEST_CODE => {
            if total_len != 8 {
                return Err(CodecError::InvalidFrameLength {
                    len: len_i32,
                    min: 8,
                });
            }
            Ok(FrontendMessage::GssEncRequest)
        }
        CANCEL_REQUEST_CODE => {
            if payload.len() < 8 {
                return Err(CodecError::TruncatedPayload {
                    context: "CancelRequest",
                });
            }
            Ok(FrontendMessage::CancelRequest {
                process_id: read_i32_be(&payload[0..4]),
                secret_key: payload[4..].to_vec(),
            })
        }
        version => {
            let major = u16::try_from(version >> 16)
                .map_err(|_| CodecError::UnsupportedStartupCode(version))?;
            let minor = u16::try_from(version & 0xFFFF)
                .map_err(|_| CodecError::UnsupportedStartupCode(version))?;
            if major != 3 {
                return Err(CodecError::UnsupportedStartupCode(version));
            }
            let params = parse_startup_params(payload)?;
            Ok(FrontendMessage::Startup {
                protocol_major: major,
                protocol_minor: minor,
                params,
            })
        }
    }
}

fn parse_startup_params(payload: &[u8]) -> Result<Vec<(String, String)>, CodecError> {
    let mut cur = PayloadCursor::new(payload);
    let mut params = Vec::new();
    while !cur.is_empty() {
        let key = cur.read_cstr("StartupMessage.key")?;
        if key.is_empty() {
            break;
        }
        let val = cur.read_cstr("StartupMessage.value")?;
        params.push((key, val));
    }
    Ok(params)
}

fn parse_frontend_tagged(tag: u8, payload: &[u8]) -> Result<FrontendMessage, CodecError> {
    let mut cur = PayloadCursor::new(payload);
    match tag {
        b'Q' => Ok(FrontendMessage::Query {
            sql: cur.read_cstr("Query")?,
        }),
        b'P' => {
            let statement = cur.read_cstr("Parse.statement")?;
            let sql = cur.read_cstr("Parse.sql")?;
            let count = cur.read_nonneg_i16("Parse.param_count")?;
            let mut param_type_oids = Vec::with_capacity(count);
            for _ in 0..count {
                param_type_oids.push(cur.read_u32("Parse.param_oid")?);
            }
            Ok(FrontendMessage::Parse {
                statement,
                sql,
                param_type_oids,
            })
        }
        b'B' => parse_bind_message(&mut cur),
        b'E' => Ok(FrontendMessage::Execute {
            portal: cur.read_cstr("Execute.portal")?,
            max_rows: cur.read_i32("Execute.max_rows")?,
        }),
        b'D' => Ok(FrontendMessage::Describe {
            target: TargetKind::from_byte(cur.read_u8("Describe.target")?)?,
            name: cur.read_cstr("Describe.name")?,
        }),
        b'C' => Ok(FrontendMessage::Close {
            target: TargetKind::from_byte(cur.read_u8("Close.target")?)?,
            name: cur.read_cstr("Close.name")?,
        }),
        b'S' => Ok(FrontendMessage::Sync),
        b'H' => Ok(FrontendMessage::Flush),
        b'X' => Ok(FrontendMessage::Terminate),
        b'c' => Ok(FrontendMessage::CopyDone),
        b'f' => Ok(FrontendMessage::CopyFail {
            message: cur.read_cstr("CopyFail.message")?,
        }),
        other => Ok(FrontendMessage::Unknown {
            tag: other,
            byte_len: payload.len(),
        }),
    }
}

fn parse_bind_message(cur: &mut PayloadCursor<'_>) -> Result<FrontendMessage, CodecError> {
    let portal = cur.read_cstr("Bind.portal")?;
    let statement = cur.read_cstr("Bind.statement")?;

    let fmt_count = cur.read_nonneg_i16("Bind.param_format_count")?;
    let mut param_formats = Vec::with_capacity(fmt_count);
    for _ in 0..fmt_count {
        param_formats.push(cur.read_i16("Bind.param_format")?);
    }

    let param_count = cur.read_nonneg_i16("Bind.param_count")?;
    let mut params = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        params.push(read_bind_param(cur)?);
    }

    let res_fmt_count = cur.read_nonneg_i16("Bind.result_format_count")?;
    let mut result_formats = Vec::with_capacity(res_fmt_count);
    for _ in 0..res_fmt_count {
        result_formats.push(cur.read_i16("Bind.result_format")?);
    }

    Ok(FrontendMessage::Bind {
        portal,
        statement,
        param_formats,
        params,
        result_formats,
    })
}

fn read_bind_param(cur: &mut PayloadCursor<'_>) -> Result<Option<Vec<u8>>, CodecError> {
    let val_len = cur.read_i32("Bind.param_len")?;
    if val_len == -1 {
        return Ok(None);
    }
    let len = usize::try_from(val_len).map_err(|_| CodecError::NegativeCount {
        count: val_len,
        context: "Bind.param_len",
    })?;
    let bytes = cur.read_bytes(len, "Bind.param_value")?;
    Ok(Some(bytes.to_vec()))
}
