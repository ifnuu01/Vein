//! Incremental PostgreSQL v3 backend (server → client) frame decoder.

use super::{
    ActiveSkip, AuthMessage, BackendMessage, CodecError, ErrorNoticeFields, FieldDescription,
    MAX_BUFFERED_FRAME_LEN, MAX_WIRE_FRAME_LEN, NegotiationResponse, PayloadCursor, compact_buffer,
    read_i32_be, validate_frame_len,
};
use std::collections::VecDeque;
use vein_core::event::TxState;

#[derive(Debug, Clone, Copy)]
enum BackendSkipKind {
    DataRow,
    CopyData,
    Unknown(u8),
}

/// Incremental decoder for the server → client PostgreSQL v3 byte stream.
#[derive(Debug)]
pub struct BackendDecoder {
    pending_negotiation_bytes: usize,
    buf: Vec<u8>,
    offset: usize,
    skipping: Option<ActiveSkip<BackendSkipKind>>,
    ready: VecDeque<BackendMessage>,
}

impl Default for BackendDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendDecoder {
    /// Creates a new backend wire decoder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending_negotiation_bytes: 0,
            buf: Vec::new(),
            offset: 0,
            skipping: None,
            ready: VecDeque::new(),
        }
    }

    /// Signals that the client sent an `SSLRequest` or `GSSENCRequest`, so the next
    /// backend byte is expected to be a single-byte negotiation reply (`'S'`, `'N'`, or `'G'`)
    /// unless the server responds with an `ErrorResponse` (`'E'`).
    pub fn expect_negotiation_byte(&mut self) {
        self.pending_negotiation_bytes += 1;
    }

    /// Appends raw bytes from the server stream.
    ///
    /// If a `DataRow` or `CopyData` frame is currently being skipped, incoming
    /// payload bytes are discarded immediately in O(1) memory.
    pub fn feed(&mut self, mut chunk: &[u8]) {
        if let Some(mut skip) = self.skipping {
            let take = chunk.len().min(skip.remaining);
            chunk = &chunk[take..];
            skip.remaining -= take;
            if skip.remaining == 0 {
                self.skipping = None;
                self.ready.push_back(finish_backend_skip(skip));
            } else {
                self.skipping = Some(skip);
            }
        }
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
    }

    /// Decodes the next complete [`BackendMessage`], or `Ok(None)` if more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<BackendMessage>, CodecError> {
        loop {
            if let Some(msg) = self.ready.pop_front() {
                return Ok(Some(msg));
            }
            if let Some(skip) = self.skipping {
                return Ok(self.advance_skip(skip));
            }
            if self.pending_negotiation_bytes > 0 {
                match self.decode_negotiation_byte()? {
                    NegotiationStep::NeedMore => return Ok(None),
                    NegotiationStep::Emitted(msg) => return Ok(Some(msg)),
                    NegotiationStep::FallthroughErrorFrame => {}
                }
            }

            let avail = self.available();
            if avail.len() < 5 {
                return Ok(None);
            }

            let tag = avail[0];
            let total_len = validate_frame_len(read_i32_be(&avail[1..5]), 4, MAX_WIRE_FRAME_LEN)?;
            let payload_len = total_len - 4;

            if let Some(skip_kind) = classify_backend_skip(tag) {
                self.advance(5);
                if payload_len == 0 {
                    return Ok(Some(finish_backend_skip(ActiveSkip {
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

            let msg = parse_backend_tagged(tag, &avail[5..frame_bytes])?;
            self.advance(frame_bytes);
            return Ok(Some(msg));
        }
    }

    fn advance_skip(&mut self, mut skip: ActiveSkip<BackendSkipKind>) -> Option<BackendMessage> {
        let avail = self.available().len();
        if avail == 0 {
            return None;
        }
        let take = avail.min(skip.remaining);
        self.advance(take);
        skip.remaining -= take;
        if skip.remaining == 0 {
            self.skipping = None;
            return Some(finish_backend_skip(skip));
        }
        self.skipping = Some(skip);
        None
    }

    fn decode_negotiation_byte(&mut self) -> Result<NegotiationStep, CodecError> {
        let Some(&first) = self.available().first() else {
            return Ok(NegotiationStep::NeedMore);
        };
        self.pending_negotiation_bytes -= 1;
        match first {
            b'S' => {
                self.advance(1);
                Ok(NegotiationStep::Emitted(BackendMessage::Negotiation(
                    NegotiationResponse::SslAccepted,
                )))
            }
            b'N' => {
                self.advance(1);
                Ok(NegotiationStep::Emitted(BackendMessage::Negotiation(
                    NegotiationResponse::Rejected,
                )))
            }
            b'G' => {
                self.advance(1);
                Ok(NegotiationStep::Emitted(BackendMessage::Negotiation(
                    NegotiationResponse::GssAccepted,
                )))
            }
            // PostgreSQL may send an ErrorResponse ('E') instead of S/N/G when negotiation fails.
            b'E' => Ok(NegotiationStep::FallthroughErrorFrame),
            other => {
                self.advance(1);
                Err(CodecError::InvalidNegotiationByte(other))
            }
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.offset..]
    }

    fn advance(&mut self, n: usize) {
        self.offset += n;
        compact_buffer(&mut self.buf, &mut self.offset);
    }
}

enum NegotiationStep {
    NeedMore,
    Emitted(BackendMessage),
    FallthroughErrorFrame,
}

fn classify_backend_skip(tag: u8) -> Option<BackendSkipKind> {
    match tag {
        b'D' => Some(BackendSkipKind::DataRow),
        b'd' => Some(BackendSkipKind::CopyData),
        b'R' | b'K' | b'S' | b'Z' | b'T' | b't' | b'C' | b'I' | b's' | b'E' | b'N' | b'A'
        | b'1' | b'2' | b'3' | b'n' | b'G' | b'H' | b'W' | b'c' => None,
        other => Some(BackendSkipKind::Unknown(other)),
    }
}

fn finish_backend_skip(skip: ActiveSkip<BackendSkipKind>) -> BackendMessage {
    match skip.kind {
        BackendSkipKind::DataRow => BackendMessage::DataRow {
            byte_len: skip.total_payload_len,
        },
        BackendSkipKind::CopyData => BackendMessage::CopyData {
            byte_len: skip.total_payload_len,
        },
        BackendSkipKind::Unknown(tag) => BackendMessage::Unknown {
            tag,
            byte_len: skip.total_payload_len,
        },
    }
}

fn parse_backend_tagged(tag: u8, payload: &[u8]) -> Result<BackendMessage, CodecError> {
    let mut cur = PayloadCursor::new(payload);
    match tag {
        b'R' => Ok(BackendMessage::Authentication(parse_auth_message(
            &mut cur,
        )?)),
        b'K' => {
            let process_id = cur.read_i32("BackendKeyData.process_id")?;
            let rest = cur.rest();
            if rest.is_empty() {
                return Err(CodecError::TruncatedPayload {
                    context: "BackendKeyData.secret_key",
                });
            }
            Ok(BackendMessage::BackendKeyData {
                process_id,
                secret_key: rest.to_vec(),
            })
        }
        b'S' => Ok(BackendMessage::ParameterStatus {
            name: cur.read_cstr("ParameterStatus.name")?,
            value: cur.read_cstr("ParameterStatus.value")?,
        }),
        b'Z' => {
            let tx_state = match cur.read_u8("ReadyForQuery.tx_state")? {
                b'I' => TxState::Idle,
                b'T' => TxState::InTransaction,
                b'E' => TxState::Failed,
                other => return Err(CodecError::InvalidTxState(other)),
            };
            Ok(BackendMessage::ReadyForQuery { tx_state })
        }
        b'T' => parse_row_description(&mut cur),
        b't' => {
            let count = cur.read_nonneg_i16("ParameterDescription.count")?;
            let mut param_type_oids = Vec::with_capacity(count);
            for _ in 0..count {
                param_type_oids.push(cur.read_u32("ParameterDescription.oid")?);
            }
            Ok(BackendMessage::ParameterDescription { param_type_oids })
        }
        b'C' => Ok(BackendMessage::CommandComplete {
            tag: cur.read_cstr("CommandComplete.tag")?,
        }),
        b'I' => Ok(BackendMessage::EmptyQueryResponse),
        b's' => Ok(BackendMessage::PortalSuspended),
        b'E' => Ok(BackendMessage::ErrorResponse(parse_error_notice_fields(
            &mut cur,
        )?)),
        b'N' => Ok(BackendMessage::NoticeResponse(parse_error_notice_fields(
            &mut cur,
        )?)),
        b'A' => Ok(BackendMessage::NotificationResponse {
            process_id: cur.read_i32("NotificationResponse.process_id")?,
            channel: cur.read_cstr("NotificationResponse.channel")?,
            payload: cur.read_cstr("NotificationResponse.payload")?,
        }),
        b'1' => Ok(BackendMessage::ParseComplete),
        b'2' => Ok(BackendMessage::BindComplete),
        b'3' => Ok(BackendMessage::CloseComplete),
        b'n' => Ok(BackendMessage::NoData),
        b'G' => {
            let (format, column_formats) = parse_copy_response(&mut cur, "CopyInResponse")?;
            Ok(BackendMessage::CopyInResponse {
                format,
                column_formats,
            })
        }
        b'H' => {
            let (format, column_formats) = parse_copy_response(&mut cur, "CopyOutResponse")?;
            Ok(BackendMessage::CopyOutResponse {
                format,
                column_formats,
            })
        }
        b'W' => {
            let (format, column_formats) = parse_copy_response(&mut cur, "CopyBothResponse")?;
            Ok(BackendMessage::CopyBothResponse {
                format,
                column_formats,
            })
        }
        b'c' => Ok(BackendMessage::CopyDone),
        other => Ok(BackendMessage::Unknown {
            tag: other,
            byte_len: payload.len(),
        }),
    }
}

fn parse_auth_message(cur: &mut PayloadCursor<'_>) -> Result<AuthMessage, CodecError> {
    match cur.read_i32("Authentication.code")? {
        0 => Ok(AuthMessage::Ok),
        2 => Ok(AuthMessage::KerberosV5),
        3 => Ok(AuthMessage::CleartextPassword),
        5 => {
            let bytes = cur.read_bytes(4, "AuthenticationMD5Password.salt")?;
            Ok(AuthMessage::Md5Password {
                salt: [bytes[0], bytes[1], bytes[2], bytes[3]],
            })
        }
        7 => Ok(AuthMessage::Gss),
        8 => Ok(AuthMessage::GssContinue),
        9 => Ok(AuthMessage::Sspi),
        10 => {
            let mut mechanisms = Vec::new();
            while !cur.is_empty() {
                let mech = cur.read_cstr("AuthenticationSASL.mechanism")?;
                if mech.is_empty() {
                    break;
                }
                mechanisms.push(mech);
            }
            Ok(AuthMessage::Sasl { mechanisms })
        }
        11 => Ok(AuthMessage::SaslContinue),
        12 => Ok(AuthMessage::SaslFinal),
        other => Ok(AuthMessage::Other { code: other }),
    }
}

fn parse_row_description(cur: &mut PayloadCursor<'_>) -> Result<BackendMessage, CodecError> {
    let count = cur.read_nonneg_i16("RowDescription.count")?;
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        fields.push(FieldDescription {
            name: cur.read_cstr("RowDescription.name")?,
            table_oid: cur.read_u32("RowDescription.table_oid")?,
            column_attr: cur.read_i16("RowDescription.column_attr")?,
            type_oid: cur.read_u32("RowDescription.type_oid")?,
            type_size: cur.read_i16("RowDescription.type_size")?,
            type_modifier: cur.read_i32("RowDescription.type_modifier")?,
            format_code: cur.read_i16("RowDescription.format_code")?,
        });
    }
    Ok(BackendMessage::RowDescription { fields })
}

fn parse_error_notice_fields(cur: &mut PayloadCursor<'_>) -> Result<ErrorNoticeFields, CodecError> {
    let mut out = ErrorNoticeFields::default();
    while !cur.is_empty() {
        let field_type = cur.read_u8("ErrorNotice.field_type")?;
        if field_type == 0 {
            break;
        }
        let value = cur.read_cstr("ErrorNotice.field_value")?;
        match field_type {
            b'S' => out.severity = Some(value.clone()),
            b'V' => out.severity_non_localized = Some(value.clone()),
            b'C' => out.code = Some(value.clone()),
            b'M' => out.message = Some(value.clone()),
            b'D' => out.detail = Some(value.clone()),
            b'H' => out.hint = Some(value.clone()),
            _ => {}
        }
        out.fields.push((field_type, value));
    }
    Ok(out)
}

fn parse_copy_response(
    cur: &mut PayloadCursor<'_>,
    context: &'static str,
) -> Result<(u8, Vec<i16>), CodecError> {
    let format = cur.read_u8(context)?;
    let count = cur.read_nonneg_i16(context)?;
    let mut column_formats = Vec::with_capacity(count);
    for _ in 0..count {
        column_formats.push(cur.read_i16(context)?);
    }
    Ok((format, column_formats))
}
