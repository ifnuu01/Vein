//! Incremental PostgreSQL v3 `AuthenticationSASL` frame rewriter for
//! `SCRAM-SHA-256-PLUS` channel-binding negotiation during TLS proxying.

use super::{CodecError, MAX_BUFFERED_FRAME_LEN};
use thiserror::Error;
use vein_core::config::PgStripChannelBinding;

/// Errors produced while inspecting or rewriting backend auth frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SaslRewriteError {
    #[error("invalid PostgreSQL backend frame length {len}")]
    InvalidFrameLength { len: i32 },
    #[error("PostgreSQL auth frame length {len} exceeds limit {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("truncated Authentication frame payload")]
    TruncatedAuthPayload,
    #[error("malformed AuthenticationSASL mechanism list")]
    MalformedSaslMechanisms,
    #[error("rewritten AuthenticationSASL frame length overflows Int32")]
    FrameLengthOverflow,
}

/// Decision emitted by [`BackendAuthRewriter`] for a single complete backend wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFrameDecision {
    /// Forward raw bytes unchanged to client.
    Forward {
        bytes: Vec<u8>,
        authenticated: bool,
        sasl_had_plus: bool,
    },
    /// Forward rewritten `AuthenticationSASL` bytes (`SCRAM-SHA-256-PLUS` removed).
    RewrittenSasl {
        bytes: Vec<u8>,
        stripped_mechanisms: usize,
        remaining_mechanisms: Vec<String>,
    },
    /// Upstream offered ONLY `SCRAM-SHA-256-PLUS` with no non-PLUS fallback.
    ExclusiveScramPlus,
}

/// Buffers arbitrary backend TCP chunks during the startup authentication phase and
/// inspects/rewrites `AuthenticationSASL` frames cleanly without splitting wire packets.
#[derive(Debug, Default)]
pub struct BackendAuthRewriter {
    buf: Vec<u8>,
    offset: usize,
}

impl BackendAuthRewriter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
    }

    /// Consumes and returns the remaining buffered unframed tail bytes once authentication
    /// transitions out of the pre-auth inspection phase.
    pub fn take_remaining(&mut self) -> Vec<u8> {
        let rem = self.buf[self.offset..].to_vec();
        self.buf.clear();
        self.offset = 0;
        rem
    }

    /// Returns `Ok(None)` when more bytes are needed for a complete PostgreSQL backend frame.
    pub fn next_frame(
        &mut self,
        policy: PgStripChannelBinding,
        strip_active: bool,
    ) -> Result<Option<AuthFrameDecision>, SaslRewriteError> {
        let avail = &self.buf[self.offset..];
        if avail.len() < 5 {
            return Ok(None);
        }

        let tag = avail[0];
        let raw_len = i32::from_be_bytes([avail[1], avail[2], avail[3], avail[4]]);
        if raw_len < 4 {
            return Err(SaslRewriteError::InvalidFrameLength { len: raw_len });
        }
        let len_usize = usize::try_from(raw_len)
            .map_err(|_| SaslRewriteError::InvalidFrameLength { len: raw_len })?;
        if len_usize > MAX_BUFFERED_FRAME_LEN {
            return Err(SaslRewriteError::FrameTooLarge {
                len: len_usize,
                max: MAX_BUFFERED_FRAME_LEN,
            });
        }

        let Some(frame_len) = len_usize.checked_add(1) else {
            return Err(SaslRewriteError::FrameLengthOverflow);
        };
        if avail.len() < frame_len {
            return Ok(None);
        }

        let frame = avail[..frame_len].to_vec();
        self.offset += frame_len;
        if self.offset == self.buf.len() {
            self.buf.clear();
            self.offset = 0;
        } else if self.offset >= 4096 {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }

        classify_and_rewrite_frame(tag, frame, policy, strip_active).map(Some)
    }
}

fn classify_and_rewrite_frame(
    tag: u8,
    frame: Vec<u8>,
    policy: PgStripChannelBinding,
    strip_active: bool,
) -> Result<AuthFrameDecision, SaslRewriteError> {
    if tag == b'Z' {
        return Ok(AuthFrameDecision::Forward {
            bytes: frame,
            authenticated: true,
            sasl_had_plus: false,
        });
    }
    if tag != b'R' {
        return Ok(AuthFrameDecision::Forward {
            bytes: frame,
            authenticated: false,
            sasl_had_plus: false,
        });
    }

    let payload = frame
        .get(5..)
        .ok_or(SaslRewriteError::TruncatedAuthPayload)?;
    if payload.len() < 4 {
        return Err(SaslRewriteError::TruncatedAuthPayload);
    }
    let auth_type = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);

    match auth_type {
        0 => Ok(AuthFrameDecision::Forward {
            bytes: frame,
            authenticated: true,
            sasl_had_plus: false,
        }),
        10 => {
            let mechanisms = parse_sasl_mechanism_list(&payload[4..])?;
            Ok(rewrite_sasl_mechanisms(
                frame,
                &mechanisms,
                policy,
                strip_active,
            )?)
        }
        _ => Ok(AuthFrameDecision::Forward {
            bytes: frame,
            authenticated: false,
            sasl_had_plus: false,
        }),
    }
}

fn rewrite_sasl_mechanisms(
    original_frame: Vec<u8>,
    mechanisms: &[String],
    policy: PgStripChannelBinding,
    strip_active: bool,
) -> Result<AuthFrameDecision, SaslRewriteError> {
    let has_plus = mechanisms.iter().any(|m| m == "SCRAM-SHA-256-PLUS");
    if !has_plus {
        return Ok(AuthFrameDecision::Forward {
            bytes: original_frame,
            authenticated: false,
            sasl_had_plus: false,
        });
    }

    let remaining: Vec<String> = mechanisms
        .iter()
        .filter(|m| m.as_str() != "SCRAM-SHA-256-PLUS")
        .cloned()
        .collect();

    if remaining.is_empty() {
        if policy == PgStripChannelBinding::Never {
            return Ok(AuthFrameDecision::Forward {
                bytes: original_frame,
                authenticated: false,
                sasl_had_plus: true,
            });
        }
        return Ok(AuthFrameDecision::ExclusiveScramPlus);
    }

    if !strip_active || policy == PgStripChannelBinding::Never {
        return Ok(AuthFrameDecision::Forward {
            bytes: original_frame,
            authenticated: false,
            sasl_had_plus: true,
        });
    }

    let stripped_mechanisms = mechanisms.len().saturating_sub(remaining.len());
    let rewritten = encode_auth_sasl_frame(&remaining)?;
    Ok(AuthFrameDecision::RewrittenSasl {
        bytes: rewritten,
        stripped_mechanisms,
        remaining_mechanisms: remaining,
    })
}

fn parse_sasl_mechanism_list(bytes: &[u8]) -> Result<Vec<String>, SaslRewriteError> {
    if bytes.is_empty() {
        return Err(SaslRewriteError::MalformedSaslMechanisms);
    }
    let mut cursor = bytes;
    let mut mechanisms = Vec::new();
    let mut saw_terminator = false;

    while let Some(nul_pos) = cursor.iter().position(|&b| b == 0) {
        let entry = &cursor[..nul_pos];
        cursor = &cursor[nul_pos + 1..];
        if entry.is_empty() {
            saw_terminator = true;
            break;
        }
        let name = std::str::from_utf8(entry)
            .map_err(|_| SaslRewriteError::MalformedSaslMechanisms)?
            .to_owned();
        mechanisms.push(name);
    }

    if !saw_terminator || !cursor.is_empty() || mechanisms.is_empty() {
        return Err(SaslRewriteError::MalformedSaslMechanisms);
    }
    Ok(mechanisms)
}

/// Encodes a PostgreSQL v3 `AuthenticationSASL` (`'R'`, code `10`) wire frame.
pub fn encode_auth_sasl_frame(mechanisms: &[String]) -> Result<Vec<u8>, SaslRewriteError> {
    let body_len: usize = mechanisms.iter().map(|m| m.len() + 1).sum::<usize>() + 1;
    let frame_len_usize = 8_usize
        .checked_add(body_len)
        .ok_or(SaslRewriteError::FrameLengthOverflow)?;
    let frame_len =
        i32::try_from(frame_len_usize).map_err(|_| SaslRewriteError::FrameLengthOverflow)?;

    let mut out = Vec::with_capacity(1 + frame_len_usize);
    out.push(b'R');
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(&10_i32.to_be_bytes());
    for mech in mechanisms {
        out.extend_from_slice(mech.as_bytes());
        out.push(0);
    }
    out.push(0);
    Ok(out)
}

impl From<CodecError> for SaslRewriteError {
    fn from(err: CodecError) -> Self {
        match err {
            CodecError::InvalidFrameLength { len, .. } => Self::InvalidFrameLength { len },
            CodecError::FrameTooLarge { len, max } => Self::FrameTooLarge { len, max },
            _ => Self::TruncatedAuthPayload,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::codec::{AuthMessage, BackendDecoder, BackendMessage};

    fn make_auth_frame(code: i32, extra: &[u8]) -> Vec<u8> {
        let len = i32::try_from(8 + extra.len()).unwrap_or(i32::MAX);
        let mut buf = Vec::with_capacity(1 + 8 + extra.len());
        buf.push(b'R');
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&code.to_be_bytes());
        buf.extend_from_slice(extra);
        buf
    }

    #[test]
    fn strips_scram_plus_regardless_of_mechanism_order_and_updates_frame_length() {
        for mechs in [
            vec!["SCRAM-SHA-256-PLUS".to_owned(), "SCRAM-SHA-256".to_owned()],
            vec!["SCRAM-SHA-256".to_owned(), "SCRAM-SHA-256-PLUS".to_owned()],
        ] {
            let raw = encode_auth_sasl_frame(&mechs).expect("encode valid");
            let mut rewriter = BackendAuthRewriter::new();
            // Feed in 1-byte/3-byte split chunks to test partial buffering.
            for chunk in raw.chunks(3) {
                rewriter.feed(chunk);
            }
            let decision = rewriter
                .next_frame(PgStripChannelBinding::Auto, true)
                .expect("valid parse")
                .expect("complete frame");

            let AuthFrameDecision::RewrittenSasl {
                bytes,
                stripped_mechanisms,
                remaining_mechanisms,
            } = decision
            else {
                panic!("expected RewrittenSasl");
            };
            assert_eq!(stripped_mechanisms, 1);
            assert_eq!(remaining_mechanisms, vec!["SCRAM-SHA-256".to_owned()]);

            let declared_len =
                usize::try_from(i32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]))
                    .unwrap_or(0);
            assert_eq!(bytes.len(), 1 + declared_len);

            let mut dec = BackendDecoder::new();
            dec.feed(&bytes);
            assert_eq!(
                dec.next_message().expect("decode"),
                Some(BackendMessage::Authentication(AuthMessage::Sasl {
                    mechanisms: vec!["SCRAM-SHA-256".to_owned()],
                }))
            );
        }
    }

    #[test]
    fn exclusive_scram_plus_rejects_under_auto_or_always_and_forwards_under_never() {
        let raw = encode_auth_sasl_frame(&["SCRAM-SHA-256-PLUS".to_owned()]).expect("encode");

        let mut auto_rw = BackendAuthRewriter::new();
        auto_rw.feed(&raw);
        assert_eq!(
            auto_rw
                .next_frame(PgStripChannelBinding::Auto, true)
                .expect("ok"),
            Some(AuthFrameDecision::ExclusiveScramPlus)
        );

        let mut never_rw = BackendAuthRewriter::new();
        never_rw.feed(&raw);
        assert_eq!(
            never_rw
                .next_frame(PgStripChannelBinding::Never, true)
                .expect("ok"),
            Some(AuthFrameDecision::Forward {
                bytes: raw,
                authenticated: false,
                sasl_had_plus: true,
            })
        );
    }

    #[test]
    fn non_sasl_auth_frames_pass_through_byte_for_byte() {
        let md5 = make_auth_frame(5, &[0x11, 0x22, 0x33, 0x44]);
        let clear = make_auth_frame(3, &[]);
        let auth_ok = make_auth_frame(0, &[]);

        let mut rw = BackendAuthRewriter::new();
        rw.feed(&md5);
        rw.feed(&clear);
        rw.feed(&auth_ok);

        assert_eq!(
            rw.next_frame(PgStripChannelBinding::Always, true).unwrap(),
            Some(AuthFrameDecision::Forward {
                bytes: md5,
                authenticated: false,
                sasl_had_plus: false,
            })
        );
        assert_eq!(
            rw.next_frame(PgStripChannelBinding::Always, true).unwrap(),
            Some(AuthFrameDecision::Forward {
                bytes: clear,
                authenticated: false,
                sasl_had_plus: false,
            })
        );
        assert_eq!(
            rw.next_frame(PgStripChannelBinding::Always, true).unwrap(),
            Some(AuthFrameDecision::Forward {
                bytes: auth_ok,
                authenticated: true,
                sasl_had_plus: false,
            })
        );
    }

    #[test]
    fn malformed_or_truncated_sasl_packets_return_error_without_panic() {
        let missing_terminator = make_auth_frame(10, b"SCRAM-SHA-256-PLUS");
        let empty_list = make_auth_frame(10, &[0]);
        let tiny_len = vec![b'R', 0, 0, 0, 3, 0, 0, 0, 0];

        for bad in [missing_terminator, empty_list, tiny_len] {
            let mut rw = BackendAuthRewriter::new();
            rw.feed(&bad);
            assert!(rw.next_frame(PgStripChannelBinding::Auto, true).is_err());
        }
    }
}
