//! MySQL/MariaDB handshake capability parsing and OK/EOF/ERR packet metadata decoders.
//!
//! Strictly discards passwords, scramble salts, and auth switch payloads so no credential
//! bytes ever leave transient frame buffers.

use crate::packet::{MAX_PACKET_PAYLOAD, read_lenenc_int};
use vein_core::redact::scrub_secret_patterns;

/// MySQL capability bit: 4.1 protocol support.
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
/// MySQL capability bit: TLS/SSL upgrade requested before credentials.
pub const CLIENT_SSL: u32 = 0x0000_0800;
/// MySQL capability bit: client understands OK-format terminator (`0xFE`) instead of EOF.
pub const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

/// Server status flag: connection currently inside an explicit or implicit transaction.
pub const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
/// Server status flag: more resultsets follow this terminator packet.
pub const SERVER_MORE_RESULTS_EXISTS: u16 = 0x0008;

/// Metadata extracted from a MySQL `OK` packet (or `CLIENT_DEPRECATE_EOF` terminator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OkPacketInfo {
    pub affected_rows: u64,
    pub status_flags: u16,
}

/// Parses server capability flags from a MySQL Initial Handshake Packet (`v10`, `0x0A`).
///
/// Auth plugin scramble bytes are skipped and never copied.
#[must_use]
pub fn parse_server_greeting_capabilities(payload: &[u8]) -> Option<u32> {
    if *payload.first()? != 0x0A {
        return None;
    }
    let nul_offset = payload[1..].iter().position(|&b| b == 0)?;
    // Skip protocol_version(1) + server_version(nul_offset+1) + conn_id(4) + auth1(8) + filler(1).
    let cap_low_pos = 1 + nul_offset + 1 + 4 + 8 + 1;
    if payload.len() < cap_low_pos + 2 {
        return None;
    }
    let cap_low = u16::from_le_bytes([payload[cap_low_pos], payload[cap_low_pos + 1]]);
    let cap_high_pos = cap_low_pos + 2 + 1 + 2; // charset(1) + status_flags(2)
    let cap_high = if payload.len() >= cap_high_pos + 2 {
        u16::from_le_bytes([payload[cap_high_pos], payload[cap_high_pos + 1]])
    } else {
        0
    };
    Some(u32::from(cap_low) | (u32::from(cap_high) << 16))
}

/// Extracts `(client_capabilities, is_ssl_request)` from the client's first handshake packet.
///
/// Returns `None` if fewer than 4 capability bytes are available; username and auth response
/// bytes are never inspected or stored.
#[must_use]
pub fn parse_client_handshake_capabilities(
    payload: &[u8],
    payload_len: usize,
) -> Option<(u32, bool)> {
    if payload.len() < 4 {
        return None;
    }
    let caps = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let is_ssl_request = (caps & CLIENT_SSL) != 0 && payload_len == 32;
    Some((caps, is_ssl_request))
}

/// Decodes a MySQL `OK` packet (`0x00`) or `CLIENT_DEPRECATE_EOF` resultset terminator (`0xFE`).
#[must_use]
pub fn parse_ok_packet(payload: &[u8], payload_len: usize) -> Option<OkPacketInfo> {
    let header = *payload.first()?;
    if header != 0x00 && !(header == 0xFE && payload_len < MAX_PACKET_PAYLOAD) {
        return None;
    }
    if payload_len < 7 || payload.len() < 7 {
        return None;
    }
    let (affected_rows, n1) = read_lenenc_int(&payload[1..])?;
    let (_last_insert_id, n2) = read_lenenc_int(&payload[1 + n1..])?;
    let status_pos = 1 + n1 + n2;
    if payload.len() < status_pos + 2 {
        return None;
    }
    let status_flags = u16::from_le_bytes([payload[status_pos], payload[status_pos + 1]]);
    Some(OkPacketInfo {
        affected_rows,
        status_flags,
    })
}

/// Decodes a legacy MySQL `EOF` packet (`0xFE` with `payload_len < 9`) and returns `status_flags`.
#[must_use]
pub fn parse_eof_packet(payload: &[u8], payload_len: usize) -> Option<u16> {
    if *payload.first()? != 0xFE || payload_len >= 9 {
        return None;
    }
    if payload.len() >= 5 {
        Some(u16::from_le_bytes([payload[3], payload[4]]))
    } else {
        Some(0)
    }
}

/// Decodes a MySQL `ERR` packet (`0xFF`) and scrubs any embedded secret-shaped substrings.
#[must_use]
pub fn parse_err_packet(payload: &[u8]) -> Option<String> {
    if *payload.first()? != 0xFF || payload.len() < 3 {
        return None;
    }
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    let rest = &payload[3..];
    let (sql_state, msg_slice) = if rest.first() == Some(&b'#') && rest.len() >= 6 {
        (Some(String::from_utf8_lossy(&rest[1..6])), &rest[6..])
    } else {
        (None, rest)
    };
    let raw_msg = String::from_utf8_lossy(msg_slice);
    let trimmed = raw_msg.trim();
    let formatted = match (sql_state, trimmed.is_empty()) {
        (Some(state), false) => format!("MySQL error {code} ({state}): {trimmed}"),
        (Some(state), true) => format!("MySQL error {code} ({state})"),
        (None, false) => format!("MySQL error {code}: {trimmed}"),
        (None, true) => format!("MySQL error {code}"),
    };
    Some(scrub_secret_patterns(&formatted))
}
