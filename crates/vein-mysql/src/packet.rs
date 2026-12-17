//! Streaming MySQL wire-packet framer and length-encoded integer utilities.
//!
//! Decodes 4-byte MySQL headers (`3-byte LE payload_len` + `1-byte sequence_id`) across
//! arbitrary TCP splits while bounding captured prefix memory in O(1).

/// Maximum single MySQL packet payload length (`16 MB - 1`).
///
/// Packets with `payload_len == MAX_PACKET_PAYLOAD` continue into the next packet.
pub const MAX_PACKET_PAYLOAD: usize = 0x00FF_FFFF;

/// Fixed 4-byte MySQL packet header size.
pub const HEADER_LEN: usize = 4;

/// Upper bound of client SQL text buffered for AST analysis and fingerprinting.
pub const MAX_SQL_INSPECT_BYTES: usize = 256 * 1024;

/// Upper bound of server response prefix bytes captured for OK/ERR/EOF inspection.
pub const MAX_SERVER_PREFIX_BYTES: usize = 128;

/// Decoded MySQL packet segment with a bounded captured prefix slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MysqlPacket<'a> {
    pub sequence_id: u8,
    pub payload_len: usize,
    pub prefix: &'a [u8],
    pub is_first_segment: bool,
    pub is_final_segment: bool,
    pub truncated: bool,
}

/// Incremental streaming MySQL packet framer that holds at most `max_capture` bytes.
#[derive(Debug)]
pub struct PacketFramer {
    header: [u8; HEADER_LEN],
    header_len: usize,
    payload_remaining: usize,
    current_payload_len: usize,
    current_seq: u8,
    truncated: bool,
    in_continuation: bool,
    prefix: Vec<u8>,
}

impl Default for PacketFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketFramer {
    /// Creates an idle MySQL packet framer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            header: [0_u8; HEADER_LEN],
            header_len: 0,
            payload_remaining: 0,
            current_payload_len: 0,
            current_seq: 0,
            truncated: false,
            in_continuation: false,
            prefix: Vec::new(),
        }
    }

    /// Feeds raw TCP bytes into the framer, emitting complete MySQL packets via `on_packet`.
    ///
    /// At most `max_capture` bytes per packet segment are buffered in RAM; trailing bytes
    /// (such as multi-megabyte resultset rows or BLOB payloads) are skipped in O(1) memory.
    pub fn feed<F>(&mut self, mut chunk: &[u8], max_capture: usize, mut on_packet: F)
    where
        F: FnMut(MysqlPacket<'_>),
    {
        while !chunk.is_empty() {
            if self.header_len < HEADER_LEN {
                let need = HEADER_LEN - self.header_len;
                let take = need.min(chunk.len());
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&chunk[..take]);
                self.header_len += take;
                chunk = &chunk[take..];
                if self.header_len < HEADER_LEN {
                    break;
                }

                let payload_len = usize::from(self.header[0])
                    | (usize::from(self.header[1]) << 8)
                    | (usize::from(self.header[2]) << 16);
                self.current_payload_len = payload_len;
                self.current_seq = self.header[3];
                self.payload_remaining = payload_len;
                self.truncated = false;
                self.prefix.clear();

                if payload_len == 0 {
                    let is_first_segment = !self.in_continuation;
                    self.in_continuation = false;
                    self.header_len = 0;
                    on_packet(MysqlPacket {
                        sequence_id: self.current_seq,
                        payload_len: 0,
                        prefix: &[],
                        is_first_segment,
                        is_final_segment: true,
                        truncated: false,
                    });
                }
                continue;
            }

            let consume = self.payload_remaining.min(chunk.len());
            if self.prefix.len() < max_capture {
                let room = max_capture - self.prefix.len();
                let copy_len = room.min(consume);
                self.prefix.extend_from_slice(&chunk[..copy_len]);
                if consume > copy_len {
                    self.truncated = true;
                }
            } else if consume > 0 {
                self.truncated = true;
            }

            self.payload_remaining -= consume;
            chunk = &chunk[consume..];

            if self.payload_remaining == 0 {
                let is_first_segment = !self.in_continuation;
                let continues = self.current_payload_len == MAX_PACKET_PAYLOAD;
                self.in_continuation = continues;
                on_packet(MysqlPacket {
                    sequence_id: self.current_seq,
                    payload_len: self.current_payload_len,
                    prefix: &self.prefix,
                    is_first_segment,
                    is_final_segment: !continues,
                    truncated: self.truncated,
                });
                self.prefix.clear();
                self.header_len = 0;
            }
        }
    }
}

/// Decodes a MySQL length-encoded integer (`lenenc_int`), returning `(value, bytes_consumed)`.
#[must_use]
pub fn read_lenenc_int(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first {
        0x00..=0xFA => Some((u64::from(first), 1)),
        0xFB | 0xFF => None,
        0xFC => {
            if buf.len() < 3 {
                return None;
            }
            Some((u64::from(u16::from_le_bytes([buf[1], buf[2]])), 3))
        }
        0xFD => {
            if buf.len() < 4 {
                return None;
            }
            let val = u32::from_le_bytes([buf[1], buf[2], buf[3], 0]);
            Some((u64::from(val), 4))
        }
        0xFE => {
            if buf.len() < 9 {
                return None;
            }
            let val = u64::from_le_bytes([
                buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8],
            ]);
            Some((val, 9))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_split_headers_and_skips_oversized_payload_tail() {
        let mut framer = PacketFramer::new();
        let mut raw = Vec::new();
        // Packet 1: payload_len = 200, seq = 7
        raw.extend_from_slice(&[200, 0, 0, 7]);
        raw.extend(std::iter::repeat_n(b'A', 200));

        let mut seen = Vec::new();
        for b in &raw {
            framer.feed(std::slice::from_ref(b), 16, |pkt| {
                seen.push((
                    pkt.sequence_id,
                    pkt.payload_len,
                    pkt.prefix.len(),
                    pkt.is_first_segment,
                    pkt.is_final_segment,
                    pkt.truncated,
                ));
            });
        }

        assert_eq!(seen, vec![(7, 200, 16, true, true, true)]);
    }

    #[test]
    fn decodes_lenenc_ints() {
        assert_eq!(read_lenenc_int(&[0xFA]), Some((250, 1)));
        assert_eq!(read_lenenc_int(&[0xFC, 0x2C, 0x01]), Some((300, 3)));
        assert_eq!(
            read_lenenc_int(&[0xFD, 0x01, 0x02, 0x03]),
            Some((0x03_0201, 4))
        );
        assert_eq!(read_lenenc_int(&[0xFB]), None);
    }
}
