//! Incremental O(1)-memory RESP2/RESP3 client & server wire decoders with key redaction.

use thiserror::Error;

const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_ARG_CAPTURE_BYTES: usize = 256;
const MAX_ERR_CAPTURE_BYTES: usize = 160;
const MAX_NESTED_DEPTH: usize = 128;

/// Errors raised when decoding malformed RESP2/RESP3 streams.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RespError {
    #[error("line exceeds {MAX_LINE_BYTES} bytes limit")]
    LineTooLong,
    #[error("invalid RESP integer header `{0}`")]
    InvalidInteger(String),
    #[error("invalid RESP array header in `{0}`")]
    InvalidArrayHeader(String),
    #[error("unsupported RESP type prefix byte 0x{0:02x}")]
    UnsupportedType(u8),
    #[error("RESP response nesting depth exceeds {MAX_NESTED_DEPTH}")]
    NestingTooDeep,
}

/// Redacted metadata extracted from a single client RESP2/RESP3 or inline command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    pub command: String,
    pub key_redacted: Option<String>,
    pub key_pattern: Option<String>,
    pub request_bytes: u64,
    pub has_ttl: bool,
    pub has_count: bool,
    pub tracks_hit_miss: bool,
    pub enters_pubsub: bool,
}

/// Bounded summary extracted from a single server RESP2/RESP3 reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    pub response_bytes: u64,
    pub is_null: bool,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientState {
    ExpectCommand,
    InArray {
        total_args: usize,
        parsed_args: usize,
        state: CmdCapture,
    },
    ReadingBulkHeader {
        total_args: usize,
        parsed_args: usize,
        state: CmdCapture,
    },
    ReadingBulkBody {
        total_args: usize,
        parsed_args: usize,
        remaining_data: usize,
        need_crlf: usize,
        capture: Vec<u8>,
        keep_bytes: bool,
        state: CmdCapture,
    },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct CmdCapture {
    tokens: Vec<String>,
    total_arg_bytes: u64,
}

/// Incremental O(1)-memory RESP2/RESP3 client command decoder.
#[derive(Debug, Default)]
pub struct RespClientDecoder {
    buf: Vec<u8>,
    offset: usize,
    state: Option<ClientState>,
}

impl RespClientDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            offset: 0,
            state: Some(ClientState::ExpectCommand),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
    }

    pub fn next_command(&mut self) -> Result<Option<ParsedCommand>, RespError> {
        loop {
            let current = self.state.take().unwrap_or(ClientState::ExpectCommand);
            match current {
                ClientState::ExpectCommand => {
                    let avail = &self.buf[self.offset..];
                    if avail.is_empty() {
                        self.state = Some(ClientState::ExpectCommand);
                        return Ok(None);
                    }
                    if avail[0] == b'*' {
                        let Some(line) = self.read_line_crlf()? else {
                            self.state = Some(ClientState::ExpectCommand);
                            return Ok(None);
                        };
                        let count_str = std::str::from_utf8(&line[1..])
                            .map_err(|_| RespError::InvalidInteger("<non-utf8>".to_owned()))?;
                        let count = count_str
                            .trim()
                            .parse::<i64>()
                            .map_err(|_| RespError::InvalidInteger(count_str.to_owned()))?;
                        if count <= 0 {
                            self.state = Some(ClientState::ExpectCommand);
                            continue;
                        }
                        let total_args = usize::try_from(count)
                            .map_err(|_| RespError::InvalidInteger(count_str.to_owned()))?;
                        self.state = Some(ClientState::ReadingBulkHeader {
                            total_args,
                            parsed_args: 0,
                            state: CmdCapture::default(),
                        });
                    } else {
                        let Some(line) = self.read_line_crlf()? else {
                            self.state = Some(ClientState::ExpectCommand);
                            return Ok(None);
                        };
                        let text = String::from_utf8_lossy(&line);
                        let tokens: Vec<String> =
                            text.split_whitespace().map(ToOwned::to_owned).collect();
                        if tokens.is_empty() {
                            self.state = Some(ClientState::ExpectCommand);
                            continue;
                        }
                        let req_bytes = u64::try_from(line.len()).unwrap_or(u64::MAX);
                        self.state = Some(ClientState::ExpectCommand);
                        return Ok(Some(build_parsed_command(&tokens, req_bytes)));
                    }
                }
                ClientState::InArray {
                    total_args,
                    parsed_args,
                    state,
                } => {
                    if parsed_args >= total_args {
                        self.state = Some(ClientState::ExpectCommand);
                        return Ok(Some(build_parsed_command(
                            &state.tokens,
                            state.total_arg_bytes,
                        )));
                    }
                    self.state = Some(ClientState::ReadingBulkHeader {
                        total_args,
                        parsed_args,
                        state,
                    });
                }
                ClientState::ReadingBulkHeader {
                    total_args,
                    parsed_args,
                    mut state,
                } => {
                    let Some(line) = self.read_line_crlf()? else {
                        self.state = Some(ClientState::ReadingBulkHeader {
                            total_args,
                            parsed_args,
                            state,
                        });
                        return Ok(None);
                    };
                    if line.first().copied() != Some(b'$') {
                        return Err(RespError::InvalidArrayHeader(
                            String::from_utf8_lossy(&line).into_owned(),
                        ));
                    }
                    let len_str = std::str::from_utf8(&line[1..])
                        .map_err(|_| RespError::InvalidInteger("<non-utf8>".to_owned()))?;
                    let len = len_str
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                    if len < 0 {
                        state.tokens.push(String::new());
                        self.state = Some(ClientState::InArray {
                            total_args,
                            parsed_args: parsed_args + 1,
                            state,
                        });
                        continue;
                    }
                    let data_len = usize::try_from(len)
                        .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                    state.total_arg_bytes = state
                        .total_arg_bytes
                        .saturating_add(u64::try_from(data_len).unwrap_or(u64::MAX));
                    // Never buffer SET/HSET/AUTH value payloads in memory.
                    let keep_bytes = should_capture_arg(&state.tokens, parsed_args);
                    self.state = Some(ClientState::ReadingBulkBody {
                        total_args,
                        parsed_args,
                        remaining_data: data_len,
                        need_crlf: 2,
                        capture: Vec::with_capacity(if keep_bytes {
                            data_len.min(MAX_ARG_CAPTURE_BYTES)
                        } else {
                            0
                        }),
                        keep_bytes,
                        state,
                    });
                }
                ClientState::ReadingBulkBody {
                    total_args,
                    parsed_args,
                    mut remaining_data,
                    mut need_crlf,
                    mut capture,
                    keep_bytes,
                    mut state,
                } => {
                    let avail = &self.buf[self.offset..];
                    if remaining_data > 0 {
                        let take = avail.len().min(remaining_data);
                        if take == 0 {
                            self.state = Some(ClientState::ReadingBulkBody {
                                total_args,
                                parsed_args,
                                remaining_data,
                                need_crlf,
                                capture,
                                keep_bytes,
                                state,
                            });
                            return Ok(None);
                        }
                        if keep_bytes && capture.len() < MAX_ARG_CAPTURE_BYTES {
                            let cap_rem = MAX_ARG_CAPTURE_BYTES - capture.len();
                            capture.extend_from_slice(&avail[..take.min(cap_rem)]);
                        }
                        self.advance(take);
                        remaining_data -= take;
                    }
                    if remaining_data == 0 && need_crlf > 0 {
                        let avail_crlf = &self.buf[self.offset..];
                        let take = avail_crlf.len().min(need_crlf);
                        if take == 0 {
                            self.state = Some(ClientState::ReadingBulkBody {
                                total_args,
                                parsed_args,
                                remaining_data,
                                need_crlf,
                                capture,
                                keep_bytes,
                                state,
                            });
                            return Ok(None);
                        }
                        self.advance(take);
                        need_crlf -= take;
                    }
                    if remaining_data > 0 || need_crlf > 0 {
                        self.state = Some(ClientState::ReadingBulkBody {
                            total_args,
                            parsed_args,
                            remaining_data,
                            need_crlf,
                            capture,
                            keep_bytes,
                            state,
                        });
                        return Ok(None);
                    }

                    let token = if keep_bytes {
                        String::from_utf8_lossy(&capture).into_owned()
                    } else {
                        String::new()
                    };
                    state.tokens.push(token);
                    self.state = Some(ClientState::InArray {
                        total_args,
                        parsed_args: parsed_args + 1,
                        state,
                    });
                }
            }
        }
    }

    fn read_line_crlf(&mut self) -> Result<Option<Vec<u8>>, RespError> {
        let avail = &self.buf[self.offset..];
        let Some(pos) = avail.windows(2).position(|w| w == b"\r\n") else {
            if avail.len() > MAX_LINE_BYTES {
                return Err(RespError::LineTooLong);
            }
            return Ok(None);
        };
        let line = avail[..pos].to_vec();
        self.advance(pos + 2);
        Ok(Some(line))
    }

    fn advance(&mut self, n: usize) {
        self.offset += n;
        if self.offset >= self.buf.len() {
            self.buf.clear();
            self.offset = 0;
        } else if self.offset >= 4096 {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }
    }
}

fn should_capture_arg(tokens: &[String], parsed_args: usize) -> bool {
    if parsed_args == 0 {
        return true;
    }
    let cmd = tokens
        .first()
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    if matches!(cmd.as_str(), "AUTH" | "ACL" | "HELLO") {
        return false;
    }
    if parsed_args == 1 {
        return true;
    }
    matches!(cmd.as_str(), "SET" | "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN")
}

fn build_parsed_command(tokens: &[String], request_bytes: u64) -> ParsedCommand {
    let command = tokens
        .first()
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    let sensitive_cmd = matches!(
        command.as_str(),
        "AUTH"
            | "HELLO"
            | "ACL"
            | "PING"
            | "FLUSHALL"
            | "FLUSHDB"
            | "QUIT"
            | "MULTI"
            | "EXEC"
            | "DISCARD"
    );

    let raw_key = if sensitive_cmd {
        None
    } else {
        tokens.get(1).filter(|k| !k.is_empty()).map(String::as_str)
    };
    let key_redacted = raw_key.map(redact_redis_key);
    let key_pattern = key_redacted.as_deref().map(normalize_redis_key_pattern);

    let has_ttl = matches!(
        command.as_str(),
        "SETEX" | "PSETEX" | "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT"
    ) || (command == "SET"
        && tokens.iter().skip(2).any(|arg| {
            matches!(
                arg.to_ascii_uppercase().as_str(),
                "EX" | "PX" | "EXAT" | "PXAT" | "KEEPTTL"
            )
        }));

    let has_count = matches!(command.as_str(), "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN")
        && tokens
            .iter()
            .skip(2)
            .any(|arg| arg.eq_ignore_ascii_case("COUNT"));

    let tracks_hit_miss = matches!(
        command.as_str(),
        "GET" | "HGET" | "MGET" | "GETDEL" | "GETEX"
    );

    let enters_pubsub = matches!(
        command.as_str(),
        "SUBSCRIBE" | "PSUBSCRIBE" | "SSUBSCRIBE" | "MONITOR"
    );

    ParsedCommand {
        command,
        key_redacted,
        key_pattern,
        request_bytes,
        has_ttl,
        has_count,
        tracks_hit_miss,
        enters_pubsub,
    }
}

/// Redacts credentials, JWTs, API tokens, emails, and high-entropy secrets embedded in Redis keys.
#[must_use]
pub fn redact_redis_key(key: &str) -> String {
    let segs: Vec<String> = key
        .split(':')
        .map(|seg| {
            if seg.starts_with("eyJ")
                || seg.starts_with("sk_live_")
                || seg.starts_with("sk_test_")
                || seg.starts_with("ghp_")
                || seg.starts_with("gho_")
                || seg.starts_with("AKIA")
                || seg.starts_with("xoxb-")
                || seg.contains('@')
                || (seg.len() >= 32 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                "[REDACTED]".to_owned()
            } else {
                seg.to_owned()
            }
        })
        .collect();
    segs.join(":")
}

/// Normalizes numeric/UUID/hex segments in a redacted Redis key into `:id` for N+1 grouping.
#[must_use]
pub fn normalize_redis_key_pattern(key: &str) -> String {
    if key == "*" {
        return "*".to_owned();
    }
    key.split(':')
        .map(|seg| {
            if seg == "[REDACTED]" {
                "[REDACTED]"
            } else if is_id_segment(seg) {
                ":id"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join(":")
}

fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID (8-4-4-4-12) or >=8 hex chars.
    if seg.len() == 36
        && seg.as_bytes()[8] == b'-'
        && seg.as_bytes()[13] == b'-'
        && seg.as_bytes()[18] == b'-'
        && seg.as_bytes()[23] == b'-'
        && seg.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
    {
        return true;
    }
    seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit())
}

fn advance_buffer(buf: &mut Vec<u8>, offset: &mut usize, n: usize) {
    *offset += n;
    if *offset >= buf.len() {
        buf.clear();
        *offset = 0;
    } else if *offset >= 4096 {
        buf.drain(..*offset);
        *offset = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerReadMode {
    FrameHeader,
    BulkBody {
        remaining_data: usize,
        need_crlf: usize,
        capture_err: bool,
        captured: Vec<u8>,
    },
}

/// Incremental O(1)-memory RESP2/RESP3 server reply decoder.
#[derive(Debug)]
pub struct RespServerDecoder {
    buf: Vec<u8>,
    offset: usize,
    mode: ServerReadMode,
    stack: Vec<usize>,
    root_active: bool,
    response_bytes: u64,
    is_null: bool,
    error_message: Option<String>,
}

impl Default for RespServerDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RespServerDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            offset: 0,
            mode: ServerReadMode::FrameHeader,
            stack: Vec::new(),
            root_active: false,
            response_bytes: 0,
            is_null: false,
            error_message: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() {
            self.buf.extend_from_slice(chunk);
        }
    }

    pub fn next_response(&mut self) -> Result<Option<ParsedResponse>, RespError> {
        loop {
            let mut finished_root = false;
            match &mut self.mode {
                ServerReadMode::BulkBody {
                    remaining_data,
                    need_crlf,
                    capture_err,
                    captured,
                } => {
                    let avail = &self.buf[self.offset..];
                    if *remaining_data > 0 {
                        let take = avail.len().min(*remaining_data);
                        if take == 0 {
                            return Ok(None);
                        }
                        if *capture_err && captured.len() < MAX_ERR_CAPTURE_BYTES {
                            let rem = MAX_ERR_CAPTURE_BYTES - captured.len();
                            captured.extend_from_slice(&avail[..take.min(rem)]);
                        }
                        *remaining_data -= take;
                        advance_buffer(&mut self.buf, &mut self.offset, take);
                    }
                    if *remaining_data == 0 && *need_crlf > 0 {
                        let avail_c = &self.buf[self.offset..];
                        let take = avail_c.len().min(*need_crlf);
                        if take == 0 {
                            return Ok(None);
                        }
                        *need_crlf -= take;
                        advance_buffer(&mut self.buf, &mut self.offset, take);
                    }
                    if *remaining_data == 0 && *need_crlf == 0 {
                        if *capture_err && self.error_message.is_none() {
                            let msg = String::from_utf8_lossy(captured).trim().to_owned();
                            if !msg.is_empty() {
                                self.error_message = Some(msg);
                            }
                        }
                        self.mode = ServerReadMode::FrameHeader;
                        finished_root = true;
                    }
                }
                ServerReadMode::FrameHeader => {
                    let Some(line) = self.read_line_crlf()? else {
                        return Ok(None);
                    };
                    if line.is_empty() {
                        continue;
                    }
                    if !self.root_active {
                        self.root_active = true;
                        self.response_bytes = 0;
                        self.is_null = false;
                        self.error_message = None;
                    }
                    let prefix = line[0];
                    let body = &line[1..];
                    match prefix {
                        b'+' | b':' | b'#' | b',' | b'(' => {
                            self.response_bytes = self
                                .response_bytes
                                .saturating_add(u64::try_from(body.len()).unwrap_or(u64::MAX));
                            if let Some(done) = self.finish_item() {
                                return Ok(Some(done));
                            }
                        }
                        b'-' => {
                            self.response_bytes = self
                                .response_bytes
                                .saturating_add(u64::try_from(body.len()).unwrap_or(u64::MAX));
                            if self.error_message.is_none() {
                                let truncated = &body[..body.len().min(MAX_ERR_CAPTURE_BYTES)];
                                self.error_message =
                                    Some(String::from_utf8_lossy(truncated).trim().to_owned());
                            }
                            if let Some(done) = self.finish_item() {
                                return Ok(Some(done));
                            }
                        }
                        b'_' => {
                            if self.stack.is_empty() {
                                self.is_null = true;
                            }
                            if let Some(done) = self.finish_item() {
                                return Ok(Some(done));
                            }
                        }
                        b'$' | b'!' | b'=' => {
                            let len_str = std::str::from_utf8(body)
                                .map_err(|_| RespError::InvalidInteger("<non-utf8>".to_owned()))?;
                            let len = len_str
                                .trim()
                                .parse::<i64>()
                                .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                            if len < 0 {
                                if self.stack.is_empty() {
                                    self.is_null = true;
                                }
                                if let Some(done) = self.finish_item() {
                                    return Ok(Some(done));
                                }
                            } else {
                                let data_len = usize::try_from(len)
                                    .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                                self.response_bytes = self
                                    .response_bytes
                                    .saturating_add(u64::try_from(data_len).unwrap_or(u64::MAX));
                                self.mode = ServerReadMode::BulkBody {
                                    remaining_data: data_len,
                                    need_crlf: 2,
                                    capture_err: prefix == b'!',
                                    captured: Vec::new(),
                                };
                            }
                        }
                        b'*' | b'~' | b'>' | b'%' | b'|' => {
                            let len_str = std::str::from_utf8(body)
                                .map_err(|_| RespError::InvalidInteger("<non-utf8>".to_owned()))?;
                            let count = len_str
                                .trim()
                                .parse::<i64>()
                                .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                            if count <= 0 {
                                if count < 0 && self.stack.is_empty() {
                                    self.is_null = true;
                                }
                                if let Some(done) = self.finish_item() {
                                    return Ok(Some(done));
                                }
                            } else {
                                if self.stack.len() >= MAX_NESTED_DEPTH {
                                    return Err(RespError::NestingTooDeep);
                                }
                                let n = usize::try_from(count)
                                    .map_err(|_| RespError::InvalidInteger(len_str.to_owned()))?;
                                let items = match prefix {
                                    b'%' => n.saturating_mul(2),
                                    b'|' => n.saturating_mul(2).saturating_add(1),
                                    _ => n,
                                };
                                self.stack.push(items);
                            }
                        }
                        other => return Err(RespError::UnsupportedType(other)),
                    }
                }
            }
            if finished_root && let Some(done) = self.finish_item() {
                return Ok(Some(done));
            }
        }
    }

    fn finish_item(&mut self) -> Option<ParsedResponse> {
        while let Some(top) = self.stack.last_mut() {
            if *top > 1 {
                *top -= 1;
                return None;
            }
            self.stack.pop();
        }
        self.root_active = false;
        Some(ParsedResponse {
            response_bytes: self.response_bytes,
            is_null: self.is_null,
            error_message: self.error_message.take(),
        })
    }

    fn read_line_crlf(&mut self) -> Result<Option<Vec<u8>>, RespError> {
        let avail = &self.buf[self.offset..];
        let Some(pos) = avail.windows(2).position(|w| w == b"\r\n") else {
            if avail.len() > MAX_LINE_BYTES {
                return Err(RespError::LineTooLong);
            }
            return Ok(None);
        };
        let line = avail[..pos].to_vec();
        self.advance(pos + 2);
        Ok(Some(line))
    }

    fn advance(&mut self, n: usize) {
        self.offset += n;
        if self.offset >= self.buf.len() {
            self.buf.clear();
            self.offset = 0;
        } else if self.offset >= 4096 {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }
    }
}
