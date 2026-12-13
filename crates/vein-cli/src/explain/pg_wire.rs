//! Minimal read-only PostgreSQL v3 wire client for `EXPLAIN (FORMAT JSON)`.

use super::{ExplainExecError, ExplainResponse};
use serde_json::Value;
use std::fmt;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vein_core::explain::parse_explain_json;

const PG_EXPLAIN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PG_FRAME_LEN: usize = 16 * 1024 * 1024;
const PG_PROTOCOL_V3: i32 = 196_608;

struct PgTarget {
    host: String,
    port: u16,
    user: String,
    password: Option<String>,
    database: String,
}

impl fmt::Debug for PgTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("database", &self.database)
            .finish()
    }
}

impl PgTarget {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("postgres://")
            .or_else(|| trimmed.strip_prefix("postgresql://"))
            .ok_or_else(|| {
                "upstream.postgres must use postgres:// or postgresql:// scheme".to_owned()
            })?;

        let without_frag = rest.split_once('#').map_or(rest, |(b, _)| b);
        let without_query = without_frag
            .split_once('?')
            .map_or(without_frag, |(b, _)| b);
        let (authority, path) = match without_query.find('/') {
            Some(idx) => (&without_query[..idx], &without_query[idx + 1..]),
            None => (without_query, ""),
        };

        let (user, password, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => match userinfo.split_once(':') {
                Some((u, p)) => (
                    if u.is_empty() { "postgres" } else { u }.to_owned(),
                    Some(p.to_owned()),
                    hp,
                ),
                None => (
                    if userinfo.is_empty() {
                        "postgres"
                    } else {
                        userinfo
                    }
                    .to_owned(),
                    None,
                    hp,
                ),
            },
            None => ("postgres".to_owned(), None, authority),
        };

        let (host, port) = parse_host_port(hostport)?;
        let database = if path.trim().is_empty() {
            user.clone()
        } else {
            path.trim().to_owned()
        };

        Ok(Self {
            host,
            port,
            user,
            password,
            database,
        })
    }
}

fn parse_host_port(hostport: &str) -> Result<(String, u16), String> {
    let trimmed = hostport.trim();
    if trimmed.is_empty() {
        return Err("upstream.postgres URL is missing a host".to_owned());
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((host, after_close)) = after_open.split_once(']') else {
            return Err("invalid IPv6 host in upstream.postgres".to_owned());
        };
        if host.is_empty() {
            return Err("upstream.postgres URL is missing a host".to_owned());
        }
        let port = if let Some(port_str) = after_close.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| "invalid port in upstream.postgres".to_owned())?
        } else if after_close.is_empty() {
            5432
        } else {
            return Err("invalid host/port in upstream.postgres".to_owned());
        };
        return Ok((host.to_owned(), port));
    }

    match trimmed.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            if host.is_empty() {
                return Err("upstream.postgres URL is missing a host".to_owned());
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port in upstream.postgres".to_owned())?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((trimmed.to_owned(), 5432)),
    }
}

pub(super) async fn run_postgres_explain(
    pg_url: &str,
    validated_sql: &str,
) -> Result<ExplainResponse, ExplainExecError> {
    let target = PgTarget::parse(pg_url).map_err(ExplainExecError::Unavailable)?;

    let mut stream = tokio::time::timeout(
        PG_EXPLAIN_TIMEOUT,
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| {
        ExplainExecError::Unavailable(format!(
            "timed out connecting to upstream PostgreSQL at {}:{}",
            target.host, target.port
        ))
    })?
    .map_err(|err| {
        ExplainExecError::Unavailable(format!(
            "failed to connect to upstream PostgreSQL at {}:{}: {err}",
            target.host, target.port
        ))
    })?;

    send_startup(&mut stream, &target).await?;
    complete_startup(&mut stream, &target).await?;

    let explain_sql = format!("EXPLAIN (FORMAT JSON) {validated_sql}");
    send_simple_query(&mut stream, &explain_sql).await?;
    let raw_plan_text = read_explain_result(&mut stream).await?;

    let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
    let _ = stream.flush().await;

    let summary = parse_explain_json(&raw_plan_text).map_err(ExplainExecError::QueryError)?;
    let raw_plan: Value = serde_json::from_str(&raw_plan_text)
        .map_err(|err| ExplainExecError::QueryError(format!("invalid EXPLAIN JSON: {err}")))?;

    Ok(ExplainResponse {
        sql: validated_sql.to_owned(),
        total_cost: summary.total_cost,
        seq_scans: summary.seq_scans,
        has_seq_scan_warning: summary.has_seq_scan_warning,
        recommendation: summary.recommendation,
        raw_plan,
    })
}

async fn send_startup(stream: &mut TcpStream, target: &PgTarget) -> Result<(), ExplainExecError> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
    push_kv(&mut body, "user", &target.user);
    push_kv(&mut body, "database", &target.database);
    push_kv(&mut body, "default_transaction_read_only", "on");
    body.push(0);

    let total_len = i32::try_from(body.len() + 4)
        .map_err(|_| ExplainExecError::Unavailable("startup message too large".to_owned()))?;
    let mut packet = Vec::with_capacity(body.len() + 4);
    packet.extend_from_slice(&total_len.to_be_bytes());
    packet.extend_from_slice(&body);

    write_with_timeout(stream, &packet).await
}

async fn complete_startup(
    stream: &mut TcpStream,
    target: &PgTarget,
) -> Result<(), ExplainExecError> {
    loop {
        let (tag, payload) = read_backend_frame(stream).await?;
        match tag {
            b'R' => {
                if payload.len() < 4 {
                    return Err(ExplainExecError::Unavailable(
                        "malformed PostgreSQL auth response".to_owned(),
                    ));
                }
                let code = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match code {
                    0 => {}
                    3 => {
                        let Some(pw) = target.password.as_deref() else {
                            return Err(ExplainExecError::Unavailable(
                                "upstream PostgreSQL requires password authentication".to_owned(),
                            ));
                        };
                        send_cleartext_password(stream, pw).await?;
                    }
                    other => {
                        return Err(ExplainExecError::Unavailable(format!(
                            "upstream PostgreSQL requires unsupported authentication method (code {other}) or TLS"
                        )));
                    }
                }
            }
            b'E' => {
                let msg = parse_pg_error_message(&payload);
                return Err(ExplainExecError::Unavailable(format!(
                    "upstream PostgreSQL startup failed: {msg}"
                )));
            }
            b'Z' => return Ok(()),
            _ => {}
        }
    }
}

async fn send_cleartext_password(
    stream: &mut TcpStream,
    password: &str,
) -> Result<(), ExplainExecError> {
    let pw_bytes = password.as_bytes();
    let len = i32::try_from(4 + pw_bytes.len() + 1)
        .map_err(|_| ExplainExecError::Unavailable("password message too large".to_owned()))?;
    let mut frame = Vec::with_capacity(5 + pw_bytes.len() + 1);
    frame.push(b'p');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(pw_bytes);
    frame.push(0);
    write_with_timeout(stream, &frame).await
}

async fn send_simple_query(stream: &mut TcpStream, sql: &str) -> Result<(), ExplainExecError> {
    let bytes = sql.as_bytes();
    let len = i32::try_from(4 + bytes.len() + 1).map_err(|_| {
        ExplainExecError::QueryError("SQL query too large for wire frame".to_owned())
    })?;
    let mut frame = Vec::with_capacity(5 + bytes.len() + 1);
    frame.push(b'Q');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(bytes);
    frame.push(0);
    write_with_timeout(stream, &frame).await
}

async fn read_explain_result(stream: &mut TcpStream) -> Result<String, ExplainExecError> {
    let mut plan_text = String::new();
    let mut query_error: Option<String> = None;

    loop {
        let (tag, payload) = read_backend_frame(stream).await?;
        match tag {
            b'D' => {
                if let Some(cell) = extract_first_datarow_cell(&payload) {
                    plan_text.push_str(&cell);
                }
            }
            b'E' => {
                query_error = Some(parse_pg_error_message(&payload));
            }
            b'Z' => break,
            _ => {}
        }
    }

    if let Some(err) = query_error {
        return Err(ExplainExecError::QueryError(err));
    }
    if plan_text.is_empty() {
        return Err(ExplainExecError::Unavailable(
            "upstream PostgreSQL returned no EXPLAIN rows".to_owned(),
        ));
    }
    Ok(plan_text)
}

async fn write_with_timeout(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), ExplainExecError> {
    tokio::time::timeout(PG_EXPLAIN_TIMEOUT, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        ExplainExecError::Unavailable("timed out writing to upstream PostgreSQL".to_owned())
    })?
    .map_err(|err| {
        ExplainExecError::Unavailable(format!("upstream PostgreSQL write failed: {err}"))
    })
}

async fn read_backend_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), ExplainExecError> {
    let mut header = [0_u8; 5];
    tokio::time::timeout(PG_EXPLAIN_TIMEOUT, stream.read_exact(&mut header))
        .await
        .map_err(|_| {
            ExplainExecError::Unavailable("timed out reading from upstream PostgreSQL".to_owned())
        })?
        .map_err(|err| {
            ExplainExecError::Unavailable(format!("upstream PostgreSQL connection closed: {err}"))
        })?;

    let tag = header[0];
    let raw_len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let total_len = usize::try_from(raw_len)
        .ok()
        .filter(|&n| (4..=MAX_PG_FRAME_LEN).contains(&n))
        .ok_or_else(|| {
            ExplainExecError::Unavailable(format!("invalid PostgreSQL wire frame length {raw_len}"))
        })?;

    let payload_len = total_len - 4;
    let mut payload = vec![0_u8; payload_len];
    if payload_len > 0 {
        tokio::time::timeout(PG_EXPLAIN_TIMEOUT, stream.read_exact(&mut payload))
            .await
            .map_err(|_| {
                ExplainExecError::Unavailable("timed out reading PostgreSQL payload".to_owned())
            })?
            .map_err(|err| {
                ExplainExecError::Unavailable(format!("upstream PostgreSQL read failed: {err}"))
            })?;
    }
    Ok((tag, payload))
}

fn extract_first_datarow_cell(payload: &[u8]) -> Option<String> {
    if payload.len() < 6 {
        return None;
    }
    let col_count = i16::from_be_bytes([payload[0], payload[1]]);
    if col_count < 1 {
        return None;
    }
    let col_len = i32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let len_usize = usize::try_from(col_len).ok()?;
    let bytes = payload.get(6..6 + len_usize)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn parse_pg_error_message(payload: &[u8]) -> String {
    let mut idx = 0;
    let mut code: Option<String> = None;
    let mut message: Option<String> = None;

    while idx < payload.len() {
        let field_type = payload[idx];
        idx += 1;
        if field_type == 0 {
            break;
        }
        let Some(rel_nul) = payload[idx..].iter().position(|&b| b == 0) else {
            break;
        };
        let value = String::from_utf8_lossy(&payload[idx..idx + rel_nul]).into_owned();
        idx += rel_nul + 1;
        match field_type {
            b'C' => code = Some(value),
            b'M' => message = Some(value),
            _ => {}
        }
    }

    let msg = message.unwrap_or_else(|| "PostgreSQL error".to_owned());
    match code {
        Some(c) if !c.is_empty() => format!("[{c}] {msg}"),
        _ => msg,
    }
}

fn push_kv(buf: &mut Vec<u8>, key: &str, val: &str) {
    buf.extend_from_slice(key.as_bytes());
    buf.push(0);
    buf.extend_from_slice(val.as_bytes());
    buf.push(0);
}
