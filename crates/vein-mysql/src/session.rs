//! Pure MySQL/MariaDB session state machine over TCP byte streams.
//!
//! Tracks protocol handshake (`CLIENT_DEPRECATE_EOF` and TLS `SSLRequest` detection),
//! `COM_QUERY`, `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` / `COM_STMT_CLOSE`, O(1) memory
//! streaming resultset row counting, transaction state transitions, and strict Redact-on-Write
//! query analysis without keeping passwords, SQL literals, or cell payloads.

use crate::handshake::{
    CLIENT_DEPRECATE_EOF, SERVER_MORE_RESULTS_EXISTS, SERVER_STATUS_IN_TRANS,
    parse_client_handshake_capabilities, parse_eof_packet, parse_err_packet, parse_ok_packet,
    parse_server_greeting_capabilities,
};
use crate::packet::{
    MAX_PACKET_PAYLOAD, MAX_SERVER_PREFIX_BYTES, MAX_SQL_INSPECT_BYTES, PacketFramer,
    read_lenenc_int,
};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use vein_core::event::{
    Attribution, ConnectionStateEvent, EventSink, IngestMeta, QueryEvent, TxState,
};
use vein_core::sql::{
    SqlAnalysis, SqlAnalyzer, SqlCommenter, SqlDialect, SqlFacts, StatementKind,
    compute_params_hmac, extract_insert_literals,
};

const MAX_PREPARED_STATEMENTS: usize = 4_096;

const COM_QUIT: u8 = 0x01;
const COM_INIT_DB: u8 = 0x02;
const COM_QUERY: u8 = 0x03;
const COM_STATISTICS: u8 = 0x09;
const COM_PING: u8 = 0x0E;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_RESET_CONNECTION: u8 = 0x1F;

static PROCESS_HMAC_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut bytes = [0_u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
});

/// Events emitted by [`MysqlSession`] during a client/server exchange.
#[derive(Debug, Default)]
pub struct SessionEvents {
    pub queries: Vec<QueryEvent>,
    pub connection_states: Vec<ConnectionStateEvent>,
}

impl SessionEvents {
    /// Forwards all collected telemetry events into `sink`.
    pub async fn emit_to(self, sink: &dyn EventSink) {
        for state in self.connection_states {
            let _ = sink.record_connection_state(state).await;
        }
        for query in self.queries {
            let _ = sink.record_query(query).await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    AwaitingGreeting,
    AwaitingClientHandshake,
    AwaitingAuthOk,
    Command,
    OpaquePassthrough,
}

#[derive(Debug, Clone)]
struct PreparedStmtMeta {
    sql_normalized: String,
    sql_fingerprint: String,
    facts: Option<SqlFacts>,
    parse_failed: bool,
    commenter: SqlCommenter,
    param_count: usize,
}

#[derive(Debug, Clone)]
struct QueryMeta {
    sql_normalized: String,
    sql_fingerprint: String,
    facts: Option<SqlFacts>,
    parse_failed: bool,
    commenter: SqlCommenter,
    param_count: usize,
    params_redacted: Vec<String>,
    params_hmac: Option<String>,
    start_ts_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryRespStage {
    Initial,
    ReadingColumns { remaining: u64 },
    AwaitingColumnEof,
    ReadingRows,
    LocalInfilePassthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrepareRespStage {
    AwaitingHeader,
    ReadingParams {
        remaining: u16,
        num_columns: u16,
        expect_eof: bool,
    },
    AwaitingParamsEof {
        num_columns: u16,
    },
    ReadingColumns {
        remaining: u16,
        expect_eof: bool,
    },
    AwaitingColumnsEof,
}

#[derive(Debug)]
enum InFlightCommand {
    Query {
        meta: QueryMeta,
        stage: QueryRespStage,
        rows_count: u64,
        accumulated_affected: u64,
    },
    StmtPrepare {
        meta: PreparedStmtMeta,
        stage: PrepareRespStage,
    },
    IgnoredSinglePacket,
}

/// Stateful bidirectional MySQL/MariaDB wire parser emitting sanitized Vein telemetry.
pub struct MysqlSession {
    connection_id: String,
    capture_id: Option<String>,
    analyzer: Arc<SqlAnalyzer>,
    hmac_key: [u8; 32],
    phase: HandshakePhase,
    server_caps: u32,
    deprecate_eof: bool,
    tx_state: TxState,
    client_framer: PacketFramer,
    server_framer: PacketFramer,
    sql_assembly: Vec<u8>,
    assembling_cmd: Option<u8>,
    prepared_stmts: HashMap<u32, PreparedStmtMeta>,
    in_flight: Option<InFlightCommand>,
    seq: u64,
}

impl MysqlSession {
    /// Creates a new MySQL session parser bound to `connection_id`.
    #[must_use]
    pub fn new(
        connection_id: impl Into<String>,
        capture_id: Option<String>,
        analyzer: Arc<SqlAnalyzer>,
    ) -> Self {
        Self {
            connection_id: connection_id.into(),
            capture_id,
            analyzer,
            hmac_key: *PROCESS_HMAC_KEY,
            phase: HandshakePhase::AwaitingGreeting,
            server_caps: 0,
            deprecate_eof: false,
            tx_state: TxState::Idle,
            client_framer: PacketFramer::new(),
            server_framer: PacketFramer::new(),
            sql_assembly: Vec::new(),
            assembling_cmd: None,
            prepared_stmts: HashMap::new(),
            in_flight: None,
            seq: 0,
        }
    }

    /// Returns true once TLS `SSLRequest` switched the connection into opaque passthrough.
    #[must_use]
    pub const fn is_passthrough(&self) -> bool {
        matches!(self.phase, HandshakePhase::OpaquePassthrough)
    }

    /// Returns the number of active cached prepared statements on this connection.
    #[must_use]
    pub fn prepared_statement_count(&self) -> usize {
        self.prepared_stmts.len()
    }

    /// Consumes client -> server wire bytes at `ts_ms`.
    pub fn on_client_bytes(&mut self, bytes: &[u8], ts_ms: i64) -> SessionEvents {
        let mut events = SessionEvents::default();
        if self.phase == HandshakePhase::OpaquePassthrough {
            return events;
        }

        let mut packets: Vec<(usize, Vec<u8>, bool, bool)> = Vec::new();
        self.client_framer
            .feed(bytes, MAX_SQL_INSPECT_BYTES, |pkt| {
                packets.push((
                    pkt.payload_len,
                    pkt.prefix.to_vec(),
                    pkt.is_first_segment,
                    pkt.is_final_segment,
                ));
            });

        for (payload_len, prefix, is_first, is_final) in packets {
            self.handle_client_packet(payload_len, &prefix, is_first, is_final, ts_ms, &mut events);
            if self.phase == HandshakePhase::OpaquePassthrough {
                self.sql_assembly.clear();
                self.assembling_cmd = None;
                break;
            }
        }
        events
    }

    /// Consumes server -> client wire bytes at `ts_ms`.
    pub fn on_server_bytes(&mut self, bytes: &[u8], ts_ms: i64) -> SessionEvents {
        let mut events = SessionEvents::default();
        if self.phase == HandshakePhase::OpaquePassthrough {
            return events;
        }

        let mut packets: Vec<(u8, usize, Vec<u8>, bool, bool)> = Vec::new();
        self.server_framer
            .feed(bytes, MAX_SERVER_PREFIX_BYTES, |pkt| {
                packets.push((
                    pkt.sequence_id,
                    pkt.payload_len,
                    pkt.prefix.to_vec(),
                    pkt.is_first_segment,
                    pkt.is_final_segment,
                ));
            });

        for (seq_id, payload_len, prefix, is_first, is_final) in packets {
            self.handle_server_packet(
                seq_id,
                payload_len,
                &prefix,
                is_first,
                is_final,
                ts_ms,
                &mut events,
            );
        }
        events
    }

    /// Drops transient connection maps on TCP close.
    pub fn on_close(&mut self) {
        self.sql_assembly.clear();
        self.assembling_cmd = None;
        self.prepared_stmts.clear();
        self.in_flight = None;
    }

    fn handle_client_packet(
        &mut self,
        payload_len: usize,
        prefix: &[u8],
        is_first: bool,
        is_final: bool,
        ts_ms: i64,
        _events: &mut SessionEvents,
    ) {
        match self.phase {
            HandshakePhase::OpaquePassthrough => {}
            HandshakePhase::AwaitingGreeting => {
                // Unexpected client bytes prior to greeting; wait until handshake completes.
            }
            HandshakePhase::AwaitingClientHandshake => {
                if !is_first {
                    return;
                }
                if let Some((client_caps, is_ssl_request)) =
                    parse_client_handshake_capabilities(prefix, payload_len)
                {
                    if is_ssl_request {
                        self.phase = HandshakePhase::OpaquePassthrough;
                        return;
                    }
                    self.deprecate_eof = (self.server_caps & CLIENT_DEPRECATE_EOF) != 0
                        && (client_caps & CLIENT_DEPRECATE_EOF) != 0;
                }
                if is_final {
                    self.phase = HandshakePhase::AwaitingAuthOk;
                }
            }
            HandshakePhase::AwaitingAuthOk => {
                // Multi-round auth switch / caching_sha2_password client packets are ignored.
            }
            HandshakePhase::Command => {
                self.handle_command_packet(payload_len, prefix, is_first, is_final, ts_ms);
            }
        }
    }

    fn handle_command_packet(
        &mut self,
        _payload_len: usize,
        prefix: &[u8],
        is_first: bool,
        is_final: bool,
        ts_ms: i64,
    ) {
        if let Some(InFlightCommand::Query {
            stage: QueryRespStage::LocalInfilePassthrough,
            ..
        }) = self.in_flight
        {
            // Swallow client file chunks sent in response to LOAD DATA LOCAL INFILE without storing them.
            if prefix.is_empty()
                && is_final
                && let Some(InFlightCommand::Query { stage, .. }) = &mut self.in_flight
            {
                *stage = QueryRespStage::Initial;
            }
            return;
        }

        if is_first {
            self.sql_assembly.clear();
            let Some(&cmd) = prefix.first() else {
                return;
            };
            if matches!(cmd, COM_QUERY | COM_STMT_PREPARE) {
                self.assembling_cmd = Some(cmd);
                append_bounded(&mut self.sql_assembly, &prefix[1..], MAX_SQL_INSPECT_BYTES);
                if !is_final {
                    return;
                }
                let finished_cmd = self.assembling_cmd.take();
                self.finish_assembled_sql_command(finished_cmd, ts_ms);
                return;
            }
            self.assembling_cmd = None;

            match cmd {
                COM_QUIT => {
                    self.prepared_stmts.clear();
                    self.in_flight = None;
                }
                COM_STMT_CLOSE => {
                    if prefix.len() >= 5 {
                        let stmt_id =
                            u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
                        self.prepared_stmts.remove(&stmt_id);
                    }
                    // COM_STMT_CLOSE has no server response packet.
                }
                COM_STMT_EXECUTE => {
                    if prefix.len() < 5 {
                        self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                        return;
                    }
                    let stmt_id = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
                    if let Some(stmt) = self.prepared_stmts.get(&stmt_id).cloned() {
                        let params_redacted = vec!["$?".to_owned(); stmt.param_count];
                        self.in_flight = Some(InFlightCommand::Query {
                            meta: QueryMeta {
                                sql_normalized: stmt.sql_normalized,
                                sql_fingerprint: stmt.sql_fingerprint,
                                facts: stmt.facts,
                                parse_failed: stmt.parse_failed,
                                commenter: stmt.commenter,
                                param_count: stmt.param_count,
                                params_redacted,
                                params_hmac: None,
                                start_ts_ms: ts_ms,
                            },
                            stage: QueryRespStage::Initial,
                            rows_count: 0,
                            accumulated_affected: 0,
                        });
                    } else {
                        self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                    }
                }
                COM_RESET_CONNECTION => {
                    self.prepared_stmts.clear();
                    self.tx_state = TxState::Idle;
                    self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                }
                COM_PING | COM_INIT_DB | COM_STATISTICS => {
                    self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                }
                _ => {
                    self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                }
            }
        } else if self.assembling_cmd.is_some() {
            append_bounded(&mut self.sql_assembly, prefix, MAX_SQL_INSPECT_BYTES);
            if is_final {
                let finished_cmd = self.assembling_cmd.take();
                self.finish_assembled_sql_command(finished_cmd, ts_ms);
            }
        }
    }

    fn finish_assembled_sql_command(&mut self, cmd: Option<u8>, ts_ms: i64) {
        let raw_sql = String::from_utf8_lossy(&self.sql_assembly);
        let analysis: SqlAnalysis = self
            .analyzer
            .analyze_with_dialect(&raw_sql, SqlDialect::Mysql);
        let params_hmac = if cmd == Some(COM_QUERY) {
            extract_insert_literals(&raw_sql).map(|vals| {
                let refs: Vec<Option<&[u8]>> = vals.iter().map(Option::as_deref).collect();
                compute_params_hmac(&self.hmac_key, &refs)
            })
        } else {
            None
        };
        // Drop raw SQL buffer immediately (strict Redact-on-Write).
        self.sql_assembly.clear();

        match cmd {
            Some(COM_QUERY) => {
                self.in_flight = Some(InFlightCommand::Query {
                    meta: QueryMeta {
                        sql_normalized: analysis.sql_normalized,
                        sql_fingerprint: analysis.sql_fingerprint,
                        facts: analysis.facts,
                        parse_failed: analysis.parse_failed,
                        commenter: analysis.commenter,
                        param_count: 0,
                        params_redacted: Vec::new(),
                        params_hmac,
                        start_ts_ms: ts_ms,
                    },
                    stage: QueryRespStage::Initial,
                    rows_count: 0,
                    accumulated_affected: 0,
                });
            }
            Some(COM_STMT_PREPARE) => {
                self.in_flight = Some(InFlightCommand::StmtPrepare {
                    meta: PreparedStmtMeta {
                        sql_normalized: analysis.sql_normalized,
                        sql_fingerprint: analysis.sql_fingerprint,
                        facts: analysis.facts,
                        parse_failed: analysis.parse_failed,
                        commenter: analysis.commenter,
                        param_count: 0,
                    },
                    stage: PrepareRespStage::AwaitingHeader,
                });
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_server_packet(
        &mut self,
        _seq_id: u8,
        payload_len: usize,
        prefix: &[u8],
        is_first: bool,
        is_final: bool,
        ts_ms: i64,
        events: &mut SessionEvents,
    ) {
        match self.phase {
            HandshakePhase::OpaquePassthrough => {}
            HandshakePhase::AwaitingGreeting => {
                if !is_first {
                    return;
                }
                if let Some(caps) = parse_server_greeting_capabilities(prefix) {
                    self.server_caps = caps;
                }
                if is_final {
                    self.phase = HandshakePhase::AwaitingClientHandshake;
                }
            }
            HandshakePhase::AwaitingClientHandshake => {}
            HandshakePhase::AwaitingAuthOk => {
                if !is_first {
                    return;
                }
                if prefix.first() == Some(&0x00) && is_final {
                    if let Some(ok) = parse_ok_packet(prefix, payload_len) {
                        self.update_tx_state(ok.status_flags, ts_ms, events);
                    }
                    self.phase = HandshakePhase::Command;
                }
            }
            HandshakePhase::Command => {
                self.handle_command_response(
                    payload_len,
                    prefix,
                    is_first,
                    is_final,
                    ts_ms,
                    events,
                );
            }
        }
    }

    fn handle_command_response(
        &mut self,
        payload_len: usize,
        prefix: &[u8],
        is_first: bool,
        is_final: bool,
        ts_ms: i64,
        events: &mut SessionEvents,
    ) {
        let Some(cmd) = self.in_flight.take() else {
            return;
        };

        match cmd {
            InFlightCommand::IgnoredSinglePacket => {
                if is_first
                    && prefix.first() == Some(&0x00)
                    && let Some(ok) = parse_ok_packet(prefix, payload_len)
                {
                    self.update_tx_state(ok.status_flags, ts_ms, events);
                }
                if !is_final {
                    self.in_flight = Some(InFlightCommand::IgnoredSinglePacket);
                }
            }
            InFlightCommand::StmtPrepare { mut meta, stage } => {
                if let Some(next_stage) = self.advance_prepare(stage, &mut meta, prefix, is_final) {
                    self.in_flight = Some(InFlightCommand::StmtPrepare {
                        meta,
                        stage: next_stage,
                    });
                }
            }
            InFlightCommand::Query {
                meta,
                mut stage,
                mut rows_count,
                mut accumulated_affected,
            } => {
                let first_byte = prefix.first().copied();
                match stage {
                    QueryRespStage::Initial => {
                        if !is_first {
                            if !is_final {
                                self.in_flight = Some(InFlightCommand::Query {
                                    meta,
                                    stage,
                                    rows_count,
                                    accumulated_affected,
                                });
                            }
                            return;
                        }
                        if first_byte == Some(0x00)
                            && let Some(ok) = parse_ok_packet(prefix, payload_len)
                        {
                            accumulated_affected =
                                accumulated_affected.saturating_add(ok.affected_rows);
                            self.update_tx_state(ok.status_flags, ts_ms, events);
                            if (ok.status_flags & SERVER_MORE_RESULTS_EXISTS) != 0 {
                                self.in_flight = Some(InFlightCommand::Query {
                                    meta,
                                    stage: QueryRespStage::Initial,
                                    rows_count,
                                    accumulated_affected,
                                });
                            } else {
                                let ev = self.build_query_event(
                                    meta,
                                    Some(accumulated_affected),
                                    None,
                                    ts_ms,
                                );
                                events.queries.push(ev);
                            }
                            return;
                        }
                        if first_byte == Some(0xFF) {
                            let err_msg = parse_err_packet(prefix);
                            let ev = self.build_query_event(meta, None, err_msg, ts_ms);
                            events.queries.push(ev);
                            return;
                        }
                        if first_byte == Some(0xFB) {
                            stage = QueryRespStage::LocalInfilePassthrough;
                            self.in_flight = Some(InFlightCommand::Query {
                                meta,
                                stage,
                                rows_count,
                                accumulated_affected,
                            });
                            return;
                        }
                        if let Some((col_count, _)) = read_lenenc_int(prefix) {
                            let next_stage = if col_count == 0 {
                                if self.deprecate_eof {
                                    QueryRespStage::ReadingRows
                                } else {
                                    QueryRespStage::AwaitingColumnEof
                                }
                            } else {
                                QueryRespStage::ReadingColumns {
                                    remaining: col_count,
                                }
                            };
                            self.in_flight = Some(InFlightCommand::Query {
                                meta,
                                stage: next_stage,
                                rows_count,
                                accumulated_affected,
                            });
                        }
                    }
                    QueryRespStage::ReadingColumns { mut remaining } => {
                        if is_final {
                            remaining = remaining.saturating_sub(1);
                            stage = if remaining > 0 {
                                QueryRespStage::ReadingColumns { remaining }
                            } else if self.deprecate_eof {
                                QueryRespStage::ReadingRows
                            } else {
                                QueryRespStage::AwaitingColumnEof
                            };
                        }
                        self.in_flight = Some(InFlightCommand::Query {
                            meta,
                            stage,
                            rows_count,
                            accumulated_affected,
                        });
                    }
                    QueryRespStage::AwaitingColumnEof => {
                        if is_first && first_byte == Some(0xFF) {
                            let err_msg = parse_err_packet(prefix);
                            let ev = self.build_query_event(meta, None, err_msg, ts_ms);
                            events.queries.push(ev);
                            return;
                        }
                        if is_final {
                            stage = QueryRespStage::ReadingRows;
                        }
                        self.in_flight = Some(InFlightCommand::Query {
                            meta,
                            stage,
                            rows_count,
                            accumulated_affected,
                        });
                    }
                    QueryRespStage::ReadingRows => {
                        if is_first && is_final && first_byte == Some(0xFF) {
                            let err_msg = parse_err_packet(prefix);
                            let ev = self.build_query_event(meta, None, err_msg, ts_ms);
                            events.queries.push(ev);
                            return;
                        }

                        let terminator_flags = if is_first && is_final && first_byte == Some(0xFE) {
                            if self.deprecate_eof && payload_len < MAX_PACKET_PAYLOAD {
                                parse_ok_packet(prefix, payload_len).map(|ok| ok.status_flags)
                            } else if !self.deprecate_eof && payload_len < 9 {
                                parse_eof_packet(prefix, payload_len)
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some(status_flags) = terminator_flags {
                            self.update_tx_state(status_flags, ts_ms, events);
                            if (status_flags & SERVER_MORE_RESULTS_EXISTS) != 0 {
                                self.in_flight = Some(InFlightCommand::Query {
                                    meta,
                                    stage: QueryRespStage::Initial,
                                    rows_count,
                                    accumulated_affected,
                                });
                            } else {
                                let total = accumulated_affected.saturating_add(rows_count);
                                let ev = self.build_query_event(meta, Some(total), None, ts_ms);
                                events.queries.push(ev);
                            }
                            return;
                        }

                        // Resultset row: count once on final packet segment, drop cells in O(1) memory.
                        if is_final {
                            rows_count = rows_count.saturating_add(1);
                        }
                        self.in_flight = Some(InFlightCommand::Query {
                            meta,
                            stage: QueryRespStage::ReadingRows,
                            rows_count,
                            accumulated_affected,
                        });
                    }
                    QueryRespStage::LocalInfilePassthrough => {
                        self.in_flight = Some(InFlightCommand::Query {
                            meta,
                            stage,
                            rows_count,
                            accumulated_affected,
                        });
                    }
                }
            }
        }
    }

    fn advance_prepare(
        &mut self,
        stage: PrepareRespStage,
        meta: &mut PreparedStmtMeta,
        prefix: &[u8],
        is_final: bool,
    ) -> Option<PrepareRespStage> {
        match stage {
            PrepareRespStage::AwaitingHeader => {
                if !is_final || prefix.first() != Some(&0x00) || prefix.len() < 12 {
                    return None;
                }
                let stmt_id = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
                let num_columns = u16::from_le_bytes([prefix[5], prefix[6]]);
                let num_params = u16::from_le_bytes([prefix[7], prefix[8]]);
                meta.param_count = usize::from(num_params);
                if self.prepared_stmts.len() >= MAX_PREPARED_STATEMENTS
                    && let Some(&oldest_id) = self.prepared_stmts.keys().next()
                {
                    self.prepared_stmts.remove(&oldest_id);
                }
                self.prepared_stmts.insert(stmt_id, meta.clone());

                let expect_eof = !self.deprecate_eof;
                if num_params > 0 {
                    Some(PrepareRespStage::ReadingParams {
                        remaining: num_params,
                        num_columns,
                        expect_eof,
                    })
                } else if num_columns > 0 {
                    Some(PrepareRespStage::ReadingColumns {
                        remaining: num_columns,
                        expect_eof,
                    })
                } else {
                    None
                }
            }
            PrepareRespStage::ReadingParams {
                mut remaining,
                num_columns,
                expect_eof,
            } => {
                if is_final {
                    remaining = remaining.saturating_sub(1);
                }
                if remaining > 0 {
                    Some(PrepareRespStage::ReadingParams {
                        remaining,
                        num_columns,
                        expect_eof,
                    })
                } else if expect_eof {
                    Some(PrepareRespStage::AwaitingParamsEof { num_columns })
                } else if num_columns > 0 {
                    Some(PrepareRespStage::ReadingColumns {
                        remaining: num_columns,
                        expect_eof,
                    })
                } else {
                    None
                }
            }
            PrepareRespStage::AwaitingParamsEof { num_columns } => {
                if !is_final {
                    Some(PrepareRespStage::AwaitingParamsEof { num_columns })
                } else if num_columns > 0 {
                    Some(PrepareRespStage::ReadingColumns {
                        remaining: num_columns,
                        expect_eof: true,
                    })
                } else {
                    None
                }
            }
            PrepareRespStage::ReadingColumns {
                mut remaining,
                expect_eof,
            } => {
                if is_final {
                    remaining = remaining.saturating_sub(1);
                }
                if remaining > 0 {
                    Some(PrepareRespStage::ReadingColumns {
                        remaining,
                        expect_eof,
                    })
                } else if expect_eof {
                    Some(PrepareRespStage::AwaitingColumnsEof)
                } else {
                    None
                }
            }
            PrepareRespStage::AwaitingColumnsEof => {
                if is_final {
                    None
                } else {
                    Some(PrepareRespStage::AwaitingColumnsEof)
                }
            }
        }
    }

    fn update_tx_state(&mut self, status_flags: u16, ts_ms: i64, events: &mut SessionEvents) {
        let next = if (status_flags & SERVER_STATUS_IN_TRANS) != 0 {
            TxState::InTransaction
        } else {
            TxState::Idle
        };
        if next != self.tx_state {
            self.tx_state = next;
            events.connection_states.push(ConnectionStateEvent {
                id: self.next_id("cstate"),
                capture_id: self.capture_id.clone(),
                connection_id: self.connection_id.clone(),
                tx_state: next,
                ts_ms,
            });
        }
    }

    fn build_query_event(
        &mut self,
        meta: QueryMeta,
        rows_affected: Option<u64>,
        error_message: Option<String>,
        end_ts_ms: i64,
    ) -> QueryEvent {
        let duration_ms = end_ts_ms.saturating_sub(meta.start_ts_ms).max(0) as u64;
        let traceparent = meta.commenter.attributes.get("traceparent").cloned();
        let command_tag =
            synthesize_command_tag(meta.facts.as_ref(), &meta.sql_normalized, rows_affected);
        let sqlcommenter = (!meta.commenter.attributes.is_empty()).then_some(meta.commenter);

        QueryEvent {
            id: self.next_id("qry"),
            capture_id: self.capture_id.clone(),
            connection_id: self.connection_id.clone(),
            request_id: None,
            attribution: Attribution::Background,
            sql_normalized: meta.sql_normalized,
            sql_fingerprint: meta.sql_fingerprint,
            param_count: meta.param_count,
            param_types: None,
            params_redacted: meta.params_redacted,
            command_tag,
            rows_affected,
            tx_state: self.tx_state,
            error_message,
            parse_failed: meta.parse_failed,
            start_ts_ms: meta.start_ts_ms,
            end_ts_ms,
            duration_ms,
            traceparent,
            meta: IngestMeta {
                params_hmac: meta.params_hmac,
                sql_facts: meta.facts,
                sqlcommenter,
                db_dialect: Some("mysql".to_owned()),
                ..IngestMeta::default()
            },
        }
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.seq = self.seq.saturating_add(1);
        format!("{}-{prefix}-{}", self.connection_id, self.seq)
    }
}

fn append_bounded(buf: &mut Vec<u8>, slice: &[u8], limit: usize) {
    if buf.len() >= limit {
        return;
    }
    let room = limit - buf.len();
    let take = room.min(slice.len());
    buf.extend_from_slice(&slice[..take]);
}

fn synthesize_command_tag(
    facts: Option<&SqlFacts>,
    sql_normalized: &str,
    rows_affected: Option<u64>,
) -> Option<String> {
    let rows = rows_affected.unwrap_or(0);
    if let Some(f) = facts {
        return Some(match f.kind {
            StatementKind::Select => format!("SELECT {rows}"),
            StatementKind::Insert => format!("INSERT 0 {rows}"),
            StatementKind::Update => format!("UPDATE {rows}"),
            StatementKind::Delete => format!("DELETE {rows}"),
            StatementKind::Ddl => "DDL".to_owned(),
            StatementKind::Other => sql_normalized
                .split_whitespace()
                .next()
                .unwrap_or("OTHER")
                .to_ascii_uppercase(),
        });
    }
    sql_normalized
        .split_whitespace()
        .next()
        .map(str::to_ascii_uppercase)
}
