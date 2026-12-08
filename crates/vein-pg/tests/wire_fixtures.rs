//! Wire-protocol fixture tests for `vein-pg::codec` and `vein-pg::session`.
//!
//! Exercises PostgreSQL v3 wire frames modeled on real drivers (`node-pg`,
//! `postgres.js`, `pgx`, `psycopg 3`, `sqlx`, `psql`) against PG 16/17,
//! including arbitrary partial TCP chunk boundaries.

use std::sync::Arc;
use vein_core::event::{QueryEvent, TxState};
use vein_core::sql::SqlAnalyzer;
use vein_pg::codec::{
    AuthMessage, BackendDecoder, BackendMessage, CANCEL_REQUEST_CODE, CodecError, FrontendDecoder,
    FrontendMessage, GSSENC_REQUEST_CODE, NegotiationResponse, SSL_REQUEST_CODE, TargetKind,
};
use vein_pg::session::{ParamsHmacKey, PgSession, SessionOutput, parse_command_tag_rows};

// ---------------------------------------------------------------------------
// Wire-protocol frame builders (exact PostgreSQL v3 byte layouts)
// ---------------------------------------------------------------------------

fn encode_ssl_request() -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    buf.extend_from_slice(&8_i32.to_be_bytes());
    buf.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    buf
}

fn encode_gssenc_request() -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    buf.extend_from_slice(&8_i32.to_be_bytes());
    buf.extend_from_slice(&GSSENC_REQUEST_CODE.to_be_bytes());
    buf
}

fn len_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or_else(|err| panic!("test frame length overflow ({n}): {err}"))
}

fn len_i16(n: usize) -> i16 {
    i16::try_from(n).unwrap_or_else(|err| panic!("test count overflow ({n}): {err}"))
}

fn encode_cancel_request(pid: i32, secret: &[u8]) -> Vec<u8> {
    let len = len_i32(12 + secret.len());
    let mut buf = Vec::with_capacity(12 + secret.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    buf.extend_from_slice(&pid.to_be_bytes());
    buf.extend_from_slice(secret);
    buf
}

fn encode_startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608_u32.to_be_bytes()); // protocol 3.0
    for (k, v) in params {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let len = len_i32(4 + payload.len());
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&payload);
    buf
}

fn encode_tagged(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = len_i32(4 + payload.len());
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn encode_cstr(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn encode_query(sql: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, sql);
    encode_tagged(b'Q', &p)
}

fn encode_parse(stmt: &str, sql: &str, oids: &[u32]) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, stmt);
    encode_cstr(&mut p, sql);
    p.extend_from_slice(&len_i16(oids.len()).to_be_bytes());
    for oid in oids {
        p.extend_from_slice(&oid.to_be_bytes());
    }
    encode_tagged(b'P', &p)
}

fn encode_bind(portal: &str, stmt: &str, params: &[Option<&[u8]>]) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, portal);
    encode_cstr(&mut p, stmt);
    p.extend_from_slice(&0_i16.to_be_bytes()); // param format codes (all text)
    p.extend_from_slice(&len_i16(params.len()).to_be_bytes());
    for val in params {
        match val {
            None => p.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                p.extend_from_slice(&len_i32(bytes.len()).to_be_bytes());
                p.extend_from_slice(bytes);
            }
        }
    }
    p.extend_from_slice(&0_i16.to_be_bytes()); // result format codes
    encode_tagged(b'B', &p)
}

fn encode_execute(portal: &str, max_rows: i32) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, portal);
    p.extend_from_slice(&max_rows.to_be_bytes());
    encode_tagged(b'E', &p)
}

fn encode_describe(target: u8, name: &str) -> Vec<u8> {
    let mut p = vec![target];
    encode_cstr(&mut p, name);
    encode_tagged(b'D', &p)
}

fn encode_close(target: u8, name: &str) -> Vec<u8> {
    let mut p = vec![target];
    encode_cstr(&mut p, name);
    encode_tagged(b'C', &p)
}

fn encode_sync() -> Vec<u8> {
    encode_tagged(b'S', &[])
}

fn encode_flush() -> Vec<u8> {
    encode_tagged(b'H', &[])
}

fn encode_terminate() -> Vec<u8> {
    encode_tagged(b'X', &[])
}

fn encode_copy_data(data: &[u8]) -> Vec<u8> {
    encode_tagged(b'd', data)
}

fn encode_copy_done() -> Vec<u8> {
    encode_tagged(b'c', &[])
}

fn encode_copy_fail(msg: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, msg);
    encode_tagged(b'f', &p)
}

fn encode_auth_ok() -> Vec<u8> {
    encode_tagged(b'R', &0_i32.to_be_bytes())
}

fn encode_auth_sasl(mechanisms: &[&str]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&10_i32.to_be_bytes());
    for mech in mechanisms {
        encode_cstr(&mut p, mech);
    }
    p.push(0);
    encode_tagged(b'R', &p)
}

fn encode_backend_key_data(pid: i32, secret: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(secret);
    encode_tagged(b'K', &p)
}

fn encode_parameter_status(name: &str, value: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, name);
    encode_cstr(&mut p, value);
    encode_tagged(b'S', &p)
}

fn encode_ready_for_query(status: u8) -> Vec<u8> {
    encode_tagged(b'Z', &[status])
}

fn encode_row_description(cols: &[(&str, u32)]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&len_i16(cols.len()).to_be_bytes());
    for (name, oid) in cols {
        encode_cstr(&mut p, name);
        p.extend_from_slice(&0_u32.to_be_bytes()); // table_oid
        p.extend_from_slice(&0_i16.to_be_bytes()); // col_attr
        p.extend_from_slice(&oid.to_be_bytes()); // type_oid
        p.extend_from_slice(&(-1_i16).to_be_bytes()); // type_size
        p.extend_from_slice(&(-1_i32).to_be_bytes()); // type_modifier
        p.extend_from_slice(&0_i16.to_be_bytes()); // format_code
    }
    encode_tagged(b'T', &p)
}

fn encode_parameter_description(oids: &[u32]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&len_i16(oids.len()).to_be_bytes());
    for oid in oids {
        p.extend_from_slice(&oid.to_be_bytes());
    }
    encode_tagged(b't', &p)
}

fn encode_data_row(cols: &[Option<&[u8]>]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&len_i16(cols.len()).to_be_bytes());
    for col in cols {
        match col {
            None => p.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                p.extend_from_slice(&len_i32(bytes.len()).to_be_bytes());
                p.extend_from_slice(bytes);
            }
        }
    }
    encode_tagged(b'D', &p)
}

fn encode_command_complete(tag: &str) -> Vec<u8> {
    let mut p = Vec::new();
    encode_cstr(&mut p, tag);
    encode_tagged(b'C', &p)
}

fn encode_error_or_notice(tag: u8, fields: &[(u8, &str)]) -> Vec<u8> {
    let mut p = Vec::new();
    for (code, val) in fields {
        p.push(*code);
        encode_cstr(&mut p, val);
    }
    p.push(0);
    encode_tagged(tag, &p)
}

fn encode_notification(pid: i32, channel: &str, payload: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&pid.to_be_bytes());
    encode_cstr(&mut p, channel);
    encode_cstr(&mut p, payload);
    encode_tagged(b'A', &p)
}

fn encode_copy_response(tag: u8, format: u8, col_formats: &[i16]) -> Vec<u8> {
    let mut p = vec![format];
    p.extend_from_slice(&len_i16(col_formats.len()).to_be_bytes());
    for cf in col_formats {
        p.extend_from_slice(&cf.to_be_bytes());
    }
    encode_tagged(tag, &p)
}

fn extract_queries(outputs: &[SessionOutput]) -> Vec<&QueryEvent> {
    outputs
        .iter()
        .filter_map(|o| match o {
            SessionOutput::Query(q) => Some(q.as_ref()),
            _ => None,
        })
        .collect()
}

fn new_test_session(conn_id: &str) -> PgSession {
    PgSession::with_hmac_key(
        conn_id,
        Arc::new(SqlAnalyzer::new()),
        ParamsHmacKey::from_bytes([0x42; 32]),
    )
}

// ---------------------------------------------------------------------------
// Codec incremental & edge-case tests
// ---------------------------------------------------------------------------

#[test]
fn codec_decodes_all_frontend_and_backend_messages_byte_by_byte() {
    let mut fe_stream = Vec::new();
    fe_stream.extend_from_slice(&encode_ssl_request());
    fe_stream.extend_from_slice(&encode_gssenc_request());
    fe_stream.extend_from_slice(&encode_startup(&[
        ("user", "postgres"),
        ("database", "vein_app"),
    ]));
    fe_stream.extend_from_slice(&encode_tagged(b'p', b"super-secret-password\0"));
    fe_stream.extend_from_slice(&encode_query("SELECT 1"));
    fe_stream.extend_from_slice(&encode_parse("s1", "SELECT $1", &[23]));
    fe_stream.extend_from_slice(&encode_describe(b'S', "s1"));
    fe_stream.extend_from_slice(&encode_bind("p1", "s1", &[Some(b"42"), None]));
    fe_stream.extend_from_slice(&encode_execute("p1", 10));
    fe_stream.extend_from_slice(&encode_flush());
    fe_stream.extend_from_slice(&encode_sync());
    fe_stream.extend_from_slice(&encode_close(b'P', "p1"));
    fe_stream.extend_from_slice(&encode_copy_data(b"row1\nrow2\n"));
    fe_stream.extend_from_slice(&encode_copy_done());
    fe_stream.extend_from_slice(&encode_copy_fail("aborted by client"));
    fe_stream.extend_from_slice(&encode_terminate());

    // Feed 1 byte at a time to stress-test incremental framing.
    let mut fe_dec = FrontendDecoder::new();
    let mut fe_msgs = Vec::new();
    for byte in &fe_stream {
        fe_dec.feed(&[*byte]);
        while let Some(msg) = fe_dec.next_message().unwrap() {
            fe_msgs.push(msg);
        }
    }

    assert_eq!(fe_msgs.len(), 16);
    assert_eq!(fe_msgs[0], FrontendMessage::SslRequest);
    assert_eq!(fe_msgs[1], FrontendMessage::GssEncRequest);
    assert!(matches!(
        fe_msgs[2],
        FrontendMessage::Startup {
            protocol_major: 3,
            protocol_minor: 0,
            ..
        }
    ));
    assert_eq!(fe_msgs[3], FrontendMessage::AuthResponse { byte_len: 22 });
    assert_eq!(
        fe_msgs[4],
        FrontendMessage::Query {
            sql: "SELECT 1".to_owned()
        }
    );
    assert_eq!(
        fe_msgs[5],
        FrontendMessage::Parse {
            statement: "s1".to_owned(),
            sql: "SELECT $1".to_owned(),
            param_type_oids: vec![23],
        }
    );
    assert_eq!(
        fe_msgs[6],
        FrontendMessage::Describe {
            target: TargetKind::Statement,
            name: "s1".to_owned(),
        }
    );
    assert!(matches!(fe_msgs[7], FrontendMessage::Bind { .. }));
    assert_eq!(
        fe_msgs[8],
        FrontendMessage::Execute {
            portal: "p1".to_owned(),
            max_rows: 10,
        }
    );
    assert_eq!(fe_msgs[9], FrontendMessage::Flush);
    assert_eq!(fe_msgs[10], FrontendMessage::Sync);
    assert_eq!(
        fe_msgs[11],
        FrontendMessage::Close {
            target: TargetKind::Portal,
            name: "p1".to_owned(),
        }
    );
    assert_eq!(fe_msgs[12], FrontendMessage::CopyData { byte_len: 10 });
    assert_eq!(fe_msgs[13], FrontendMessage::CopyDone);
    assert_eq!(
        fe_msgs[14],
        FrontendMessage::CopyFail {
            message: "aborted by client".to_owned(),
        }
    );
    assert_eq!(fe_msgs[15], FrontendMessage::Terminate);

    // Now test backend decoder 1 byte at a time across every backend message type.
    let mut be_stream = Vec::new();
    be_stream.push(b'S'); // SSL accepted
    be_stream.push(b'N'); // GSS rejected
    be_stream.extend_from_slice(&encode_auth_sasl(&["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"]));
    be_stream.extend_from_slice(&encode_auth_ok());
    be_stream.extend_from_slice(&encode_backend_key_data(12345, &[1, 2, 3, 4]));
    be_stream.extend_from_slice(&encode_parameter_status("server_version", "17.2"));
    be_stream.extend_from_slice(&encode_tagged(b'1', &[])); // ParseComplete
    be_stream.extend_from_slice(&encode_tagged(b'2', &[])); // BindComplete
    be_stream.extend_from_slice(&encode_tagged(b'3', &[])); // CloseComplete
    be_stream.extend_from_slice(&encode_tagged(b'n', &[])); // NoData
    be_stream.extend_from_slice(&encode_parameter_description(&[23, 25]));
    be_stream.extend_from_slice(&encode_row_description(&[("id", 23), ("name", 25)]));
    be_stream.extend_from_slice(&encode_data_row(&[Some(b"1"), Some(b"alice")]));
    be_stream.extend_from_slice(&encode_command_complete("SELECT 1"));
    be_stream.extend_from_slice(&encode_tagged(b'I', &[])); // EmptyQueryResponse
    be_stream.extend_from_slice(&encode_tagged(b's', &[])); // PortalSuspended
    be_stream.extend_from_slice(&encode_error_or_notice(
        b'E',
        &[(b'S', "ERROR"), (b'C', "23505"), (b'M', "duplicate key")],
    ));
    be_stream.extend_from_slice(&encode_error_or_notice(
        b'N',
        &[(b'S', "NOTICE"), (b'M', "relation already exists")],
    ));
    be_stream.extend_from_slice(&encode_notification(99, "orders_ch", "{\"id\":1}"));
    be_stream.extend_from_slice(&encode_copy_response(b'G', 0, &[0, 0]));
    be_stream.extend_from_slice(&encode_copy_response(b'H', 0, &[0]));
    be_stream.extend_from_slice(&encode_copy_response(b'W', 0, &[]));
    be_stream.extend_from_slice(&encode_copy_data(b"copied-bytes"));
    be_stream.extend_from_slice(&encode_copy_done());
    be_stream.extend_from_slice(&encode_ready_for_query(b'I'));

    let mut be_dec = BackendDecoder::new();
    be_dec.expect_negotiation_byte();
    be_dec.expect_negotiation_byte();

    let mut be_msgs = Vec::new();
    for byte in &be_stream {
        be_dec.feed(&[*byte]);
        while let Some(msg) = be_dec.next_message().unwrap() {
            be_msgs.push(msg);
        }
    }

    assert_eq!(be_msgs.len(), 25);
    assert_eq!(
        be_msgs[0],
        BackendMessage::Negotiation(NegotiationResponse::SslAccepted)
    );
    assert_eq!(
        be_msgs[1],
        BackendMessage::Negotiation(NegotiationResponse::Rejected)
    );
    assert_eq!(
        be_msgs[2],
        BackendMessage::Authentication(AuthMessage::Sasl {
            mechanisms: vec!["SCRAM-SHA-256".to_owned(), "SCRAM-SHA-256-PLUS".to_owned()],
        })
    );
    assert_eq!(be_msgs[3], BackendMessage::Authentication(AuthMessage::Ok));
    assert_eq!(
        be_msgs[4],
        BackendMessage::BackendKeyData {
            process_id: 12345,
            secret_key: vec![1, 2, 3, 4],
        }
    );
    assert!(matches!(be_msgs[12], BackendMessage::DataRow { .. }));
    assert_eq!(be_msgs[22], BackendMessage::CopyData { byte_len: 12 });
    assert_eq!(
        be_msgs[24],
        BackendMessage::ReadyForQuery {
            tx_state: TxState::Idle
        }
    );
}

#[test]
fn codec_streams_huge_copy_and_data_row_in_o1_memory() {
    // 20 MiB CopyData frame exceeds MAX_BUFFERED_FRAME_LEN (16 MiB) yet succeeds
    // because CopyData and DataRow are skipped in O(1) memory without buffering.
    let payload_len: usize = 20 * 1024 * 1024;
    let frame_len = i32::try_from(payload_len + 4).unwrap();
    let mut header = Vec::with_capacity(5);
    header.push(b'D');
    header.extend_from_slice(&frame_len.to_be_bytes());

    let mut dec = BackendDecoder::new();
    dec.feed(&header);
    assert_eq!(dec.next_message().unwrap(), None);

    let chunk = vec![0xAB_u8; 64 * 1024];
    let mut remaining = payload_len;
    let mut got = None;
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        dec.feed(&chunk[..take]);
        remaining -= take;
        if let Some(msg) = dec.next_message().unwrap() {
            got = Some(msg);
        }
    }
    assert_eq!(
        got,
        Some(BackendMessage::DataRow {
            byte_len: payload_len
        })
    );
}

#[test]
fn codec_rejects_malformed_frames_without_panicking() {
    let mut fe = FrontendDecoder::new();
    fe.feed(&[0, 0, 0, 4, 0, 3, 0, 0]); // startup len < 8
    assert!(matches!(
        fe.next_message(),
        Err(CodecError::InvalidFrameLength { len: 4, min: 8 })
    ));

    let mut be = BackendDecoder::new();
    be.feed(&encode_ready_for_query(b'X'));
    assert_eq!(be.next_message(), Err(CodecError::InvalidTxState(b'X')));
}

// ---------------------------------------------------------------------------
// Session fixture tests (real driver protocol flows)
// ---------------------------------------------------------------------------

#[test]
fn fixture_psql_simple_and_multi_statement_queries() {
    let mut session = new_test_session("conn-psql-1");

    // Startup handshake
    let mut fe = encode_ssl_request();
    fe.extend_from_slice(&encode_startup(&[("user", "app"), ("database", "prod")]));
    assert!(session.feed_frontend(&fe, 100).unwrap().is_empty());

    let mut be = vec![b'N'];
    be.extend_from_slice(&encode_auth_ok());
    be.extend_from_slice(&encode_parameter_status("server_version", "16.4"));
    be.extend_from_slice(&encode_backend_key_data(777, &[0xDE, 0xAD, 0xBE, 0xEF]));
    be.extend_from_slice(&encode_ready_for_query(b'I'));
    let startup_out = session.feed_backend(&be, 105).unwrap();
    assert!(startup_out.iter().any(|o| matches!(
        o,
        SessionOutput::BackendKey {
            process_id: 777,
            ..
        }
    )));
    assert!(startup_out.iter().any(|o| matches!(
        o,
        SessionOutput::ConnectionState(cs) if cs.tx_state == TxState::Idle
    )));

    // Multi-statement Simple Query: BEGIN; INSERT ...; UPDATE ...; COMMIT;
    let multi_sql = "BEGIN; INSERT INTO orders (company_id, amount) VALUES (1, 250); UPDATE accounts SET balance = balance - 250 WHERE id = 1; COMMIT;";
    session
        .feed_frontend(&encode_query(multi_sql), 1_000)
        .unwrap();

    // Backend streams multiple CommandCompletes before ReadyForQuery('I')
    let mut multi_be = Vec::new();
    multi_be.extend_from_slice(&encode_command_complete("BEGIN"));
    multi_be.extend_from_slice(&encode_command_complete("INSERT 0 1"));
    multi_be.extend_from_slice(&encode_command_complete("UPDATE 1"));
    multi_be.extend_from_slice(&encode_command_complete("COMMIT"));
    // Not popped yet before ReadyForQuery!
    let mid_out = session.feed_backend(&multi_be, 1_015).unwrap();
    assert!(extract_queries(&mid_out).is_empty());
    assert_eq!(session.pending_query_count(), 1);

    let rfq_out = session
        .feed_backend(&encode_ready_for_query(b'I'), 1_020)
        .unwrap();
    let queries = extract_queries(&rfq_out);
    assert_eq!(queries.len(), 1);
    assert_eq!(
        queries[0].command_tag.as_deref(),
        Some("BEGIN; INSERT 0 1; UPDATE 1; COMMIT")
    );
    assert_eq!(queries[0].rows_affected, Some(2));
    assert_eq!(queries[0].tx_state, TxState::Idle);
    assert_eq!(queries[0].duration_ms, 20);
    assert_eq!(session.pending_query_count(), 0);
}

#[test]
fn fixture_node_pg_named_and_unnamed_repeated_bind_execute() {
    let mut session = new_test_session("conn-nodepg");
    session
        .feed_frontend(&encode_startup(&[("user", "node")]), 10)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'I'), 11)
        .unwrap();

    // Parse named statement once, then Bind + Execute twice with different values.
    let mut fe1 = encode_parse(
        "get_user",
        r#"SELECT "id", "email" FROM "public"."users" WHERE "id" = $1"#,
        &[23],
    );
    fe1.extend_from_slice(&encode_bind("", "get_user", &[Some(b"101")]));
    fe1.extend_from_slice(&encode_execute("", 0));
    fe1.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe1, 200).unwrap();

    let mut be1 = encode_tagged(b'1', &[]);
    be1.extend_from_slice(&encode_tagged(b'2', &[]));
    be1.extend_from_slice(&encode_data_row(&[Some(b"101"), Some(b"a@example.com")]));
    be1.extend_from_slice(&encode_command_complete("SELECT 1"));
    be1.extend_from_slice(&encode_ready_for_query(b'I'));
    let out1 = session.feed_backend(&be1, 208).unwrap();
    let q1 = extract_queries(&out1)[0];
    assert_eq!(q1.param_count, 1);
    assert_eq!(q1.param_types, Some(vec![23]));
    assert_eq!(q1.params_redacted, vec!["[REDACTED]"]);
    assert_eq!(q1.rows_affected, Some(1));
    assert!(q1.meta.params_hmac.is_some());
    let serialized1 = serde_json::to_string(q1).unwrap();
    assert!(!serialized1.contains("101"));

    // Second execution reuses "get_user" without re-parsing.
    let mut fe2 = encode_bind("", "get_user", &[Some(b"202")]);
    fe2.extend_from_slice(&encode_execute("", 0));
    fe2.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe2, 300).unwrap();

    let mut be2 = encode_tagged(b'2', &[]);
    be2.extend_from_slice(&encode_data_row(&[Some(b"202"), Some(b"b@example.com")]));
    be2.extend_from_slice(&encode_command_complete("SELECT 1"));
    be2.extend_from_slice(&encode_ready_for_query(b'I'));
    let out2 = session.feed_backend(&be2, 305).unwrap();
    let q2 = extract_queries(&out2)[0];

    assert_eq!(q1.sql_fingerprint, q2.sql_fingerprint);
    assert_ne!(q1.meta.params_hmac, q2.meta.params_hmac);
}

#[test]
fn fixture_sqlx_pgx_pipeline_backfills_param_types_from_parameter_description() {
    let mut session = new_test_session("conn-sqlx");
    session
        .feed_frontend(&encode_startup(&[("user", "sqlx")]), 10)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'I'), 11)
        .unwrap();

    // sqlx/pgx commonly pipeline Parse(oids=[0,0]) + Describe(S) + Bind + Execute + Sync in one packet.
    let mut fe = Vec::new();
    fe.extend_from_slice(&encode_parse(
        "sqlx_s_1",
        "SELECT id FROM orders WHERE company_id = $1 AND status = $2",
        &[0, 0],
    ));
    fe.extend_from_slice(&encode_describe(b'S', "sqlx_s_1"));
    fe.extend_from_slice(&encode_bind("", "sqlx_s_1", &[Some(b"7"), Some(b"paid")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_sync());

    // Feed in awkward 5-byte chunks to verify partial framing on session too.
    for chunk in fe.chunks(5) {
        session.feed_frontend(chunk, 500).unwrap();
    }

    let mut be = Vec::new();
    be.extend_from_slice(&encode_tagged(b'1', &[]));
    be.extend_from_slice(&encode_parameter_description(&[23, 25]));
    be.extend_from_slice(&encode_row_description(&[("id", 23)]));
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_data_row(&[Some(b"1")]));
    be.extend_from_slice(&encode_data_row(&[Some(b"2")]));
    be.extend_from_slice(&encode_data_row(&[Some(b"3")]));
    be.extend_from_slice(&encode_command_complete("SELECT 3"));
    be.extend_from_slice(&encode_ready_for_query(b'I'));

    let mut all_out = Vec::new();
    for chunk in be.chunks(7) {
        all_out.extend(session.feed_backend(chunk, 512).unwrap());
    }

    let queries = extract_queries(&all_out);
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].param_types, Some(vec![23, 25]));
    assert_eq!(queries[0].rows_affected, Some(3));
    assert_eq!(
        session.prepared_statement("sqlx_s_1").unwrap().param_types,
        Some(vec![23, 25])
    );
}

#[test]
fn fixture_psycopg_error_in_middle_of_five_execute_pipeline() {
    let mut session = new_test_session("conn-psycopg-pipe");
    session
        .feed_frontend(&encode_startup(&[("user", "psycopg")]), 1)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'T'), 2)
        .unwrap();

    // Pipeline 5 Executes inside a transaction before a single Sync.
    let mut fe = Vec::new();
    fe.extend_from_slice(&encode_parse(
        "s_sel",
        "SELECT id FROM users WHERE id = $1",
        &[23],
    ));
    fe.extend_from_slice(&encode_parse(
        "s_ins",
        "INSERT INTO orders (id, company_id) VALUES ($1, $2)",
        &[23, 23],
    ));
    // Exec 1
    fe.extend_from_slice(&encode_bind("", "s_sel", &[Some(b"1")]));
    fe.extend_from_slice(&encode_execute("", 0));
    // Exec 2
    fe.extend_from_slice(&encode_bind("", "s_sel", &[Some(b"2")]));
    fe.extend_from_slice(&encode_execute("", 0));
    // Exec 3 (will fail!)
    fe.extend_from_slice(&encode_bind("", "s_ins", &[Some(b"1"), Some(b"99")]));
    fe.extend_from_slice(&encode_execute("", 0));
    // Exec 4 (will be skipped by Postgres!)
    fe.extend_from_slice(&encode_bind("", "s_sel", &[Some(b"4")]));
    fe.extend_from_slice(&encode_execute("", 0));
    // Exec 5 (will be skipped by Postgres!)
    fe.extend_from_slice(&encode_bind("", "s_sel", &[Some(b"5")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe, 1_000).unwrap();
    assert_eq!(session.pending_query_count(), 5);

    let mut be = Vec::new();
    be.extend_from_slice(&encode_tagged(b'1', &[]));
    be.extend_from_slice(&encode_tagged(b'1', &[]));
    // Exec 1 OK
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_data_row(&[Some(b"1")]));
    be.extend_from_slice(&encode_command_complete("SELECT 1"));
    // Exec 2 OK
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_data_row(&[Some(b"2")]));
    be.extend_from_slice(&encode_command_complete("SELECT 1"));
    // Exec 3 FAILS; PG skips Exec 4 & Exec 5 and jumps to ReadyForQuery('E')
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_error_or_notice(
        b'E',
        &[
            (b'S', "ERROR"),
            (b'C', "23505"),
            (
                b'M',
                "duplicate key value violates unique constraint \"orders_pkey\"",
            ),
        ],
    ));
    be.extend_from_slice(&encode_ready_for_query(b'E'));

    let out = session.feed_backend(&be, 1_030).unwrap();
    let queries = extract_queries(&out);
    assert_eq!(
        queries.len(),
        3,
        "Exec 4 and 5 must be discarded after ErrorResponse"
    );
    assert_eq!(queries[0].error_message, None);
    assert_eq!(queries[0].rows_affected, Some(1));
    assert_eq!(queries[1].error_message, None);
    assert_eq!(queries[1].rows_affected, Some(1));
    assert_eq!(
        queries[2].error_message.as_deref(),
        Some("[23505] duplicate key value violates unique constraint \"orders_pkey\"")
    );
    assert_eq!(queries[2].tx_state, TxState::Failed);
    assert_eq!(session.tx_state(), TxState::Failed);
    assert_eq!(session.pending_query_count(), 0);

    // Recovery: ROLLBACK + fresh query must pair cleanly with zero skew!
    session
        .feed_frontend(&encode_query("ROLLBACK"), 1_040)
        .unwrap();
    let mut rb = encode_command_complete("ROLLBACK");
    rb.extend_from_slice(&encode_ready_for_query(b'I'));
    let rb_out = session.feed_backend(&rb, 1_042).unwrap();
    assert_eq!(session.tx_state(), TxState::Idle);
    assert_eq!(
        extract_queries(&rb_out)[0].command_tag.as_deref(),
        Some("ROLLBACK")
    );

    session
        .feed_frontend(&encode_query("SELECT 42"), 1_050)
        .unwrap();
    let mut next_be = encode_data_row(&[Some(b"42")]);
    next_be.extend_from_slice(&encode_command_complete("SELECT 1"));
    next_be.extend_from_slice(&encode_ready_for_query(b'I'));
    let next_out = session.feed_backend(&next_be, 1_055).unwrap();
    let q_after = extract_queries(&next_out)[0];
    assert_eq!(q_after.sql_normalized, "select ?");
    assert_eq!(q_after.rows_affected, Some(1));
}

#[test]
fn fixture_portal_suspended_with_max_rows_and_resumed_execute() {
    let mut session = new_test_session("conn-portal");
    session
        .feed_frontend(&encode_startup(&[("user", "pgx")]), 1)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'T'), 2)
        .unwrap();

    // First fetch: max_rows = 2 -> PortalSuspended
    let mut fe1 = encode_parse("big_q", "SELECT id FROM events ORDER BY id", &[]);
    fe1.extend_from_slice(&encode_bind("cur_1", "big_q", &[]));
    fe1.extend_from_slice(&encode_execute("cur_1", 2));
    fe1.extend_from_slice(&encode_flush());
    session.feed_frontend(&fe1, 100).unwrap();

    let mut be1 = encode_tagged(b'1', &[]);
    be1.extend_from_slice(&encode_tagged(b'2', &[]));
    be1.extend_from_slice(&encode_data_row(&[Some(b"1")]));
    be1.extend_from_slice(&encode_data_row(&[Some(b"2")]));
    be1.extend_from_slice(&encode_tagged(b's', &[])); // PortalSuspended
    let out1 = session.feed_backend(&be1, 110).unwrap();
    let q1 = extract_queries(&out1)[0];
    assert_eq!(q1.command_tag.as_deref(), Some("PORTAL SUSPENDED"));
    assert_eq!(q1.rows_affected, Some(2));

    // Second fetch on the SAME portal -> completes with 1 remaining row.
    let mut fe2 = encode_execute("cur_1", 2);
    fe2.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe2, 120).unwrap();

    let mut be2 = encode_data_row(&[Some(b"3")]);
    be2.extend_from_slice(&encode_command_complete("SELECT 1"));
    be2.extend_from_slice(&encode_ready_for_query(b'T'));
    let out2 = session.feed_backend(&be2, 125).unwrap();
    let q2 = extract_queries(&out2)[0];
    assert_eq!(q2.command_tag.as_deref(), Some("SELECT 1"));
    assert_eq!(q2.rows_affected, Some(1));
    assert_eq!(q1.sql_fingerprint, q2.sql_fingerprint);
}

#[test]
fn fixture_copy_in_and_copy_out_recorded_as_single_events_with_byte_counts() {
    let mut session = new_test_session("conn-copy");
    session
        .feed_frontend(&encode_startup(&[("user", "loader")]), 1)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'I'), 2)
        .unwrap();

    // COPY FROM STDIN
    session
        .feed_frontend(&encode_query("COPY metrics (ts, val) FROM STDIN"), 100)
        .unwrap();
    session
        .feed_backend(&encode_copy_response(b'G', 0, &[0, 0]), 101)
        .unwrap();

    let mut copy_fe = encode_copy_data(&[b'a'; 120]);
    copy_fe.extend_from_slice(&encode_copy_data(&[b'b'; 280]));
    copy_fe.extend_from_slice(&encode_copy_done());
    assert!(session.feed_frontend(&copy_fe, 110).unwrap().is_empty());

    let mut copy_be = encode_command_complete("COPY 25");
    copy_be.extend_from_slice(&encode_ready_for_query(b'I'));
    let out = session.feed_backend(&copy_be, 115).unwrap();
    let queries = extract_queries(&out);
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].command_tag.as_deref(), Some("COPY 25"));
    assert_eq!(queries[0].rows_affected, Some(25));
    assert_eq!(queries[0].meta.body_bytes, 400);

    // COPY TO STDOUT
    session
        .feed_frontend(&encode_query("COPY metrics TO STDOUT"), 200)
        .unwrap();
    let mut out_be = encode_copy_response(b'H', 0, &[0, 0]);
    out_be.extend_from_slice(&encode_copy_data(&[b'x'; 512]));
    out_be.extend_from_slice(&encode_copy_data(&[b'y'; 488]));
    out_be.extend_from_slice(&encode_copy_done());
    out_be.extend_from_slice(&encode_command_complete("COPY 50"));
    out_be.extend_from_slice(&encode_ready_for_query(b'I'));
    let out2 = session.feed_backend(&out_be, 220).unwrap();
    let q2 = extract_queries(&out2);
    assert_eq!(q2.len(), 1);
    assert_eq!(q2[0].command_tag.as_deref(), Some("COPY 50"));
    assert_eq!(q2[0].rows_affected, Some(50));
    assert_eq!(q2[0].meta.body_bytes, 1_000);
}

#[test]
fn fixture_cancel_request_and_async_messages_never_break_pairing() {
    let mut main_session = new_test_session("conn-main");
    main_session
        .feed_frontend(&encode_startup(&[("user", "app")]), 1)
        .unwrap();
    let mut be_init = encode_backend_key_data(4242, &[0x11, 0x22, 0x33, 0x44]);
    be_init.extend_from_slice(&encode_ready_for_query(b'I'));
    let init_out = main_session.feed_backend(&be_init, 2).unwrap();
    assert_eq!(
        main_session.backend_key(),
        Some((4242, [0x11, 0x22, 0x33, 0x44].as_slice()))
    );
    assert!(init_out.iter().any(|o| matches!(
        o,
        SessionOutput::BackendKey {
            process_id: 4242,
            ..
        }
    )));

    // Separate cancel connection issues CancelRequest with matching pid + secret_key.
    let mut cancel_session = new_test_session("conn-cancel");
    let cancel_out = cancel_session
        .feed_frontend(&encode_cancel_request(4242, &[0x11, 0x22, 0x33, 0x44]), 50)
        .unwrap();
    assert_eq!(
        cancel_out,
        vec![SessionOutput::CancelRequested {
            process_id: 4242,
            secret_key: vec![0x11, 0x22, 0x33, 0x44],
        }]
    );

    // Interleave NotificationResponse, ParameterStatus, and NoticeResponse mid-query.
    main_session
        .feed_frontend(
            &encode_query(
                "SELECT id FROM orders WHERE id = 1 /*route='%2Fapi%2Forders',traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/",
            ),
            100,
        )
        .unwrap();
    let mut be = Vec::new();
    be.extend_from_slice(&encode_notification(99, "events", "new_order"));
    be.extend_from_slice(&encode_parameter_status("TimeZone", "UTC"));
    be.extend_from_slice(&encode_error_or_notice(
        b'N',
        &[(b'S', "NOTICE"), (b'M', "async notice")],
    ));
    be.extend_from_slice(&encode_data_row(&[Some(b"1")]));
    be.extend_from_slice(&encode_notification(99, "events", "another"));
    be.extend_from_slice(&encode_command_complete("SELECT 1"));
    be.extend_from_slice(&encode_ready_for_query(b'I'));

    let out = main_session.feed_backend(&be, 108).unwrap();
    let queries = extract_queries(&out);
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].rows_affected, Some(1));
    assert_eq!(
        queries[0].traceparent.as_deref(),
        Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    );
    assert_eq!(main_session.server_param("TimeZone"), Some("UTC"));
}

#[test]
fn fixture_params_hmac_matches_across_extended_bind_and_simple_insert() {
    let key = ParamsHmacKey::from_bytes([0x99; 32]);
    assert!(format!("{key:?}").contains("REDACTED"));
    assert!(!format!("{key:?}").contains("99"));

    let analyzer = Arc::new(SqlAnalyzer::new());

    // Extended protocol INSERT via Bind
    let mut ext_sess = PgSession::with_hmac_key("conn-ext", Arc::clone(&analyzer), key.clone());
    ext_sess
        .feed_frontend(&encode_startup(&[("user", "app")]), 1)
        .unwrap();
    ext_sess
        .feed_backend(&encode_ready_for_query(b'I'), 2)
        .unwrap();
    let mut fe_ext = encode_parse(
        "",
        "INSERT INTO orders (company_id, total, note) VALUES ($1, $2, $3)",
        &[23, 23, 25],
    );
    fe_ext.extend_from_slice(&encode_bind(
        "",
        "",
        &[Some(b"42"), Some(b"1999"), Some(b"rush")],
    ));
    fe_ext.extend_from_slice(&encode_execute("", 0));
    fe_ext.extend_from_slice(&encode_sync());
    ext_sess.feed_frontend(&fe_ext, 100).unwrap();
    let mut be_ext = encode_tagged(b'1', &[]);
    be_ext.extend_from_slice(&encode_tagged(b'2', &[]));
    be_ext.extend_from_slice(&encode_command_complete("INSERT 0 1"));
    be_ext.extend_from_slice(&encode_ready_for_query(b'I'));
    let ext_out = ext_sess.feed_backend(&be_ext, 105).unwrap();
    let q_ext = extract_queries(&ext_out)[0];

    // Simple Query INSERT with identical literal values
    let mut simple_sess = PgSession::with_hmac_key("conn-simple", Arc::clone(&analyzer), key);
    simple_sess
        .feed_frontend(&encode_startup(&[("user", "app")]), 1)
        .unwrap();
    simple_sess
        .feed_backend(&encode_ready_for_query(b'I'), 2)
        .unwrap();
    simple_sess
        .feed_frontend(
            &encode_query("INSERT INTO orders (company_id, total, note) VALUES (42, 1999, 'rush')"),
            200,
        )
        .unwrap();
    let mut be_simple = encode_command_complete("INSERT 0 1");
    be_simple.extend_from_slice(&encode_ready_for_query(b'I'));
    let simple_out = simple_sess.feed_backend(&be_simple, 204).unwrap();
    let q_simple = extract_queries(&simple_out)[0];

    // Cross-protocol parity for double-submit detection!
    assert_eq!(q_ext.sql_fingerprint, q_simple.sql_fingerprint);
    assert!(q_ext.meta.params_hmac.is_some());
    assert_eq!(q_ext.meta.params_hmac, q_simple.meta.params_hmac);

    // Different literal value -> different params_hmac
    simple_sess
        .feed_frontend(
            &encode_query("INSERT INTO orders (company_id, total, note) VALUES (42, 2000, 'rush')"),
            300,
        )
        .unwrap();
    let simple_out2 = simple_sess.feed_backend(&be_simple, 304).unwrap();
    let q_simple2 = extract_queries(&simple_out2)[0];
    assert_eq!(q_simple.sql_fingerprint, q_simple2.sql_fingerprint);
    assert_ne!(q_simple.meta.params_hmac, q_simple2.meta.params_hmac);

    // Raw literal values never appear in the stored event
    let dumped = serde_json::to_string(q_simple).unwrap();
    assert!(!dumped.contains("rush"));
    assert!(!dumped.contains("1999"));
}

#[test]
fn fixture_connection_closed_mid_query_marks_pending_aborted() {
    let mut session = new_test_session("conn-abort");
    session
        .feed_frontend(&encode_startup(&[("user", "app")]), 1)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'I'), 2)
        .unwrap();

    // Queue 1 simple query and 2 pipelined extended queries without receiving backend replies.
    let mut fe = encode_query("SELECT pg_sleep(60)");
    fe.extend_from_slice(&encode_parse(
        "s1",
        "UPDATE orders SET status = $1 WHERE id = $2",
        &[],
    ));
    fe.extend_from_slice(&encode_bind("", "s1", &[Some(b"paid"), Some(b"1")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_bind("", "s1", &[Some(b"paid"), Some(b"2")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe, 1_000).unwrap();
    assert_eq!(session.pending_query_count(), 3);

    let aborted_out = session.on_close(1_250);
    let aborted = extract_queries(&aborted_out);
    assert_eq!(aborted.len(), 3);
    for ev in aborted {
        assert_eq!(ev.command_tag.as_deref(), Some("aborted"));
        assert!(
            ev.error_message
                .as_deref()
                .is_some_and(|m| m.contains("aborted"))
        );
        assert_eq!(ev.duration_ms, 250);
    }
    assert_eq!(session.pending_query_count(), 0);
}

#[test]
fn fixture_multi_sync_pipeline_and_empty_query_and_parse_error() {
    let mut session = new_test_session("conn-edge");
    session
        .feed_frontend(&encode_startup(&[("user", "app")]), 1)
        .unwrap();
    session
        .feed_backend(&encode_ready_for_query(b'I'), 2)
        .unwrap();

    // Two Sync batches pipelined back-to-back: [Exec1, Exec2, Sync] + [Exec3, Sync].
    // Exec1 fails -> Exec2 discarded, but Exec3 in the next Sync batch must STILL pair cleanly.
    let mut fe = encode_parse("q1", "SELECT id FROM orders WHERE id = $1", &[23]);
    fe.extend_from_slice(&encode_bind("", "q1", &[Some(b"1")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_bind("", "q1", &[Some(b"2")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_sync());
    fe.extend_from_slice(&encode_bind("", "q1", &[Some(b"3")]));
    fe.extend_from_slice(&encode_execute("", 0));
    fe.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe, 100).unwrap();

    let mut be = encode_tagged(b'1', &[]);
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_error_or_notice(
        b'E',
        &[
            (b'S', "ERROR"),
            (b'C', "22P02"),
            (b'M', "invalid input syntax"),
        ],
    ));
    be.extend_from_slice(&encode_ready_for_query(b'I'));
    // Second batch succeeds!
    be.extend_from_slice(&encode_tagged(b'2', &[]));
    be.extend_from_slice(&encode_data_row(&[Some(b"3")]));
    be.extend_from_slice(&encode_command_complete("SELECT 1"));
    be.extend_from_slice(&encode_ready_for_query(b'I'));

    let out = session.feed_backend(&be, 110).unwrap();
    let qs = extract_queries(&out);
    assert_eq!(qs.len(), 2);
    assert!(
        qs[0]
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("22P02"))
    );
    assert_eq!(qs[1].error_message, None);
    assert_eq!(qs[1].rows_affected, Some(1));
    assert_eq!(session.pending_query_count(), 0);

    // Extended EmptyQueryResponse
    let mut fe_empty = encode_parse("empty", "", &[]);
    fe_empty.extend_from_slice(&encode_bind("", "empty", &[]));
    fe_empty.extend_from_slice(&encode_execute("", 0));
    fe_empty.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe_empty, 200).unwrap();

    let mut be_empty = encode_tagged(b'1', &[]);
    be_empty.extend_from_slice(&encode_tagged(b'2', &[]));
    be_empty.extend_from_slice(&encode_tagged(b'I', &[]));
    be_empty.extend_from_slice(&encode_ready_for_query(b'I'));
    let empty_out = session.feed_backend(&be_empty, 205).unwrap();
    let eqs = extract_queries(&empty_out);
    assert_eq!(eqs.len(), 1);
    assert_eq!(eqs[0].command_tag.as_deref(), Some("EMPTY"));
    assert_eq!(eqs[0].rows_affected, Some(0));

    // Parse-only error without Execute (e.g. syntax error during prepare + Sync)
    let mut fe_bad_parse = encode_parse("bad", "SELEC BROKEN SYNTAX", &[]);
    fe_bad_parse.extend_from_slice(&encode_sync());
    session.feed_frontend(&fe_bad_parse, 300).unwrap();
    let mut be_bad_parse = encode_error_or_notice(
        b'E',
        &[
            (b'S', "ERROR"),
            (b'C', "42601"),
            (b'M', "syntax error at or near \"SELEC\""),
        ],
    );
    be_bad_parse.extend_from_slice(&encode_ready_for_query(b'I'));
    let bp_out = session.feed_backend(&be_bad_parse, 305).unwrap();
    let bp_qs = extract_queries(&bp_out);
    assert_eq!(bp_qs.len(), 1);
    assert!(bp_qs[0].parse_failed);
    assert!(
        bp_qs[0]
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("42601"))
    );
}

#[test]
fn command_tag_row_parsing_covers_all_pg_tags() {
    assert_eq!(parse_command_tag_rows("INSERT 0 1"), Some(1));
    assert_eq!(parse_command_tag_rows("INSERT 0 42"), Some(42));
    assert_eq!(parse_command_tag_rows("SELECT 0"), Some(0));
    assert_eq!(parse_command_tag_rows("SELECT 5001"), Some(5001));
    assert_eq!(parse_command_tag_rows("UPDATE 12"), Some(12));
    assert_eq!(parse_command_tag_rows("DELETE 3"), Some(3));
    assert_eq!(parse_command_tag_rows("MERGE 7"), Some(7));
    assert_eq!(parse_command_tag_rows("COPY 1000"), Some(1000));
    assert_eq!(parse_command_tag_rows("FETCH 10"), Some(10));
    assert_eq!(parse_command_tag_rows("MOVE 5"), Some(5));
    assert_eq!(parse_command_tag_rows("BEGIN"), None);
    assert_eq!(parse_command_tag_rows("COMMIT"), None);
    assert_eq!(parse_command_tag_rows("CREATE TABLE"), None);
}
