//! Comprehensive live proxy integration tests for `vein-pg::{listener, tls, upstream}`.

use async_trait::async_trait;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream as ServerTlsStream};
use vein_core::config::{PgStripChannelBinding, TlsMode};
use vein_core::event::{
    ConnectionStateEvent, EventSink, HttpEvent, QueryEvent, SinkError, TxState,
};
use vein_pg::codec::{
    AuthMessage, BackendDecoder, BackendMessage, CANCEL_REQUEST_CODE, GSSENC_REQUEST_CODE,
    SSL_REQUEST_CODE,
};
use vein_pg::tls::server_name_for_host;
use vein_pg::{
    ClientTlsConfig, DEFAULT_EVENT_CHANNEL_CAPACITY, PgProxyConfig, PgProxyHandle, RedactionMode,
    SCRAM_PLUS_ERROR_MESSAGE, UpstreamTlsVerification, spawn_proxy,
};

#[derive(Default)]
struct RecordingSink {
    queries: Mutex<Vec<QueryEvent>>,
    states: Mutex<Vec<ConnectionStateEvent>>,
}

impl RecordingSink {
    fn queries(&self) -> Vec<QueryEvent> {
        self.queries.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn states(&self) -> Vec<ConnectionStateEvent> {
        self.states.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl EventSink for RecordingSink {
    async fn record_http(&self, _event: HttpEvent) -> Result<(), SinkError> {
        Ok(())
    }

    async fn record_query(&self, event: QueryEvent) -> Result<(), SinkError> {
        if let Ok(mut guard) = self.queries.lock() {
            guard.push(event);
        }
        Ok(())
    }

    async fn record_connection_state(&self, event: ConnectionStateEvent) -> Result<(), SinkError> {
        if let Ok(mut guard) = self.states.lock() {
            guard.push(event);
        }
        Ok(())
    }
}

struct TestCa {
    ca_pem: String,
    ca_key_pem: String,
    ca_der: CertificateDer<'static>,
}

fn generate_test_ca() -> TestCa {
    let Ok(mut params) = CertificateParams::new(Vec::new()) else {
        panic!("valid empty SANs");
    };
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(DnType::CommonName, "Vein Local Development CA");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let Ok(key) = KeyPair::generate() else {
        panic!("generate CA keypair");
    };
    let Ok(cert) = params.self_signed(&key) else {
        panic!("self-sign CA");
    };
    TestCa {
        ca_pem: cert.pem(),
        ca_key_pem: key.serialize_pem(),
        ca_der: cert.der().clone(),
    }
}

fn generate_upstream_tls_identity(sans: Vec<String>) -> (TlsAcceptor, CertificateDer<'static>) {
    let Ok(mut params) = CertificateParams::new(sans) else {
        panic!("valid SANs");
    };
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let Ok(key) = KeyPair::generate() else {
        panic!("generate upstream keypair");
    };
    let Ok(cert) = params.self_signed(&key) else {
        panic!("self-sign upstream cert");
    };
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
    );
    let Ok(server_cfg) = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
    else {
        panic!("build upstream ServerConfig");
    };
    (TlsAcceptor::from(Arc::new(server_cfg)), cert_der)
}

fn build_client_tls_connector(
    ca_der: &CertificateDer<'static>,
    alpn: Option<&[u8]>,
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    if let Err(err) = roots.add(ca_der.clone()) {
        panic!("add test CA root: {err}");
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(proto) = alpn {
        cfg.alpn_protocols = vec![proto.to_vec()];
    }
    TlsConnector::from(Arc::new(cfg))
}

enum MockStream {
    Plain(TcpStream),
    Tls(Box<ServerTlsStream<TcpStream>>),
}

impl AsyncRead for MockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn frame_startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608_u32.to_be_bytes());
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let len = i32::try_from(4 + body.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn frame_code_packet(code: u32) -> [u8; 8] {
    let mut out = [0_u8; 8];
    out[..4].copy_from_slice(&8_i32.to_be_bytes());
    out[4..8].copy_from_slice(&code.to_be_bytes());
    out
}

fn frame_cancel_request(process_id: i32, secret_key: &[u8]) -> Vec<u8> {
    let len = i32::try_from(12 + secret_key.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(12 + secret_key.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    out.extend_from_slice(&process_id.to_be_bytes());
    out.extend_from_slice(secret_key);
    out
}

fn frame_tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = i32::try_from(4 + body.len()).unwrap_or(i32::MAX);
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn frame_simple_query(sql: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    frame_tagged(b'Q', &body)
}

fn frame_parse(stmt: &str, sql: &str, oids: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(stmt.as_bytes());
    body.push(0);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    body.extend_from_slice(&(i16::try_from(oids.len()).unwrap_or(i16::MAX)).to_be_bytes());
    for oid in oids {
        body.extend_from_slice(&oid.to_be_bytes());
    }
    frame_tagged(b'P', &body)
}

fn frame_bind(portal: &str, stmt: &str, params: &[Option<&[u8]>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(portal.as_bytes());
    body.push(0);
    body.extend_from_slice(stmt.as_bytes());
    body.push(0);
    body.extend_from_slice(&0_i16.to_be_bytes());
    body.extend_from_slice(&(i16::try_from(params.len()).unwrap_or(i16::MAX)).to_be_bytes());
    for p in params {
        match p {
            None => body.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                body.extend_from_slice(
                    &(i32::try_from(bytes.len()).unwrap_or(i32::MAX)).to_be_bytes(),
                );
                body.extend_from_slice(bytes);
            }
        }
    }
    body.extend_from_slice(&0_i16.to_be_bytes());
    frame_tagged(b'B', &body)
}

fn frame_execute(portal: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(portal.as_bytes());
    body.push(0);
    body.extend_from_slice(&0_i32.to_be_bytes());
    frame_tagged(b'E', &body)
}

fn frame_sasl_initial_response(mechanism: &str, client_first: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(mechanism.as_bytes());
    body.push(0);
    body.extend_from_slice(&(i32::try_from(client_first.len()).unwrap_or(i32::MAX)).to_be_bytes());
    body.extend_from_slice(client_first);
    frame_tagged(b'p', &body)
}

fn frame_backend_auth_ok() -> Vec<u8> {
    frame_tagged(b'R', &0_i32.to_be_bytes())
}

fn frame_backend_auth_sasl(mechanisms: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&10_i32.to_be_bytes());
    for mech in mechanisms {
        body.extend_from_slice(mech.as_bytes());
        body.push(0);
    }
    body.push(0);
    frame_tagged(b'R', &body)
}

fn frame_backend_key_data(pid: i32, secret: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&pid.to_be_bytes());
    body.extend_from_slice(secret);
    frame_tagged(b'K', &body)
}

fn frame_ready_for_query(tx: u8) -> Vec<u8> {
    frame_tagged(b'Z', &[tx])
}

fn frame_command_complete(tag: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(tag.len() + 1);
    body.extend_from_slice(tag.as_bytes());
    body.push(0);
    frame_tagged(b'C', &body)
}

fn frame_data_row(cols: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(i16::try_from(cols.len()).unwrap_or(i16::MAX)).to_be_bytes());
    for c in cols {
        body.extend_from_slice(&(i32::try_from(c.len()).unwrap_or(i32::MAX)).to_be_bytes());
        body.extend_from_slice(c);
    }
    frame_tagged(b'D', &body)
}

async fn read_next_backend_msg<R: AsyncRead + Unpin>(
    stream: &mut R,
    dec: &mut BackendDecoder,
) -> BackendMessage {
    loop {
        match dec.next_message() {
            Ok(Some(msg)) => return msg,
            Ok(None) => {}
            Err(err) => panic!("backend decode failed: {err}"),
        }
        let mut buf = [0_u8; 4096];
        let n = match stream.read(&mut buf).await {
            Ok(n) => n,
            Err(err) => panic!("read backend failed: {err}"),
        };
        assert!(n > 0, "unexpected EOF waiting for backend message");
        dec.feed(&buf[..n]);
    }
}

async fn read_startup_like<R: AsyncRead + Unpin>(stream: &mut R) -> Option<Vec<u8>> {
    let mut len_buf = [0_u8; 4];
    if stream.read_exact(&mut len_buf).await.is_err() {
        return None;
    }
    let len = usize::try_from(i32::from_be_bytes(len_buf)).ok()?;
    let mut pkt = vec![0_u8; len];
    pkt[..4].copy_from_slice(&len_buf);
    stream.read_exact(&mut pkt[4..]).await.ok()?;
    Some(pkt)
}

type SniLog = Arc<Mutex<Vec<Option<String>>>>;
type CancelLog = Arc<Mutex<Vec<(i32, Vec<u8>)>>>;
type SaslLog = Arc<Mutex<Vec<Vec<u8>>>>;

#[derive(Clone)]
struct MockPgBehavior {
    tls_acceptor: Option<TlsAcceptor>,
    sasl_mechanisms: Vec<String>,
    backend_key: (i32, Vec<u8>),
    expected_sni: Option<String>,
}

impl Default for MockPgBehavior {
    fn default() -> Self {
        Self {
            tls_acceptor: None,
            sasl_mechanisms: Vec::new(),
            backend_key: (4242, vec![1, 2, 3, 4, 5, 6, 7, 8]),
            expected_sni: None,
        }
    }
}

struct MockPgServer {
    addr: SocketAddr,
    ssl_requests: Arc<AtomicUsize>,
    sni_seen: SniLog,
    cancels_received: CancelLog,
    sasl_responses_received: SaslLog,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockPgServer {
    async fn start(behavior: MockPgBehavior) -> Self {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind mock PG listener");
        };
        Self::start_on_listener(listener, behavior).await
    }

    async fn start_on_listener(listener: TcpListener, behavior: MockPgBehavior) -> Self {
        let Ok(addr) = listener.local_addr() else {
            panic!("mock PG local_addr");
        };
        let ssl_requests = Arc::new(AtomicUsize::new(0));
        let sni_seen = Arc::new(Mutex::new(Vec::new()));
        let cancels_received = Arc::new(Mutex::new(Vec::new()));
        let sasl_responses_received = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let ssl_req_c = Arc::clone(&ssl_requests);
        let sni_c = Arc::clone(&sni_seen);
        let cancels_c = Arc::clone(&cancels_received);
        let sasl_c = Arc::clone(&sasl_responses_received);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break; };
                        let _ = tcp.set_nodelay(true);
                        let beh = behavior.clone();
                        let ssl_req = Arc::clone(&ssl_req_c);
                        let sni_log = Arc::clone(&sni_c);
                        let cancels = Arc::clone(&cancels_c);
                        let sasl_log = Arc::clone(&sasl_c);
                        tokio::spawn(async move {
                            handle_mock_pg_conn(tcp, beh, ssl_req, sni_log, cancels, sasl_log).await;
                        });
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            addr,
            ssl_requests,
            sni_seen,
            cancels_received,
            sasl_responses_received,
            shutdown_tx,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

async fn handle_mock_pg_conn(
    tcp: TcpStream,
    beh: MockPgBehavior,
    ssl_requests: Arc<AtomicUsize>,
    sni_seen: SniLog,
    cancels: CancelLog,
    sasl_log: SaslLog,
) {
    let mut stream = MockStream::Plain(tcp);
    loop {
        let Some(pkt) = read_startup_like(&mut stream).await else {
            return;
        };
        let code = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if code == SSL_REQUEST_CODE {
            ssl_requests.fetch_add(1, Ordering::SeqCst);
            if let Some(acceptor) = beh.tls_acceptor.as_ref() {
                if stream.write_all(b"S").await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                let MockStream::Plain(raw_tcp) = stream else {
                    return;
                };
                let Ok(tls) = acceptor.accept(raw_tcp).await else {
                    return;
                };
                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                if let Some(expected) = beh.expected_sni.as_deref() {
                    assert_eq!(sni.as_deref(), Some(expected));
                }
                if let Ok(mut guard) = sni_seen.lock() {
                    guard.push(sni);
                }
                stream = MockStream::Tls(Box::new(tls));
            } else {
                if stream.write_all(b"N").await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            continue;
        }
        if code == CANCEL_REQUEST_CODE {
            let pid = i32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
            let secret = pkt[12..].to_vec();
            if let Ok(mut guard) = cancels.lock() {
                guard.push((pid, secret));
            }
            return;
        }
        if (code >> 16) == 3 {
            break;
        }
        return;
    }

    if !beh.sasl_mechanisms.is_empty() {
        let mechs: Vec<&str> = beh.sasl_mechanisms.iter().map(String::as_str).collect();
        let sasl_msg = frame_backend_auth_sasl(&mechs);
        if stream.write_all(&sasl_msg).await.is_err() {
            return;
        }
        let _ = stream.flush().await;

        let mut hdr = [0_u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let Ok(len) = usize::try_from(i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])) else {
            return;
        };
        let mut body = vec![0_u8; len - 4];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        if let Ok(mut guard) = sasl_log.lock() {
            guard.push(body);
        }
    }

    let mut greeting = Vec::new();
    greeting.extend_from_slice(&frame_backend_auth_ok());
    greeting.extend_from_slice(&frame_backend_key_data(
        beh.backend_key.0,
        &beh.backend_key.1,
    ));
    greeting.extend_from_slice(&frame_ready_for_query(b'I'));
    if stream.write_all(&greeting).await.is_err() {
        return;
    }
    let _ = stream.flush().await;

    loop {
        let mut hdr = [0_u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let tag = hdr[0];
        let Ok(len) = usize::try_from(i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])) else {
            return;
        };
        let mut body = vec![0_u8; len - 4];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        match tag {
            b'Q' => {
                let mut resp = Vec::new();
                resp.extend_from_slice(&frame_data_row(&[b"1"]));
                resp.extend_from_slice(&frame_command_complete("SELECT 1"));
                resp.extend_from_slice(&frame_ready_for_query(b'I'));
                if stream.write_all(&resp).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            b'P' => {
                if stream.write_all(&frame_tagged(b'1', &[])).await.is_err() {
                    return;
                }
            }
            b'B' => {
                if stream.write_all(&frame_tagged(b'2', &[])).await.is_err() {
                    return;
                }
            }
            b'E' => {
                let mut resp = Vec::new();
                resp.extend_from_slice(&frame_data_row(&[b"ok"]));
                resp.extend_from_slice(&frame_command_complete("INSERT 0 1"));
                if stream.write_all(&resp).await.is_err() {
                    return;
                }
            }
            b'S' => {
                if stream
                    .write_all(&frame_ready_for_query(b'I'))
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = stream.flush().await;
            }
            b'X' => return,
            _ => {}
        }
    }
}

async fn start_test_proxy(
    upstream_url: Option<String>,
    tls_mode: TlsMode,
    upstream_verify: UpstreamTlsVerification,
    ca: &TestCa,
) -> (PgProxyHandle, Arc<RecordingSink>, watch::Sender<bool>) {
    start_test_proxy_with_policy(
        upstream_url,
        tls_mode,
        upstream_verify,
        PgStripChannelBinding::Auto,
        ca,
    )
    .await
}

async fn start_test_proxy_with_policy(
    upstream_url: Option<String>,
    tls_mode: TlsMode,
    upstream_verify: UpstreamTlsVerification,
    strip_channel_binding: PgStripChannelBinding,
    ca: &TestCa,
) -> (PgProxyHandle, Arc<RecordingSink>, watch::Sender<bool>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind test proxy listener");
    };
    let sink = Arc::new(RecordingSink::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = match spawn_proxy(
        listener,
        PgProxyConfig {
            upstream_postgres: upstream_url,
            tls_mode,
            upstream_verify,
            client_tls: ClientTlsConfig::CaPem {
                cert_pem: ca.ca_pem.clone(),
                key_pem: ca.ca_key_pem.clone(),
            },
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            redaction_mode: RedactionMode::RedactOnEmit,
            capture_id: None,
            strip_channel_binding,
        },
        Arc::clone(&sink) as Arc<dyn EventSink>,
        shutdown_rx,
    )
    .await
    {
        Ok(h) => h,
        Err(err) => panic!("spawn_proxy failed: {err}"),
    };
    (handle, sink, shutdown_tx)
}

async fn shutdown_proxy(handle: PgProxyHandle, shutdown_tx: watch::Sender<bool>) {
    let _ = shutdown_tx.send(true);
    let _ = handle.task.await;
}

#[tokio::test]
async fn plaintext_upstream_gssenc_rejected_and_extended_query_redacted() {
    let ca = generate_test_ca();
    let upstream = MockPgServer::start(MockPgBehavior::default()).await;
    let url = format!("postgres://app:pw@127.0.0.1:{}/db", upstream.addr.port());
    let (proxy, sink, shutdown_tx) = start_test_proxy(
        Some(url),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();

    // GSSENCRequest -> 'N', then SSLRequest -> 'N'
    tcp.write_all(&frame_code_packet(GSSENC_REQUEST_CODE))
        .await
        .unwrap();
    let mut reply = [0_u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'N');

    tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
        .await
        .unwrap();
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'N');

    tcp.write_all(&frame_startup(&[("user", "app"), ("database", "db")]))
        .await
        .unwrap();
    let mut dec = BackendDecoder::new();
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::Authentication(AuthMessage::Ok)
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::BackendKeyData { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::ReadyForQuery {
            tx_state: TxState::Idle
        }
    ));

    // Extended Query with sensitive bind value (must be redacted in recorded QueryEvent)
    let mut batch = Vec::new();
    batch.extend_from_slice(&frame_parse(
        "s1",
        "INSERT INTO tokens (val) VALUES ($1)",
        &[25],
    ));
    batch.extend_from_slice(&frame_bind("", "s1", &[Some(b"SECRET_BIND_VALUE_XYZ")]));
    batch.extend_from_slice(&frame_execute(""));
    batch.extend_from_slice(&frame_tagged(b'S', &[]));
    tcp.write_all(&batch).await.unwrap();
    tcp.flush().await.unwrap();

    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::ParseComplete
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::BindComplete
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::DataRow { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::CommandComplete { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ));

    tcp.write_all(&frame_tagged(b'X', &[])).await.unwrap();
    drop(tcp);

    shutdown_proxy(proxy, shutdown_tx).await;
    upstream.stop().await;

    let queries = sink.queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].params_redacted, vec!["[REDACTED]"]);
    assert!(queries[0].meta.params_hmac.is_some());
    assert_eq!(queries[0].rows_affected, Some(1));
    assert!(!sink.states().is_empty());
}

#[tokio::test]
async fn tls_require_terminates_client_and_verifies_upstream_sni() {
    let ca = generate_test_ca();
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        expected_sni: Some("localhost".to_owned()),
        ..MockPgBehavior::default()
    })
    .await;

    let url = format!("postgres://app:pw@localhost:{}/db", upstream.addr.port());
    let (proxy, sink, shutdown_tx) = start_test_proxy(
        Some(url),
        TlsMode::Require,
        UpstreamTlsVerification::CustomRoots(vec![up_cert]),
        &ca,
    )
    .await;

    let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
        .await
        .unwrap();
    let mut reply = [0_u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');

    let connector = build_client_tls_connector(&ca.ca_der, None);
    let mut tls = connector
        .connect(server_name_for_host("localhost").unwrap(), tcp)
        .await
        .unwrap();

    tls.write_all(&frame_startup(&[("user", "app")]))
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let mut dec = BackendDecoder::new();
    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::Authentication(AuthMessage::Ok)
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::BackendKeyData { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ));

    tls.write_all(&frame_simple_query("SELECT 1"))
        .await
        .unwrap();
    tls.flush().await.unwrap();

    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::DataRow { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::CommandComplete { .. }
    ));
    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ));

    drop(tls);
    assert_eq!(
        upstream.sni_seen.lock().unwrap().as_slice(),
        &[Some("localhost".to_owned())]
    );

    shutdown_proxy(proxy, shutdown_tx).await;
    upstream.stop().await;
    assert_eq!(sink.queries().len(), 1);
}

#[tokio::test]
async fn auto_tls_caches_probe_once_and_reprobes_after_upstream_failure() {
    let ca = generate_test_ca();
    let upstream_1 = MockPgServer::start(MockPgBehavior::default()).await;
    let port = upstream_1.addr.port();
    let url = format!("postgres://app@127.0.0.1:{port}/db");

    let (proxy, _sink, shutdown_tx) = start_test_proxy(
        Some(url),
        TlsMode::Auto,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    // Connection 1: probes upstream once -> 'N', caches false.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
        tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
            .await
            .unwrap();
        let mut b = [0_u8; 1];
        tcp.read_exact(&mut b).await.unwrap();
        assert_eq!(b[0], b'N');
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        while !matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    assert_eq!(upstream_1.ssl_requests.load(Ordering::SeqCst), 1);

    // Connection 2: cached 'N' -> 0 SSLRequests sent to upstream!
    {
        let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
        tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
            .await
            .unwrap();
        let mut b = [0_u8; 1];
        tcp.read_exact(&mut b).await.unwrap();
        assert_eq!(b[0], b'N');
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        while !matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    assert_eq!(upstream_1.ssl_requests.load(Ordering::SeqCst), 1);

    // Stop upstream to force a connect failure, which invalidates the cached probe.
    upstream_1.stop().await;
    {
        let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        let msg = read_next_backend_msg(&mut tcp, &mut dec).await;
        assert!(matches!(msg, BackendMessage::ErrorResponse(_)));
    }
    assert!(proxy.probe_cache.is_empty());

    // Restart mock upstream on the same port, now accepting SSLRequest ('S').
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["127.0.0.1".to_owned()]);
    let listener_rebound = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let upstream_2 = MockPgServer::start_on_listener(
        listener_rebound,
        MockPgBehavior {
            tls_acceptor: Some(up_acceptor),
            ..MockPgBehavior::default()
        },
    )
    .await;

    // Need a proxy configured with up_cert to complete TLS handshake on the rebound upstream;
    // verify first that re-probe happens and attempts TLS (invalid cert -> ErrorResponse, no downgrade).
    {
        let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
        tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
            .await
            .unwrap();
        let mut b = [0_u8; 1];
        tcp.read_exact(&mut b).await.unwrap();
        // Re-probed upstream and saw 'S'!
        assert_eq!(b[0], b'S');
        let connector = build_client_tls_connector(&ca.ca_der, None);
        let mut tls = connector
            .connect(server_name_for_host("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut dec = BackendDecoder::new();
        // Because upstream cert isn't in webpki-roots, must return ErrorResponse, NEVER downgrade!
        let msg = read_next_backend_msg(&mut tls, &mut dec).await;
        assert!(matches!(msg, BackendMessage::ErrorResponse(_)));
    }
    assert_eq!(upstream_2.ssl_requests.load(Ordering::SeqCst), 1);

    let _ = up_cert;
    shutdown_proxy(proxy, shutdown_tx).await;
    upstream_2.stop().await;
}

#[tokio::test]
async fn direct_tls_0x16_works_against_plaintext_and_tls_upstreams() {
    let ca = generate_test_ca();

    // Case A: Direct TLS -> Plaintext upstream (TlsMode::Disable)
    let plain_upstream = MockPgServer::start(MockPgBehavior::default()).await;
    let plain_url = format!("postgres://app@127.0.0.1:{}/db", plain_upstream.addr.port());
    let (proxy_a, sink_a, shut_a) = start_test_proxy(
        Some(plain_url),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    {
        let tcp = TcpStream::connect(proxy_a.local_addr).await.unwrap();
        let connector = build_client_tls_connector(&ca.ca_der, Some(b"postgresql"));
        let mut tls = connector
            .connect(server_name_for_host("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"postgresql".as_slice())
        );

        tls.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut dec = BackendDecoder::new();
        while !matches!(
            read_next_backend_msg(&mut tls, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
        tls.write_all(&frame_simple_query("SELECT 42"))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut tls, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    assert_eq!(plain_upstream.ssl_requests.load(Ordering::SeqCst), 0);
    shutdown_proxy(proxy_a, shut_a).await;
    plain_upstream.stop().await;
    assert_eq!(sink_a.queries().len(), 1);

    // Case B: Direct TLS -> TLS upstream (TlsMode::Require)
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let tls_upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        ..MockPgBehavior::default()
    })
    .await;
    let tls_url = format!("postgres://app@localhost:{}/db", tls_upstream.addr.port());
    let (proxy_b, sink_b, shut_b) = start_test_proxy(
        Some(tls_url),
        TlsMode::Require,
        UpstreamTlsVerification::CustomRoots(vec![up_cert]),
        &ca,
    )
    .await;

    {
        let tcp = TcpStream::connect(proxy_b.local_addr).await.unwrap();
        let connector = build_client_tls_connector(&ca.ca_der, Some(b"postgresql"));
        let mut tls = connector
            .connect(server_name_for_host("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut dec = BackendDecoder::new();
        while !matches!(
            read_next_backend_msg(&mut tls, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
        tls.write_all(&frame_simple_query("SELECT 99"))
            .await
            .unwrap();
        tls.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut tls, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    assert_eq!(tls_upstream.ssl_requests.load(Ordering::SeqCst), 1);
    shutdown_proxy(proxy_b, shut_b).await;
    tls_upstream.stop().await;
    assert_eq!(sink_b.queries().len(), 1);
}

#[tokio::test]
async fn invalid_upstream_cert_rejected_unless_insecure_upstream_enabled() {
    let ca = generate_test_ca();
    let (up_acceptor, _untrusted_cert) =
        generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        ..MockPgBehavior::default()
    })
    .await;
    let url = format!("postgres://app@localhost:{}/db", upstream.addr.port());

    // 1. Default WebpkiRoots rejects self-signed cert without downgrading
    let (proxy_strict, _sink1, shut1) = start_test_proxy(
        Some(url.clone()),
        TlsMode::Require,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;
    {
        let mut tcp = TcpStream::connect(proxy_strict.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        let msg = read_next_backend_msg(&mut tcp, &mut dec).await;
        let BackendMessage::ErrorResponse(fields) = msg else {
            panic!("expected ErrorResponse on invalid upstream cert, got {msg:?}");
        };
        let formatted = fields.formatted_message();
        assert!(
            formatted.contains("localhost"),
            "unexpected error: {formatted}"
        );
    }
    shutdown_proxy(proxy_strict, shut1).await;

    // 2. Explicit InsecureSkipVerify connects cleanly
    let (proxy_insecure, _sink2, shut2) = start_test_proxy(
        Some(url),
        TlsMode::Require,
        UpstreamTlsVerification::InsecureSkipVerify,
        &ca,
    )
    .await;
    {
        let mut tcp = TcpStream::connect(proxy_insecure.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        while !matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    shutdown_proxy(proxy_insecure, shut2).await;
    upstream.stop().await;
}

#[tokio::test]
async fn scram_sha_256_plus_rejected_and_channel_binding_disable_allowed() {
    let ca = generate_test_ca();

    // Case A: Server offers ONLY SCRAM-SHA-256-PLUS -> rejected immediately
    let plus_only_upstream = MockPgServer::start(MockPgBehavior {
        sasl_mechanisms: vec!["SCRAM-SHA-256-PLUS".to_owned()],
        ..MockPgBehavior::default()
    })
    .await;
    let (proxy_a, _s1, shut_a) = start_test_proxy(
        Some(format!(
            "postgres://app@127.0.0.1:{}/db",
            plus_only_upstream.addr.port()
        )),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;
    {
        let mut tcp = TcpStream::connect(proxy_a.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        let BackendMessage::ErrorResponse(fields) = read_next_backend_msg(&mut tcp, &mut dec).await
        else {
            panic!("expected ErrorResponse when server offers only SCRAM-SHA-256-PLUS");
        };
        assert_eq!(fields.message.as_deref(), Some(SCRAM_PLUS_ERROR_MESSAGE));
        assert!(
            fields
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("SCRAM-SHA-256-PLUS"))
        );
        assert!(
            fields
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("strip_channel_binding"))
        );
    }
    shutdown_proxy(proxy_a, shut_a).await;
    plus_only_upstream.stop().await;

    // Case B & C: Server offers both SCRAM-SHA-256-PLUS and SCRAM-SHA-256
    let dual_upstream = MockPgServer::start(MockPgBehavior {
        sasl_mechanisms: vec!["SCRAM-SHA-256-PLUS".to_owned(), "SCRAM-SHA-256".to_owned()],
        ..MockPgBehavior::default()
    })
    .await;
    let (proxy_b, _s2, shut_b) = start_test_proxy(
        Some(format!(
            "postgres://app@127.0.0.1:{}/db",
            dual_upstream.addr.port()
        )),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    // Client picks SCRAM-SHA-256-PLUS (split across TCP writes!) -> rejected and NOT forwarded!
    {
        let mut tcp = TcpStream::connect(proxy_b.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        assert!(matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::Authentication(AuthMessage::Sasl { .. })
        ));
        let sasl_init = frame_sasl_initial_response(
            "SCRAM-SHA-256-PLUS",
            b"p=tls-server-end-point,,n=app,r=abc",
        );
        tcp.write_all(&sasl_init[..8]).await.unwrap();
        tcp.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        tcp.write_all(&sasl_init[8..]).await.unwrap();
        tcp.flush().await.unwrap();

        let BackendMessage::ErrorResponse(fields) = read_next_backend_msg(&mut tcp, &mut dec).await
        else {
            panic!("expected ErrorResponse when client chooses SCRAM-SHA-256-PLUS");
        };
        assert_eq!(fields.message.as_deref(), Some(SCRAM_PLUS_ERROR_MESSAGE));
        assert!(
            fields
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("SCRAM-SHA-256-PLUS"))
        );
        assert!(
            fields
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("strip_channel_binding"))
        );
        assert!(
            dual_upstream
                .sasl_responses_received
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    // Client sets channel_binding=disable (picks SCRAM-SHA-256) -> succeeds!
    {
        let mut tcp = TcpStream::connect(proxy_b.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        assert!(matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::Authentication(AuthMessage::Sasl { .. })
        ));
        let sasl_init = frame_sasl_initial_response("SCRAM-SHA-256", b"n,,n=app,r=xyz");
        tcp.write_all(&sasl_init).await.unwrap();
        tcp.flush().await.unwrap();

        assert!(matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::Authentication(AuthMessage::Ok)
        ));
        assert!(matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::BackendKeyData { .. }
        ));
        assert!(matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ));
        assert_eq!(
            dual_upstream.sasl_responses_received.lock().unwrap().len(),
            1
        );
    }

    shutdown_proxy(proxy_b, shut_b).await;
    dual_upstream.stop().await;
}

#[tokio::test]
async fn cancel_request_routed_to_matching_upstream() {
    let ca = generate_test_ca();
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let secret = vec![0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        backend_key: (9876, secret.clone()),
        ..MockPgBehavior::default()
    })
    .await;

    let (proxy, _sink, shutdown_tx) = start_test_proxy(
        Some(format!(
            "postgres://app@localhost:{}/db",
            upstream.addr.port()
        )),
        TlsMode::Require,
        UpstreamTlsVerification::CustomRoots(vec![up_cert]),
        &ca,
    )
    .await;

    let mut session_tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    session_tcp
        .write_all(&frame_startup(&[("user", "app")]))
        .await
        .unwrap();
    let mut dec = BackendDecoder::new();
    assert!(matches!(
        read_next_backend_msg(&mut session_tcp, &mut dec).await,
        BackendMessage::Authentication(AuthMessage::Ok)
    ));
    let BackendMessage::BackendKeyData {
        process_id,
        secret_key,
    } = read_next_backend_msg(&mut session_tcp, &mut dec).await
    else {
        panic!("expected BackendKeyData");
    };
    assert_eq!(process_id, 9876);
    assert_eq!(secret_key, secret);
    assert!(matches!(
        read_next_backend_msg(&mut session_tcp, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ));

    // Send CancelRequest on a separate TCP connection while session is alive.
    let mut cancel_tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    cancel_tcp
        .write_all(&frame_cancel_request(9876, &secret))
        .await
        .unwrap();
    cancel_tcp.flush().await.unwrap();
    drop(cancel_tcp);

    // Wait briefly for the async cancel forward to reach mock upstream.
    for _ in 0..50 {
        if !upstream.cancels_received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        upstream.cancels_received.lock().unwrap().as_slice(),
        &[(9876, secret)]
    );
    assert_eq!(proxy.metrics.snapshot().cancel_requests_routed, 1);

    drop(session_tcp);
    shutdown_proxy(proxy, shutdown_tx).await;
    upstream.stop().await;
}

#[tokio::test]
async fn upstream_unreachable_returns_postgres_error_without_leaking_password() {
    let ca = generate_test_ca();
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let url = format!("postgres://app:TOP_SECRET_PASS@127.0.0.1:{dead_port}/db");
    let (proxy, _sink, shutdown_tx) = start_test_proxy(
        Some(url),
        TlsMode::Auto,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
        .await
        .unwrap();
    let mut dec = BackendDecoder::new();
    dec.expect_negotiation_byte();

    let BackendMessage::ErrorResponse(fields) = read_next_backend_msg(&mut tcp, &mut dec).await
    else {
        panic!("expected ErrorResponse when upstream is unreachable");
    };
    let msg = fields.formatted_message();
    assert!(
        msg.contains(&format!("127.0.0.1:{dead_port}")),
        "expected upstream host:port in error: {msg}"
    );
    assert!(!msg.contains("TOP_SECRET_PASS"));

    shutdown_proxy(proxy, shutdown_tx).await;
}

#[tokio::test]
async fn localhost_simple_query_p50_overhead_is_under_one_millisecond() {
    let ca = generate_test_ca();
    let upstream = MockPgServer::start(MockPgBehavior::default()).await;
    let url = format!("postgres://app@127.0.0.1:{}/db", upstream.addr.port());
    let (proxy, sink, shutdown_tx) = start_test_proxy(
        Some(url),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        &ca,
    )
    .await;

    let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(&frame_startup(&[("user", "app")]))
        .await
        .unwrap();
    let mut dec = BackendDecoder::new();
    while !matches!(
        read_next_backend_msg(&mut tcp, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ) {}

    let query_frame = frame_simple_query("SELECT id, name FROM users WHERE id = 42");

    // Measure direct localhost baseline p50 against the same mock PG server.
    let mut direct_tcp = TcpStream::connect(upstream.addr).await.unwrap();
    direct_tcp.set_nodelay(true).unwrap();
    direct_tcp
        .write_all(&frame_startup(&[("user", "app")]))
        .await
        .unwrap();
    let mut direct_dec = BackendDecoder::new();
    while !matches!(
        read_next_backend_msg(&mut direct_tcp, &mut direct_dec).await,
        BackendMessage::ReadyForQuery { .. }
    ) {}
    for _ in 0..5 {
        direct_tcp.write_all(&query_frame).await.unwrap();
        direct_tcp.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut direct_tcp, &mut direct_dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }
    let mut direct_durations = Vec::with_capacity(100);
    for _ in 0..100 {
        let start = Instant::now();
        direct_tcp.write_all(&query_frame).await.unwrap();
        direct_tcp.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut direct_tcp, &mut direct_dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
        direct_durations.push(start.elapsed());
    }
    direct_durations.sort();
    let direct_p50 = direct_durations[direct_durations.len() / 2];
    drop(direct_tcp);

    // Warm up SQL analyzer cache with 5 queries first.
    for _ in 0..5 {
        tcp.write_all(&query_frame).await.unwrap();
        tcp.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
    }

    let mut durations = Vec::with_capacity(100);
    for _ in 0..100 {
        let start = Instant::now();
        tcp.write_all(&query_frame).await.unwrap();
        tcp.flush().await.unwrap();
        while !matches!(
            read_next_backend_msg(&mut tcp, &mut dec).await,
            BackendMessage::ReadyForQuery { .. }
        ) {}
        durations.push(start.elapsed());
    }

    durations.sort();
    let proxied_p50 = durations[durations.len() / 2];
    let overhead_p50 = proxied_p50.saturating_sub(direct_p50);
    eprintln!(
        "localhost simple query p50: direct={direct_p50:?}, proxied={proxied_p50:?}, overhead={overhead_p50:?}"
    );
    assert!(
        overhead_p50 < Duration::from_millis(1),
        "expected p50 overhead < 1ms on localhost, got {overhead_p50:?} (proxied={proxied_p50:?}, direct={direct_p50:?})"
    );

    drop(tcp);
    shutdown_proxy(proxy, shutdown_tx).await;
    upstream.stop().await;
    assert_eq!(sink.queries().len(), 105);
}

#[tokio::test]
async fn proxy_restarts_emit_distinct_query_and_connection_ids() {
    let ca = generate_test_ca();
    let upstream = MockPgServer::start(MockPgBehavior::default()).await;
    let url = format!("postgres://app@127.0.0.1:{}/db", upstream.addr.port());

    let run_once = |url: String| {
        let ca_ref = &ca;
        async move {
            let (proxy, sink, shutdown_tx) = start_test_proxy(
                Some(url),
                TlsMode::Disable,
                UpstreamTlsVerification::WebpkiRoots,
                ca_ref,
            )
            .await;

            let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
            tcp.write_all(&frame_startup(&[("user", "app")]))
                .await
                .unwrap();
            let mut dec = BackendDecoder::new();
            while !matches!(
                read_next_backend_msg(&mut tcp, &mut dec).await,
                BackendMessage::ReadyForQuery { .. }
            ) {}

            tcp.write_all(&frame_simple_query("SELECT 1"))
                .await
                .unwrap();
            tcp.flush().await.unwrap();
            while !matches!(
                read_next_backend_msg(&mut tcp, &mut dec).await,
                BackendMessage::ReadyForQuery { .. }
            ) {}

            drop(tcp);
            shutdown_proxy(proxy, shutdown_tx).await;
            sink.queries()
        }
    };

    let first_queries = run_once(url.clone()).await;
    let second_queries = run_once(url).await;
    upstream.stop().await;

    assert_eq!(first_queries.len(), 1);
    assert_eq!(second_queries.len(), 1);
    assert_ne!(
        first_queries[0].connection_id, second_queries[0].connection_id,
        "connection_id must not collide across proxy restarts"
    );
    assert_ne!(
        first_queries[0].id, second_queries[0].id,
        "query id must not collide across proxy restarts"
    );
}

#[tokio::test]
async fn tls_auto_strips_scram_plus_and_completes_scram_query_end_to_end() {
    let ca = generate_test_ca();
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        sasl_mechanisms: vec!["SCRAM-SHA-256-PLUS".to_owned(), "SCRAM-SHA-256".to_owned()],
        ..MockPgBehavior::default()
    })
    .await;

    let (proxy, sink, shut) = start_test_proxy_with_policy(
        Some(format!(
            "postgres://app@localhost:{}/db",
            upstream.addr.port()
        )),
        TlsMode::Require,
        UpstreamTlsVerification::CustomRoots(vec![up_cert]),
        PgStripChannelBinding::Auto,
        &ca,
    )
    .await;

    let mut tcp = TcpStream::connect(proxy.local_addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
        .await
        .unwrap();
    let mut reply = [0_u8; 1];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], b'S');

    let connector = build_client_tls_connector(&ca.ca_der, None);
    let mut tls = connector
        .connect(server_name_for_host("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(&frame_startup(&[("user", "app")]))
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let mut dec = BackendDecoder::new();
    let BackendMessage::Authentication(AuthMessage::Sasl { mechanisms }) =
        read_next_backend_msg(&mut tls, &mut dec).await
    else {
        panic!("expected AuthenticationSASL");
    };
    assert_eq!(mechanisms, vec!["SCRAM-SHA-256".to_owned()]);

    let sasl_init = frame_sasl_initial_response("SCRAM-SHA-256", b"n,,n=app,r=clientnonce");
    tls.write_all(&sasl_init).await.unwrap();
    tls.flush().await.unwrap();

    assert!(matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::Authentication(AuthMessage::Ok)
    ));
    while !matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ) {}

    tls.write_all(&frame_simple_query("SELECT 42"))
        .await
        .unwrap();
    tls.flush().await.unwrap();
    while !matches!(
        read_next_backend_msg(&mut tls, &mut dec).await,
        BackendMessage::ReadyForQuery { .. }
    ) {}

    drop(tls);
    shutdown_proxy(proxy, shut).await;
    upstream.stop().await;
    assert_eq!(sink.queries().len(), 1);
}

#[tokio::test]
async fn plain_always_strips_and_tls_never_preserves_scram_plus_mechanisms() {
    let ca = generate_test_ca();
    let plain_upstream = MockPgServer::start(MockPgBehavior {
        sasl_mechanisms: vec!["SCRAM-SHA-256".to_owned(), "SCRAM-SHA-256-PLUS".to_owned()],
        ..MockPgBehavior::default()
    })
    .await;

    let (proxy_always, _s1, shut_always) = start_test_proxy_with_policy(
        Some(format!(
            "postgres://app@127.0.0.1:{}/db",
            plain_upstream.addr.port()
        )),
        TlsMode::Disable,
        UpstreamTlsVerification::WebpkiRoots,
        PgStripChannelBinding::Always,
        &ca,
    )
    .await;

    {
        let mut tcp = TcpStream::connect(proxy_always.local_addr).await.unwrap();
        tcp.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        let BackendMessage::Authentication(AuthMessage::Sasl { mechanisms }) =
            read_next_backend_msg(&mut tcp, &mut dec).await
        else {
            panic!("expected AuthenticationSASL");
        };
        assert_eq!(mechanisms, vec!["SCRAM-SHA-256".to_owned()]);
    }
    shutdown_proxy(proxy_always, shut_always).await;
    plain_upstream.stop().await;

    // Never mode preserves SCRAM-SHA-256-PLUS even over TLS.
    let (up_acceptor, up_cert) = generate_upstream_tls_identity(vec!["localhost".to_owned()]);
    let tls_upstream = MockPgServer::start(MockPgBehavior {
        tls_acceptor: Some(up_acceptor),
        sasl_mechanisms: vec!["SCRAM-SHA-256-PLUS".to_owned(), "SCRAM-SHA-256".to_owned()],
        ..MockPgBehavior::default()
    })
    .await;

    let (proxy_never, _s2, shut_never) = start_test_proxy_with_policy(
        Some(format!(
            "postgres://app@localhost:{}/db",
            tls_upstream.addr.port()
        )),
        TlsMode::Require,
        UpstreamTlsVerification::CustomRoots(vec![up_cert]),
        PgStripChannelBinding::Never,
        &ca,
    )
    .await;

    {
        let mut tcp = TcpStream::connect(proxy_never.local_addr).await.unwrap();
        tcp.write_all(&frame_code_packet(SSL_REQUEST_CODE))
            .await
            .unwrap();
        let mut reply = [0_u8; 1];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], b'S');
        let connector = build_client_tls_connector(&ca.ca_der, None);
        let mut tls = connector
            .connect(server_name_for_host("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(&frame_startup(&[("user", "app")]))
            .await
            .unwrap();
        let mut dec = BackendDecoder::new();
        let BackendMessage::Authentication(AuthMessage::Sasl { mechanisms }) =
            read_next_backend_msg(&mut tls, &mut dec).await
        else {
            panic!("expected AuthenticationSASL");
        };
        assert_eq!(
            mechanisms,
            vec!["SCRAM-SHA-256-PLUS".to_owned(), "SCRAM-SHA-256".to_owned()]
        );
    }
    shutdown_proxy(proxy_never, shut_never).await;
    tls_upstream.stop().await;
}
