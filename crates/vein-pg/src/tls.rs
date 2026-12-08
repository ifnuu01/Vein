//! TLS termination (client → Vein) and upstream TLS client configuration (Vein → Postgres).
//!
//! Client-side TLS signs an ephemeral leaf certificate for `localhost`, `127.0.0.1`,
//! and `::1` using the global Vein CA (`~/.vein/ca.pem` + `ca.key`).
//! Upstream TLS uses `rustls` with SNI set to the configured upstream host and
//! verifies certificates against Mozilla roots via `webpki-roots` unless
//! `--insecure-upstream` is explicitly requested.

use chrono::{Datelike, Duration as ChronoDuration, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::warn;

/// Errors produced when loading CA material or constructing TLS configurations.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed to read CA file `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse PEM certificate: {0}")]
    PemParse(String),
    #[error("failed to generate or sign leaf TLS certificate: {0}")]
    CertGen(#[from] rcgen::Error),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("invalid upstream TLS server name `{host}`: {source}")]
    InvalidServerName {
        host: String,
        #[source]
        source: rustls::pki_types::InvalidDnsNameError,
    },
}

/// Source of the local CA certificate and private key used to sign Vein's leaf certificate.
#[derive(Clone)]
pub enum ClientTlsConfig {
    /// Load CA cert and key PEM files from disk (`~/.vein/ca.pem` + `ca.key`).
    CaFiles {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Pre-loaded CA certificate and private key PEM strings.
    CaPem { cert_pem: String, key_pem: String },
}

impl fmt::Debug for ClientTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaFiles {
                cert_path,
                key_path,
            } => f
                .debug_struct("CaFiles")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
            Self::CaPem { .. } => f
                .debug_struct("CaPem")
                .field("cert_pem", &"[PEM]")
                .field("key_pem", &"[REDACTED]")
                .finish(),
        }
    }
}

impl ClientTlsConfig {
    /// Loads the CA certificate and private key PEM strings asynchronously.
    pub async fn load_identity(&self) -> Result<LocalCaIdentity, TlsError> {
        match self {
            Self::CaFiles {
                cert_path,
                key_path,
            } => {
                let cert_pem = tokio::fs::read_to_string(cert_path)
                    .await
                    .map_err(|source| TlsError::Io {
                        path: cert_path.clone(),
                        source,
                    })?;
                let key_pem = tokio::fs::read_to_string(key_path)
                    .await
                    .map_err(|source| TlsError::Io {
                        path: key_path.clone(),
                        source,
                    })?;
                LocalCaIdentity::from_ca_pem(&cert_pem, &key_pem)
            }
            Self::CaPem { cert_pem, key_pem } => LocalCaIdentity::from_ca_pem(cert_pem, key_pem),
        }
    }
}

/// Signed local leaf TLS identity ready to terminate client `SSLRequest` and Direct TLS.
#[derive(Clone)]
pub struct LocalCaIdentity {
    acceptor: TlsAcceptor,
    leaf_cert_der: CertificateDer<'static>,
    ca_cert_der: CertificateDer<'static>,
}

impl fmt::Debug for LocalCaIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCaIdentity")
            .field("sans", &["localhost", "127.0.0.1", "::1"])
            .finish_non_exhaustive()
    }
}

impl LocalCaIdentity {
    /// Generates a leaf certificate (`localhost`, `127.0.0.1`, `::1`) signed by the provided CA.
    pub fn from_ca_pem(ca_cert_pem: &str, ca_key_pem: &str) -> Result<Self, TlsError> {
        let parsed_ca =
            pem::parse(ca_cert_pem).map_err(|err| TlsError::PemParse(err.to_string()))?;
        if parsed_ca.tag() != "CERTIFICATE" {
            return Err(TlsError::PemParse(format!(
                "expected CERTIFICATE PEM block, got `{}`",
                parsed_ca.tag()
            )));
        }
        let ca_cert_der = CertificateDer::from(parsed_ca.into_contents());
        let ca_key = KeyPair::from_pem(ca_key_pem)?;

        // Reconstruct the issuer parameters matching `vein-cli/src/ca.rs`.
        let mut ca_params = CertificateParams::new(Vec::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Vein Local Development CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key)?;

        let mut leaf_params = CertificateParams::new(vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "::1".to_owned(),
        ])?;
        leaf_params.is_ca = IsCa::NoCa;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "localhost");
        leaf_params.distinguished_name = dn;
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;

        let now = Utc::now();
        let (nb_y, nb_m, nb_d) = ymd_parts(now - ChronoDuration::days(1));
        let (na_y, na_m, na_d) = ymd_parts(now + ChronoDuration::days(365));
        leaf_params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
        leaf_params.not_after = rcgen::date_time_ymd(na_y, na_m, na_d);

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key)?;
        let leaf_cert_der = leaf_cert.der().clone();
        let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert_der.clone(), ca_cert_der.clone()],
                leaf_key_der,
            )?;
        // Support PostgreSQL 17 Direct TLS ALPN while still accepting clients without ALPN.
        server_config.alpn_protocols = vec![b"postgresql".to_vec()];

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            leaf_cert_der,
            ca_cert_der,
        })
    }

    /// Returns the `tokio_rustls` acceptor for terminating client TLS connections.
    #[must_use]
    pub fn acceptor(&self) -> &TlsAcceptor {
        &self.acceptor
    }

    /// Returns the DER-encoded leaf certificate bytes.
    #[must_use]
    pub const fn leaf_cert_der(&self) -> &CertificateDer<'static> {
        &self.leaf_cert_der
    }

    /// Returns the DER-encoded CA certificate bytes.
    #[must_use]
    pub const fn ca_cert_der(&self) -> &CertificateDer<'static> {
        &self.ca_cert_der
    }
}

/// Certificate verification policy for Vein → upstream PostgreSQL TLS connections.
#[derive(Debug, Clone, Default)]
pub enum UpstreamTlsVerification {
    /// Standard verification against Mozilla CA trust anchors (`webpki-roots`).
    #[default]
    WebpkiRoots,
    /// Verification against caller-provided root certificates (for tests or private CAs).
    CustomRoots(Vec<CertificateDer<'static>>),
    /// Skip certificate verification (`--insecure-upstream`). Never enabled implicitly.
    InsecureSkipVerify,
}

/// Builds a `tokio_rustls::TlsConnector` for upstream PostgreSQL TLS handshakes.
pub fn build_upstream_connector(
    verification: &UpstreamTlsVerification,
) -> Result<TlsConnector, TlsError> {
    let config = match verification {
        UpstreamTlsVerification::WebpkiRoots => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        UpstreamTlsVerification::CustomRoots(certs) => {
            let mut roots = RootCertStore::empty();
            for cert in certs {
                roots.add(cert.clone())?;
            }
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        UpstreamTlsVerification::InsecureSkipVerify => {
            warn!(
                "upstream PostgreSQL TLS certificate verification is DISABLED (--insecure-upstream)"
            );
            let builder = ClientConfig::builder();
            let provider = CryptoProvider::get_default().ok_or_else(|| {
                TlsError::Rustls(rustls::Error::General(
                    "no rustls crypto provider configured".to_owned(),
                ))
            })?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier::new(
                    provider.signature_verification_algorithms,
                )))
                .with_no_client_auth()
        }
    };

    Ok(TlsConnector::from(Arc::new(config)))
}

/// Converts an upstream host string into a `rustls` SNI [`ServerName`].
pub fn server_name_for_host(host: &str) -> Result<ServerName<'static>, TlsError> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(trimmed.to_owned()).map_err(|source| TlsError::InvalidServerName {
        host: host.to_owned(),
        source,
    })
}

fn ymd_parts(dt: chrono::DateTime<Utc>) -> (i32, u8, u8) {
    let month = u8::try_from(dt.month()).unwrap_or(1).clamp(1, 12);
    let day = u8::try_from(dt.day()).unwrap_or(1).clamp(1, 28);
    (dt.year(), month, day)
}

#[derive(Debug)]
struct InsecureServerCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl InsecureServerCertVerifier {
    const fn new(algs: WebPkiSupportedAlgorithms) -> Self {
        Self { algs }
    }
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn generate_test_ca_pem() -> (String, String) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(DnType::CommonName, "Vein Local Development CA");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn parses_server_names_for_domains_and_ips() {
        assert!(matches!(
            server_name_for_host("ep-xxx.neon.tech").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            server_name_for_host("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name_for_host("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(server_name_for_host("").is_err());
    }

    #[tokio::test]
    async fn leaf_cert_validates_against_ca_for_localhost_ipv4_and_ipv6() {
        let (ca_pem, ca_key_pem) = generate_test_ca_pem();
        let identity = LocalCaIdentity::from_ca_pem(&ca_pem, &ca_key_pem).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(identity.ca_cert_der().clone()).unwrap();
        let client_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_cfg);

        for san in ["localhost", "127.0.0.1", "::1"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = identity.acceptor().clone();

            let server_task = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = [0_u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                tls.write_all(b"pong").await.unwrap();
                tls.flush().await.unwrap();
            });

            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let server_name = server_name_for_host(san).unwrap();
            let mut tls = connector.connect(server_name, tcp).await.unwrap();
            tls.write_all(b"ping").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = [0_u8; 4];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn loads_ca_files_asynchronously() {
        let (ca_pem, ca_key_pem) = generate_test_ca_pem();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("ca.pem");
        let key_path = dir.path().join("ca.key");
        tokio::fs::write(&cert_path, &ca_pem).await.unwrap();
        tokio::fs::write(&key_path, &ca_key_pem).await.unwrap();

        let cfg = ClientTlsConfig::CaFiles {
            cert_path,
            key_path,
        };
        let identity = cfg.load_identity().await.unwrap();
        assert!(!identity.leaf_cert_der().is_empty());
    }
}
