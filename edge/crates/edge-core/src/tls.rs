//! TLS configuration using `rustls` with the `ring` crypto provider (zero `aws-lc-rs`),
//! `rustls-platform-verifier` for OS trust stores, and custom `ServerCertVerifier` for
//! leaf X.509 SPKI SHA-256 certificate pinning.

use std::fmt;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme};
use rustls_platform_verifier::Verifier as PlatformVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::error::{EdgeError, EdgeResult};

static RING_PROVIDER_INIT: Once = Once::new();

/// Ensures the `rustls` process-global default `CryptoProvider` is explicitly `ring`.
/// (`ring` is explicitly required by architecture policy to avoid `aws-lc-rs` C/CMake builds.)
#[allow(deprecated)]
pub fn ensure_ring_crypto_provider() -> Arc<CryptoProvider> {
    RING_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Normalizes a human- or server-supplied SPKI SHA-256 fingerprint into 64 lowercase hex chars.
/// Accepts optional `sha256:` prefix, colon-separated hex, raw hex, or 32-byte standard base64.
pub fn normalize_spki_fingerprint(raw: &str) -> EdgeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EdgeError::InvalidConfig(
            "SPKI SHA-256 fingerprint must not be empty".to_string(),
        ));
    }
    let stripped = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim();

    if stripped.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
        let hex_only: String = stripped
            .chars()
            .filter(|c| *c != ':')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if hex_only.len() == 64 {
            return Ok(hex_only);
        }
    }

    if let Ok(decoded) = BASE64.decode(stripped)
        && decoded.len() == 32
    {
        return Ok(hex::encode(decoded));
    }

    Err(EdgeError::InvalidConfig(format!(
        "invalid SPKI SHA-256 fingerprint: '{raw}'"
    )))
}

/// Computes the lowercase hex SHA-256 digest of the DER-encoded SubjectPublicKeyInfo (SPKI)
/// from an X.509 certificate in DER format.
pub fn compute_cert_spki_sha256(cert_der: &[u8]) -> EdgeResult<String> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| EdgeError::Tls(format!("failed to parse X.509 certificate: {e}")))?;
    let spki_der = cert.public_key().raw;
    let digest = Sha256::digest(spki_der);
    Ok(hex::encode(digest))
}

/// Computes the lowercase hex SHA-256 digest of the entire DER-encoded X.509 certificate.
pub fn compute_cert_sha256(cert_der: &[u8]) -> String {
    hex::encode(Sha256::digest(cert_der))
}

/// Read-only inspection result for a remote HTTPS server's leaf certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCertInspectionResult {
    pub origin: String,
    pub hostname: String,
    pub port: u16,
    pub subject: String,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_alt_name: Option<String>,
    pub valid_from: String,
    pub valid_to: String,
    pub fingerprint256: String,
    pub spki_sha256: String,
    pub self_signed: bool,
    pub hostname_match: bool,
}

#[derive(Debug)]
struct SpkiPinMismatchMarker {
    expected: String,
    actual: String,
}

impl fmt::Display for SpkiPinMismatchMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TLS SPKI fingerprint mismatch (expected {}, got {})",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for SpkiPinMismatchMarker {}

/// Custom `rustls` `ServerCertVerifier` that strictly pins the leaf certificate's SPKI SHA-256
/// inside the TLS handshake BEFORE any HTTP request bytes or Bearer tokens are transmitted.
#[derive(Debug)]
pub struct SpkiPinningVerifier {
    expected_spki_bytes: [u8; 32],
    expected_spki_hex: String,
    provider: Arc<CryptoProvider>,
}

impl SpkiPinningVerifier {
    pub fn new(expected_spki: &str) -> EdgeResult<Self> {
        let normalized = normalize_spki_fingerprint(expected_spki)?;
        let decoded = hex::decode(&normalized)
            .map_err(|e| EdgeError::InvalidConfig(format!("invalid SPKI hex: {e}")))?;
        let mut expected_spki_bytes = [0u8; 32];
        expected_spki_bytes.copy_from_slice(&decoded);
        Ok(Self {
            expected_spki_bytes,
            expected_spki_hex: normalized,
            provider: ensure_ring_crypto_provider(),
        })
    }

    pub fn expected_spki_hex(&self) -> &str {
        &self.expected_spki_hex
    }
}

impl ServerCertVerifier for SpkiPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let (_, cert) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let actual_digest = Sha256::digest(cert.public_key().raw);
        let matches: bool = actual_digest
            .as_slice()
            .ct_eq(&self.expected_spki_bytes)
            .into();
        if !matches {
            return Err(TlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(SpkiPinMismatchMarker {
                    expected: self.expected_spki_hex.clone(),
                    actual: hex::encode(actual_digest),
                })),
            )));
        }
        let now_secs = i64::try_from(now.as_secs())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::Expired))?;
        let validity = cert.validity();
        if now_secs < validity.not_before.timestamp() {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_secs > validity.not_after.timestamp() {
            return Err(TlsError::InvalidCertificate(CertificateError::Expired));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` backed by the `ring` crypto provider.
///
/// - When `pinned_spki_sha256` is `Some`, uses `SpkiPinningVerifier` so self-signed or
///   private-CA deployments are verified purely by their pinned leaf SPKI SHA-256.
/// - When `None`, uses `rustls-platform-verifier` (OS native trust store).
pub fn build_rustls_client_config(
    pinned_spki_sha256: Option<&str>,
) -> EdgeResult<Arc<ClientConfig>> {
    let provider = ensure_ring_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| EdgeError::Tls(format!("failed to initialize rustls protocols: {e}")))?;

    let config = match pinned_spki_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => {
            let verifier = Arc::new(SpkiPinningVerifier::new(pin)?);
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
        None => {
            let verifier = PlatformVerifier::new(provider).map_err(|e| {
                EdgeError::Tls(format!("failed to initialize platform TLS verifier: {e}"))
            })?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
        }
    };

    Ok(Arc::new(config))
}

/// Builds a pooled `reqwest::Client` configured with `rustls` (`ring`) and optional SPKI pinning.
/// Disables automatic HTTP redirects when `disable_redirects` is true (important for SSRF guards).
pub fn build_http_client(
    pinned_spki_sha256: Option<&str>,
    timeout: Duration,
    disable_redirects: bool,
) -> EdgeResult<reqwest::Client> {
    let tls_config = build_rustls_client_config(pinned_spki_sha256)?;
    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls_config).clone())
        .timeout(timeout)
        .pool_max_idle_per_host(8)
        .user_agent(concat!("FDBase-Edge/", env!("CARGO_PKG_VERSION")));

    if disable_redirects {
        builder = builder.redirect(reqwest::redirect::Policy::none());
    }

    builder
        .build()
        .map_err(|e| EdgeError::Tls(format!("failed to build reqwest client: {e}")))
}

/// Builds a `tokio_tungstenite::Connector` backed by `rustls` (`ring`) and optional SPKI pinning.
pub fn build_ws_connector(
    pinned_spki_sha256: Option<&str>,
) -> EdgeResult<tokio_tungstenite::Connector> {
    let tls_config = build_rustls_client_config(pinned_spki_sha256)?;
    Ok(tokio_tungstenite::Connector::Rustls(tls_config))
}

#[derive(Debug)]
struct InspectionCaptureVerifier {
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InspectionCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Ok(mut guard) = self.captured_leaf.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Pure read-only TLS certificate inspector for HTTPS servers.
/// Sends ZERO HTTP bytes and ZERO credentials; disconnects immediately after TLS handshake.
pub async fn inspect_server_tls_certificate(
    origin_or_url: &str,
    timeout: Duration,
) -> EdgeResult<ServerCertInspectionResult> {
    let parsed = Url::parse(origin_or_url.trim())
        .map_err(|e| EdgeError::InvalidConfig(format!("invalid server URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(EdgeError::InvalidConfig(format!(
            "TLS certificate inspection requires https://, got '{}'",
            parsed.scheme()
        )));
    }
    let hostname = parsed
        .host_str()
        .ok_or_else(|| EdgeError::InvalidConfig("server URL missing hostname".to_string()))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let origin = parsed.origin().ascii_serialization();

    let captured = Arc::new(Mutex::new(None::<Vec<u8>>));
    let provider = ensure_ring_crypto_provider();
    let verifier = Arc::new(InspectionCaptureVerifier {
        captured_leaf: captured.clone(),
        provider: provider.clone(),
    });
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EdgeError::Tls(format!("rustls builder failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let sni_host = hostname
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&hostname);
    let server_name = ServerName::try_from(sni_host.to_string())
        .map_err(|e| EdgeError::Tls(format!("invalid TLS server name '{sni_host}': {e}")))?;

    let addr = format!("{hostname}:{port}");
    let connector = TlsConnector::from(Arc::new(tls_config));
    let tls_stream = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(&addr).await.map_err(EdgeError::Io)?;
        connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| EdgeError::Tls(format!("TLS handshake failed: {e}")))
    })
    .await
    .map_err(|_| EdgeError::Timeout("TLS certificate inspection timed out".to_string()))??;

    // Immediately drop TLS stream without sending a single HTTP byte.
    drop(tls_stream);

    let cert_der = captured
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| EdgeError::Tls("remote server did not present a TLS certificate".into()))?;

    parse_cert_inspection_result(&origin, sni_host, port, &cert_der)
}

/// Parses raw leaf DER certificate bytes into a `ServerCertInspectionResult`.
pub fn parse_cert_inspection_result(
    origin: &str,
    hostname: &str,
    port: u16,
    cert_der: &[u8],
) -> EdgeResult<ServerCertInspectionResult> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| EdgeError::Tls(format!("failed to parse X.509 certificate: {e}")))?;
    let spki_sha256 = compute_cert_spki_sha256(cert_der)?;
    let fingerprint256 = compute_cert_sha256(cert_der);
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let self_signed = subject == issuer;
    let valid_from = cert.validity().not_before.to_rfc2822().unwrap_or_default();
    let valid_to = cert.validity().not_after.to_rfc2822().unwrap_or_default();

    let mut san_entries = Vec::new();
    let mut hostname_match = false;
    let host_lower = hostname.to_ascii_lowercase();

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => {
                    san_entries.push(format!("DNS:{dns}"));
                    if dns_matches(&host_lower, &dns.to_ascii_lowercase()) {
                        hostname_match = true;
                    }
                }
                GeneralName::IPAddress(ip_bytes) => {
                    let ip_str = format_ip_bytes(ip_bytes);
                    san_entries.push(format!("IP:{ip_str}"));
                    if ip_str.eq_ignore_ascii_case(&host_lower)
                        || format!("[{ip_str}]").eq_ignore_ascii_case(&host_lower)
                    {
                        hostname_match = true;
                    }
                }
                _ => {}
            }
        }
    }

    if !hostname_match {
        for cn in cert.subject().iter_common_name() {
            if let Ok(cn_str) = cn.as_str()
                && dns_matches(&host_lower, &cn_str.to_ascii_lowercase())
            {
                hostname_match = true;
            }
        }
    }

    let subject_alt_name = if san_entries.is_empty() {
        None
    } else {
        Some(san_entries.join(", "))
    };

    Ok(ServerCertInspectionResult {
        origin: origin.to_string(),
        hostname: hostname.to_string(),
        port,
        subject,
        issuer,
        subject_alt_name,
        valid_from,
        valid_to,
        fingerprint256,
        spki_sha256,
        self_signed,
        hostname_match,
    })
}

fn dns_matches(hostname: &str, pattern: &str) -> bool {
    if hostname == pattern {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("*.")
        && let Some(idx) = hostname.find('.')
    {
        return &hostname[idx + 1..] == rest;
    }
    false
}

fn format_ip_bytes(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
        16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            std::net::Ipv6Addr::from(arr).to_string()
        }
        _ => hex::encode(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn normalize_spki_accepts_hex_colon_prefix_and_base64() {
        let raw_bytes = [0xab_u8; 32];
        let expected = hex::encode(raw_bytes);
        assert_eq!(normalize_spki_fingerprint(&expected).unwrap(), expected);
        assert_eq!(
            normalize_spki_fingerprint(&format!("sha256:{expected}")).unwrap(),
            expected
        );
        let b64 = BASE64.encode(raw_bytes);
        assert_eq!(normalize_spki_fingerprint(&b64).unwrap(), expected);
        assert!(normalize_spki_fingerprint("not-valid-pin").is_err());
    }

    #[tokio::test]
    async fn spki_pinning_accepts_matching_cert_and_rejects_mismatch() {
        let provider = ensure_ring_crypto_provider();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = certified.cert.der().to_vec();
        let key_der = certified.signing_key.serialize_der();
        let expected_spki = compute_cert_spki_sha256(&cert_der).unwrap();

        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap(),
            )
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(stream).await {
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        // 1. Inspect cert read-only
        let inspected = inspect_server_tls_certificate(
            &format!("https://127.0.0.1:{}", addr.port()),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(inspected.spki_sha256, expected_spki);
        assert!(inspected.self_signed);

        // 2. Connect with matching pin succeeds
        let matching_cfg = build_rustls_client_config(Some(&expected_spki)).unwrap();
        let connector = TlsConnector::from(matching_cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        assert!(connector.connect(sni.clone(), tcp).await.is_ok());

        // 3. Connect with wrong pin fails during TLS handshake BEFORE any HTTP bytes
        let wrong_pin = "00".repeat(32);
        let mismatch_cfg = build_rustls_client_config(Some(&wrong_pin)).unwrap();
        let bad_connector = TlsConnector::from(mismatch_cfg);
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        assert!(bad_connector.connect(sni, tcp2).await.is_err());

        server_task.abort();
    }

    #[test]
    fn spki_pinning_verifies_leaf_validity_period() {
        let make_cert = |start_year: i32, end_year: i32| -> (CertificateDer<'static>, String) {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.not_before = rcgen::date_time_ymd(start_year, 1, 1);
            params.not_after = rcgen::date_time_ymd(end_year, 1, 1);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let der = cert.der().to_vec();
            let spki = compute_cert_spki_sha256(&der).unwrap();
            (CertificateDer::from(der), spki)
        };

        let sni = ServerName::try_from("localhost").unwrap();
        let now = UnixTime::now();

        // 1. Expired cert MUST be rejected even when SPKI matches
        let (expired_der, expired_spki) = make_cert(2020, 2021);
        let expired_verifier = SpkiPinningVerifier::new(&expired_spki).unwrap();
        let expired_res =
            expired_verifier.verify_server_cert(&expired_der, &[], &sni, &[], now);
        assert!(
            matches!(
                expired_res,
                Err(TlsError::InvalidCertificate(CertificateError::Expired))
            ),
            "expected Expired error, got {expired_res:?}"
        );

        // 2. Not-yet-valid cert MUST be rejected even when SPKI matches
        let (future_der, future_spki) = make_cert(2090, 2095);
        let future_verifier = SpkiPinningVerifier::new(&future_spki).unwrap();
        let future_res = future_verifier.verify_server_cert(&future_der, &[], &sni, &[], now);
        assert!(
            matches!(
                future_res,
                Err(TlsError::InvalidCertificate(CertificateError::NotValidYet))
            ),
            "expected NotValidYet error, got {future_res:?}"
        );

        // 3. Currently valid cert with matching SPKI MUST succeed
        let (valid_der, valid_spki) = make_cert(2020, 2095);
        let valid_verifier = SpkiPinningVerifier::new(&valid_spki).unwrap();
        assert!(
            valid_verifier
                .verify_server_cert(&valid_der, &[], &sni, &[], now)
                .is_ok()
        );
    }
}
