use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
        SignatureScheme,
        client::danger::HandshakeSignatureValid,
        crypto::{
            CryptoProvider, WebPkiSupportedAlgorithms,
            aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES, kx_group},
            verify_tls12_signature, verify_tls13_signature,
        },
        pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
        server::{
            ClientHello, EchKeySource, EchServerConfig, EchServerKey, ParsedCertificate,
            ResolvesServerCert, WebPkiClientVerifier,
            danger::{ClientCertVerified, ClientCertVerifier},
        },
        sign::{CertifiedKey, SingleCertAndKey},
    },
};

use crate::{outbound::tls_material, tunnel::tls_cbc};

#[derive(Hash)]
pub(crate) struct Options<'a> {
    pub certificate: &'a str,
    pub private_key: &'a str,
    pub client_auth_type: &'a str,
    pub client_auth_cert: &'a str,
    /// mihomo's `ech-key`: a PEM `ECH KEYS` block or a file holding one. Only used with a
    /// certificate.
    pub ech_key: &'a str,
}

/// 握手是否协商出 HTTP/2。
pub(super) fn is_http2<Io>(stream: &tokio_rustls::server::TlsStream<Io>) -> bool {
    stream.get_ref().1.alpn_protocol() == Some(b"h2")
}

impl Options<'_> {
    pub fn acceptor(self, directory: &Path, alpn: Vec<Vec<u8>>) -> io::Result<Option<TlsAcceptor>> {
        Ok(self
            .config(directory, alpn)?
            .map(|config| TlsAcceptor::from(Arc::new(config))))
    }

    pub fn config(&self, directory: &Path, alpn: Vec<Vec<u8>>) -> io::Result<Option<ServerConfig>> {
        if self.certificate.is_empty()
            && self.private_key.is_empty()
            && self.client_auth_type.is_empty()
            && self.client_auth_cert.is_empty()
        {
            return Ok(None);
        }
        let mut provider = default_provider();
        tls_cbc::plain::enable(&mut provider, tls_cbc::GO_DEFAULTS);
        // Go's order, without the groups that the provider lacks.
        provider.kx_groups = vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        let provider = Arc::new(provider);
        let verifier = self.verifier(directory, &provider)?;
        let (certificate, private_key) = match (self.certificate, self.private_key) {
            ("", "") if verifier.offer_client_auth() => {
                return Err(invalid("client-auth requires a TLS certificate"));
            }
            ("", "") => return Ok(None),
            ("", _) | (_, "") => return Err(invalid("TLS requires certificate and private-key")),
            pair => pair,
        };
        let key = certified_key(directory, certificate, private_key, &provider)?;
        let inline = |value: &str| value.contains("-----BEGIN ");
        let resolver: Arc<dyn ResolvesServerCert> = if inline(certificate) || inline(private_key) {
            Arc::new(SingleCertAndKey::from(key))
        } else {
            // Like mihomo, certificate files are watched and a pair that loads replaces the
            // current one.
            Arc::new(WatchedCertificate {
                directory: directory.to_owned(),
                certificate: certificate.to_owned(),
                private_key: private_key.to_owned(),
                provider: provider.clone(),
                state: Mutex::new(Watched {
                    checked: Instant::now(),
                    versions: versions(directory, certificate, private_key).ok(),
                    key: Arc::new(key),
                }),
            })
        };
        let mut config = ServerConfig::builder_with_details(provider, crate::ntp::time_provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver);
        config.alpn_protocols = alpn;
        config.go_tickets = Some(super::tls_tickets::ticketer()?);
        if !self.ech_key.is_empty() {
            config.ech = Some(Arc::new(ech_keys(directory, self.ech_key)?));
        }
        Ok(Some(config))
    }

    fn verifier(
        &self,
        directory: &Path,
        provider: &Arc<CryptoProvider>,
    ) -> io::Result<Arc<dyn ClientCertVerifier>> {
        match self.client_auth_type {
            "request" | "require-any" => Ok(Arc::new(AnyClientCertificate {
                required: self.client_auth_type == "require-any",
                signatures: provider.signature_verification_algorithms,
            })),
            mode if matches!(mode, "verify-if-given" | "require-and-verify")
                || !self.client_auth_cert.is_empty() =>
            {
                if self.client_auth_cert.is_empty() {
                    return Err(invalid(
                        "client-auth verification requires client-auth-cert",
                    ));
                }
                let material = tls_material(directory, self.client_auth_cert)?;
                let mut roots = RootCertStore::empty();
                for certificate in CertificateDer::pem_slice_iter(&material) {
                    roots
                        .add(certificate.map_err(io::Error::other)?)
                        .map_err(io::Error::other)?;
                }
                let mut builder =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
                if mode == "verify-if-given" {
                    builder = builder.allow_unauthenticated();
                }
                builder.build().map_err(io::Error::other)
            }
            _ => Ok(WebPkiClientVerifier::no_client_auth()),
        }
    }
}

/// Generates the self-signed RSA pair mihomo uses when a listener sets neither a certificate nor
/// a private key.
pub(crate) fn random_key_pair() -> io::Result<(String, String)> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(io::Error::other)?;
    let now = time::OffsetDateTime::now_utc();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(1u64.into());
    params.not_before = now - time::Duration::days(365);
    params.not_after = now + time::Duration::days(365);
    let certificate = params.self_signed(&key).map_err(io::Error::other)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

/// Reports whether the listener certificate and private key load, which mihomo only checks when
/// the listener starts.
pub(crate) fn certificate_loads(directory: &Path, certificate: &str, private_key: &str) -> bool {
    certified_key(directory, certificate, private_key, &default_provider()).is_ok()
}

/// mihomo's start error for a listener certificate that does not load. It first
/// reads both values as PEM text, then as paths under the configuration directory.
pub(crate) fn certificate_error(directory: &Path, certificate: &str, private_key: &str) -> String {
    fn pem_error(certificate: &[u8], private_key: &[u8]) -> &'static str {
        let has_pem = |value: &[u8]| value.windows(11).any(|window| window == b"-----BEGIN ");
        if !has_pem(certificate) {
            "tls: failed to find any PEM data in certificate input"
        } else if !has_pem(private_key) {
            "tls: failed to find any PEM data in key input"
        } else {
            "tls: private key does not match public key"
        }
    }
    let plain = pem_error(certificate.as_bytes(), private_key.as_bytes());
    let base = std::path::absolute(directory).unwrap_or_else(|_| directory.to_path_buf());
    let mut contents = Vec::with_capacity(2);
    for value in [certificate, private_key] {
        let path = base.join(value);
        match std::fs::read(&path) {
            Ok(bytes) => contents.push(bytes),
            Err(error) => {
                return format!(
                    "parse certificate failed, maybe format error:{plain}, or path error: open {}: {}",
                    path.display(),
                    crate::logging::go_errno(&error)
                );
            }
        }
    }
    format!(
        "parse certificate failed, maybe format error:{plain}, or path error: {}",
        pem_error(&contents[0], &contents[1])
    )
}

fn certified_key(
    directory: &Path,
    certificate: &str,
    private_key: &str,
    provider: &CryptoProvider,
) -> io::Result<CertifiedKey> {
    let certificate = tls_material(directory, certificate)?;
    let chain = CertificateDer::pem_slice_iter(&certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let private_key = tls_material(directory, private_key)?;
    let key = PrivateKeyDer::from_pem_slice(&private_key).map_err(io::Error::other)?;
    CertifiedKey::from_der(chain, key, provider).map_err(io::Error::other)
}

type Versions = [(SystemTime, u64); 2];

fn stamp(directory: &Path, path: &str) -> io::Result<(SystemTime, u64)> {
    let info = std::fs::metadata(directory.join(path))?;
    Ok((info.modified()?, info.len()))
}

fn versions(directory: &Path, certificate: &str, private_key: &str) -> io::Result<Versions> {
    Ok([
        stamp(directory, certificate)?,
        stamp(directory, private_key)?,
    ])
}

const CERTIFICATE_CHECK_INTERVAL: Duration = Duration::from_millis(400);

#[derive(Debug)]
struct Watched {
    checked: Instant,
    versions: Option<Versions>,
    key: Arc<CertifiedKey>,
}

/// Rechecks the certificate files during handshakes, at most every
/// `CERTIFICATE_CHECK_INTERVAL`.
#[derive(Debug)]
struct WatchedCertificate {
    directory: PathBuf,
    certificate: String,
    private_key: String,
    provider: Arc<CryptoProvider>,
    state: Mutex<Watched>,
}

impl ResolvesServerCert for WatchedCertificate {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.checked.elapsed() >= CERTIFICATE_CHECK_INTERVAL {
            state.checked = Instant::now();
            let current = versions(&self.directory, &self.certificate, &self.private_key).ok();
            if current.is_some()
                && current != state.versions
                && let Ok(key) = certified_key(
                    &self.directory,
                    &self.certificate,
                    &self.private_key,
                    &self.provider,
                )
            {
                state.key = Arc::new(key);
                state.versions = current;
            }
        }
        Some(state.key.clone())
    }
}

#[derive(Debug)]
struct AnyClientCertificate {
    required: bool,
    signatures: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClientCertificate {
    fn client_auth_mandatory(&self) -> bool {
        self.required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        ParsedCertificate::try_from(certificate)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.signatures)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signature, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}

/// Parse mihomo's `ECH KEYS` PEM block: repeated (u16-prefixed private key, u16-prefixed
/// ECHConfig) pairs.
pub(crate) fn ech_keys(directory: &Path, value: &str) -> io::Result<EchServerConfig> {
    let keys = parse_ech_keys(&tls_material(directory, value)?)?;
    let keys: Arc<dyn EchKeySource> = if value.contains("-----BEGIN ") {
        Arc::new(keys)
    } else {
        // mihomo also watches the key file and keeps the previous keys when an update fails
        // to parse.
        Arc::new(WatchedEchKeys {
            directory: directory.to_owned(),
            path: value.to_owned(),
            state: Mutex::new(WatchedKeys {
                checked: Instant::now(),
                version: stamp(directory, value).ok(),
                keys,
            }),
        })
    };
    Ok(EchServerConfig {
        keys,
        hpke_suites: ALL_SUPPORTED_SUITES,
    })
}

fn parse_ech_keys(material: &[u8]) -> io::Result<Arc<[EchServerKey]>> {
    let block = pem::parse(material)
        .ok()
        .filter(|block| block.tag() == "ECH KEYS")
        .ok_or_else(|| invalid("invalid ECH keys pem"))?;
    let mut rest = block.contents();
    let field = |rest: &mut &[u8]| {
        let (length, tail) = rest.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (value, tail) = (tail.len() >= length).then(|| tail.split_at(length))?;
        *rest = tail;
        Some(value.to_vec())
    };
    let mut keys = Vec::new();
    while !rest.is_empty() {
        let private_key = field(&mut rest).ok_or_else(|| invalid("error parsing private key"))?;
        let config = field(&mut rest).ok_or_else(|| invalid("error parsing config"))?;
        keys.push(
            EchServerKey::new(config, private_key)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        );
    }
    if keys.is_empty() {
        return Err(invalid("empty ECH keys"));
    }
    Ok(keys.into())
}

#[derive(Debug)]
struct WatchedKeys {
    checked: Instant,
    version: Option<(SystemTime, u64)>,
    keys: Arc<[EchServerKey]>,
}

/// Rechecks the ECH key file during handshakes, at most every `CERTIFICATE_CHECK_INTERVAL`.
#[derive(Debug)]
struct WatchedEchKeys {
    directory: PathBuf,
    path: String,
    state: Mutex<WatchedKeys>,
}

impl EchKeySource for WatchedEchKeys {
    fn keys(&self) -> Arc<[EchServerKey]> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.checked.elapsed() >= CERTIFICATE_CHECK_INTERVAL {
            state.checked = Instant::now();
            let current = stamp(&self.directory, &self.path).ok();
            if current.is_some()
                && current != state.version
                && let Ok(keys) = tls_material(&self.directory, &self.path)
                    .and_then(|material| parse_ech_keys(&material))
            {
                state.keys = keys;
                state.version = current;
            }
        }
        state.keys.clone()
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc};

    use tokio_rustls::rustls::{
        ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig,
        ServerConnection,
        client::{EchConfig, EchStatus},
        crypto::{
            CryptoProvider,
            aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES, kx_group},
        },
        pki_types::{
            CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, pem::PemObject,
        },
    };

    use super::ech_keys;

    const INNER: &str = "inner.ech.test";

    fn keypair() -> (Vec<u8>, String) {
        let output = crate::cli_tools::ech_keypair("cover.ech.test").unwrap();
        let (config, key) = output.split_once("\nKey: ").unwrap();
        let config = config.trim_start_matches("Config: ");
        (
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, config).unwrap(),
            key.trim().to_owned() + "\n",
        )
    }

    fn provider(
        groups: &[&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup],
    ) -> CryptoProvider {
        CryptoProvider {
            kx_groups: groups.to_vec(),
            ..default_provider()
        }
    }

    /// Completes an in-memory handshake and reports the client's ECH status.
    fn handshake(
        list: &[u8],
        key: &str,
        server_provider: CryptoProvider,
        client_provider: CryptoProvider,
    ) -> Result<(EchStatus, Option<HandshakeKind>), String> {
        let issued = rcgen::generate_simple_self_signed(vec![INNER.into()]).unwrap();
        let certificate: CertificateDer<'static> = issued.cert.der().clone();
        let mut server = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                PrivateKeyDer::from_pem_slice(issued.signing_key.serialize_pem().as_bytes())
                    .unwrap(),
            )
            .unwrap();
        server.ech = Some(Arc::new(ech_keys(Path::new("."), key).unwrap()));
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let ech = EchConfig::new(EchConfigListBytes::from(list), ALL_SUPPORTED_SUITES).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_ech(ech.into())
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(client), ServerName::try_from(INNER).unwrap()).unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        for _ in 0..16 {
            let mut buffer = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buffer).unwrap();
            }
            server.read_tls(&mut buffer.as_slice()).unwrap();
            server
                .process_new_packets()
                .map_err(|error| error.to_string())?;
            let mut buffer = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buffer).unwrap();
            }
            client.read_tls(&mut buffer.as_slice()).unwrap();
            client
                .process_new_packets()
                .map_err(|error| error.to_string())?;
            if !client.is_handshaking() && !server.is_handshaking() {
                assert_eq!(server.server_name(), Some(INNER));
                return Ok((client.ech_status(), server.handshake_kind()));
            }
        }
        Err("handshake did not finish".into())
    }

    #[test]
    fn accepts_encrypted_client_hello() {
        let (list, key) = keypair();
        assert_eq!(
            handshake(&list, &key, default_provider(), default_provider()),
            Ok((EchStatus::Accepted, Some(HandshakeKind::Full))),
        );
        // The client's first key share is X25519, which the server lacks, so the server
        // sends a HelloRetryRequest carrying the ECH confirmation.
        assert_eq!(
            handshake(
                &list,
                &key,
                provider(&[kx_group::SECP256R1]),
                provider(&[kx_group::X25519, kx_group::SECP256R1]),
            ),
            Ok((
                EchStatus::Accepted,
                Some(HandshakeKind::FullWithHelloRetryRequest)
            )),
        );
        let (other, _) = keypair();
        assert!(handshake(&other, &key, default_provider(), default_provider()).is_err());
    }
}
