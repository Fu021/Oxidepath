use std::{
    borrow::Cow,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, RwLock},
    time::SystemTime,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, DEFAULT_VERSIONS, DigitallySignedStruct, Error, RootCertStore,
        SignatureScheme, SupportedProtocolVersion,
        client::{
            EchConfig, ResolvesClientCert, Resumption,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_cert_signed_by_trust_anchor, verify_server_name,
        },
        crypto::{
            CryptoProvider, WebPkiSupportedAlgorithms,
            aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES},
            verify_tls12_signature, verify_tls13_signature,
        },
        pki_types::{
            CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime, pem::PemObject,
        },
        server::ParsedCertificate,
        sign::CertifiedKey,
        version::TLS13,
    },
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::{Resolver, resolve_ech},
    tunnel::{go_error, shaped_tls},
};

use super::{jls, reality, shadowtls, tls_fingerprint};

pub(crate) type SecuredStream<Io> = Either<TlsStream<Io>, shaped_tls::Stream<Io>>;
pub(crate) type Stream<Io = TcpStream> =
    Either<Io, Box<Either<SecuredStream<Io>, TcpStreamWrapper<Io>>>>;
type TcpStreamWrapper<Io> = Either<shadowtls::Stream<Io>, crate::tunnel::WrappedStream<Io>>;

/// 只含系统根证书，供按官方客户端行为只信任系统证书的 Tailscale 控制面使用。
pub(super) static SYSTEM_ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
});

/// 与 mihomo 一致，基础信任池是系统根证书（受 `SSL_CERT_FILE`、`SSL_CERT_DIR` 影响）与内嵌
/// Mozilla 根证书的并集；`DISABLE_SYSTEM_CA`、`DISABLE_EMBED_CA` 按 Go `strconv.ParseBool`
/// 解析，为真时分别去掉对应来源。
pub(super) static NATIVE_ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
    let disabled = |name| {
        std::env::var(name)
            .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
    };
    let mut roots = RootCertStore::empty();
    if !disabled("DISABLE_SYSTEM_CA") {
        roots.roots.extend(SYSTEM_ROOTS.roots.iter().cloned());
    }
    if !disabled("DISABLE_EMBED_CA") {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
});

static ACTIVE_ROOTS: LazyLock<RwLock<Arc<RootCertStore>>> =
    LazyLock::new(|| RwLock::new(Arc::new(NATIVE_ROOTS.clone())));

pub(super) fn active_roots() -> Arc<RootCertStore> {
    Arc::clone(&ACTIVE_ROOTS.read().unwrap())
}

/// Parsed `tls.custom-certifactes` entries, with mihomo's warning for each
/// rejected entry; the warnings are logged when the configuration is applied.
pub(crate) fn parse_custom_certificates(
    entries: &[String],
) -> (Vec<CertificateDer<'static>>, Vec<String>) {
    let mut certificates = Vec::new();
    let mut rejected = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            rejected.push(format!("{entry}\nadd error: certificate is empty"));
            continue;
        }
        let mut parsed = CertificateDer::pem_slice_iter(entry.as_bytes())
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        if parsed.is_empty() {
            let der = CertificateDer::from(entry.as_bytes().to_vec());
            if ParsedCertificate::try_from(&der).is_ok() {
                parsed.push(der);
            } else {
                rejected.push(format!("{entry}\nadd error: add certificate failed"));
            }
        }
        certificates.extend(parsed);
    }
    (certificates, rejected)
}

pub(crate) fn set_custom_roots(certificates: &[CertificateDer<'static>]) {
    let mut roots = NATIVE_ROOTS.clone();
    if !certificates.is_empty() {
        roots.add_parsable_certificates(certificates.iter().cloned());
    }
    *ACTIVE_ROOTS.write().unwrap() = Arc::new(roots);
}

/// Mozilla roots compiled into the binary. Like mihomo's zero-trust pool for core
/// upgrades, they ignore system stores, `SSL_CERT_FILE` and `custom-certificates`.
static EMBEDDED_ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| RootCertStore {
    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
});

static ORIGIN_CONNECTOR: LazyLock<TlsConnector> =
    LazyLock::new(|| origin_connector(Vec::new(), Check::Trusted));
static HTTP_ORIGIN_CONNECTOR: LazyLock<TlsConnector> =
    LazyLock::new(|| origin_connector(http_alpn(), Check::Trusted));
static ZERO_TRUST_HTTP_ORIGIN_CONNECTOR: LazyLock<TlsConnector> =
    LazyLock::new(|| origin_connector(http_alpn(), Check::Embedded));

fn http_alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

fn origin_connector(alpn: Vec<Vec<u8>>, check: Check) -> TlsConnector {
    let provider = Arc::new(default_provider());
    let signatures = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_details(provider, crate::ntp::time_provider())
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports the default versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier {
            certificates: CertificateCheck { check, name: None },
            signatures,
        }))
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    config.resumption = Resumption::disabled();
    TlsConnector::from(Arc::new(config))
}

pub(crate) async fn connect_origin<Stream>(
    stream: Stream,
    name: &str,
) -> io::Result<TlsStream<Stream>>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
{
    ORIGIN_CONNECTOR.connect(parse_name(name)?, stream).await
}

pub(crate) async fn connect_http_origin<Stream>(
    stream: Stream,
    name: &str,
) -> io::Result<TlsStream<Stream>>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
{
    HTTP_ORIGIN_CONNECTOR
        .connect(parse_name(name)?, stream)
        .await
}

/// Connects to an HTTPS origin trusting only [`EMBEDDED_ROOTS`].
pub(crate) async fn connect_zero_trust_http_origin<Stream>(
    stream: Stream,
    name: &str,
) -> io::Result<TlsStream<Stream>>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
{
    ZERO_TRUST_HTTP_ORIGIN_CONNECTOR
        .connect(parse_name(name)?, stream)
        .await
}

pub(crate) fn quic_dns_config(
    alpn: &str,
    skip_cert_verify: bool,
    name_cert_verify: &str,
) -> io::Result<ClientConfig> {
    let alpn = [alpn.to_owned()];
    dns_client_config(skip_cert_verify, name_cert_verify, Some(&alpn), &[&TLS13])
}

pub(crate) fn tls_dns_client(
    name: &str,
    skip_cert_verify: bool,
    name_cert_verify: &str,
) -> io::Result<Client> {
    let options = dns_options(skip_cert_verify, name_cert_verify, None);
    Client::new(name, Path::new(""), options)
}

pub(crate) fn https_dns_client(
    name: &str,
    skip_cert_verify: bool,
    name_cert_verify: &str,
) -> io::Result<Client> {
    let alpn = ["h2".to_owned(), "http/1.1".to_owned()];
    let options = dns_options(skip_cert_verify, name_cert_verify, Some(&alpn));
    Client::new(name, Path::new(""), options)
}

pub(crate) fn https_dns_config(
    skip_cert_verify: bool,
    name_cert_verify: &str,
) -> io::Result<ClientConfig> {
    let alpn = ["h2".to_owned(), "http/1.1".to_owned()];
    dns_client_config(
        skip_cert_verify,
        name_cert_verify,
        Some(&alpn),
        DEFAULT_VERSIONS,
    )
}

fn dns_client_config(
    skip_cert_verify: bool,
    name_cert_verify: &str,
    alpn: Option<&[String]>,
    versions: &[&'static SupportedProtocolVersion],
) -> io::Result<ClientConfig> {
    let options = dns_options(skip_cert_verify, name_cert_verify, alpn);
    client_config(Path::new(""), options, versions)
}

fn dns_options<'a>(
    skip_cert_verify: bool,
    name_cert_verify: &'a str,
    alpn: Option<&'a [String]>,
) -> Options<'a> {
    Options {
        skip_cert_verify,
        name_cert_verify,
        fingerprint: "",
        certificate: "",
        private_key: "",
        alpn,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Options<'a> {
    pub skip_cert_verify: bool,
    pub name_cert_verify: &'a str,
    pub fingerprint: &'a str,
    pub certificate: &'a str,
    pub private_key: &'a str,
    pub alpn: Option<&'a [String]>,
}

/// A client whose hello matches Go `crypto/tls`, as mihomo sends without a client fingerprint.
pub(crate) struct Client {
    config: Arc<rustls_shaped::ClientConfig>,
    /// `None` for an empty server: the reference loads such nodes and fails when dialing, as it
    /// does for names that are not valid DNS names, such as non-ASCII ones.
    server_name: Option<Result<ServerName<'static>, String>>,
    pin: PinGate,
}

/// Rejects dials for an unusable certificate pin, one that is neither empty nor a SHA-256
/// fingerprint. The reference builds its TLS configuration only when dialing, so such nodes
/// load, and each dial closes once TCP connects, before the TLS handshake starts.
///
/// Transports that the reference wraps per connection also reload the client certificate
/// files then, so with `credentials` set, files that no longer load fail the dial.
///
/// A dial that passes logs the client fingerprint it is about to use.
#[derive(Clone, Default)]
pub(crate) struct PinGate {
    unusable: Option<String>,
    credentials: Option<ClientCredentials>,
    notice: tls_fingerprint::Notice,
}

impl PinGate {
    pub(super) fn new(fingerprint: &str) -> Self {
        Self {
            unusable: validate_fingerprint(fingerprint)
                .err()
                .map(|error| error.to_string()),
            credentials: None,
            notice: tls_fingerprint::Notice::default(),
        }
    }

    pub(super) fn with_client_fingerprint(mut self, name: &str) -> Self {
        self.notice = tls_fingerprint::Notice::new(name);
        self
    }

    pub(super) fn with_credentials(mut self, credentials: Option<ClientCredentials>) -> Self {
        self.credentials = credentials;
        self
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if let Some(reason) = &self.unusable {
            return Err(invalid(reason));
        }
        if let Some(credentials) = &self.credentials {
            credentials.usable()?;
        }
        self.notice.log();
        Ok(())
    }
}

pub(super) struct SecurityOptions<'a> {
    pub shadow: &'a shadowtls::ConfigOptions,
    pub jls: Option<&'a jls::Credentials>,
    pub restls: &'a super::restls::Settings,
}

pub(super) enum TcpSecurity {
    ResTls(crate::tunnel::restls::Client),
    ShadowTls(Box<shadowtls::Client>),
    Jls {
        client: jls::Client,
        exposes_alpn: bool,
    },
}

impl TcpSecurity {
    pub(super) fn new(
        security: SecurityOptions<'_>,
        server: &str,
        directory: &Path,
        options: Options<'_>,
        fingerprint: &str,
        enabled: bool,
    ) -> io::Result<Option<Self>> {
        let shadow = security
            .shadow
            .client(server, directory, options, fingerprint, enabled)?;
        let jls = jls::client(security.jls, server, options.alpn, fingerprint, enabled)?;
        if let Some(client) = security
            .restls
            .client(server, fingerprint, options, enabled)?
        {
            if shadow.is_some() || jls.is_some() {
                return Err(invalid("security modes are mutually exclusive"));
            }
            return Ok(Some(Self::ResTls(client)));
        }
        match (shadow, jls) {
            (Some(_), Some(_)) => Err(invalid("security modes are mutually exclusive")),
            (Some(client), None) => Ok(Some(Self::ShadowTls(Box::new(client)))),
            (None, Some(client)) => Ok(Some(Self::Jls {
                client,
                // The reference gRPC adapter can inspect uTLS state but does
                // not recognize the ConnectionState type of the JLS TLS fork.
                exposes_alpn: !matches!(tls_fingerprint::Profile::parse(fingerprint), Ok(None)),
            })),
            (None, None) => Ok(None),
        }
    }
}

pub(super) enum TransportClient {
    Standard(Client),
    Fingerprint(Box<tls_fingerprint::Client>),
    Ech(Box<EchClient>),
    Reality(Box<reality::Client>),
    Tcp(TcpSecurity),
}

impl TransportClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: &str,
        directory: &Path,
        options: Options<'_>,
        client_fingerprint: &str,
        http1_only: bool,
        ech: Option<EchSource>,
        reality: Option<reality::Client>,
        security: Option<TcpSecurity>,
    ) -> io::Result<Self> {
        if reality.is_some() && security.is_some() {
            return Err(invalid("security modes are mutually exclusive"));
        }
        if let Some(client) = reality {
            return Ok(Self::Reality(Box::new(client)));
        }
        if let Some(client) = security {
            return Ok(Self::Tcp(client));
        }
        // The reference wraps these transports per connection and reloads the client
        // certificate each time.
        let gate = PinGate::new(options.fingerprint)
            .with_credentials(client_credentials(
                directory,
                options.certificate,
                options.private_key,
            )?)
            .with_client_fingerprint(client_fingerprint);
        if let Some(profile) = tls_fingerprint::Profile::parse(client_fingerprint)? {
            return Ok(Self::Fingerprint(Box::new(
                tls_fingerprint::Client::new(server, directory, options, profile, ech, http1_only)?
                    .with_pin(gate),
            )));
        }
        match ech {
            Some(source) => Ok(Self::Ech(Box::new(
                EchClient::new(server, directory, options, source)?.with_pin(gate),
            ))),
            None => Ok(Self::Standard(
                Client::new(server, directory, options)?.with_pin(gate),
            )),
        }
    }

    pub async fn connect<Io: crate::tunnel::ProxyIo + 'static>(
        &self,
        stream: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<Stream<Io>> {
        if let Self::Tcp(security) = self {
            let wrapped = match security {
                TcpSecurity::ShadowTls(client) => Either::Left(client.connect(stream).await?),
                TcpSecurity::Jls { client, .. } => {
                    Either::Right(Either::Left(client.connect(stream).await?))
                }
                TcpSecurity::ResTls(client) => {
                    Either::Right(Either::Right(client.connect(stream).await?))
                }
            };
            return Ok(Either::Right(Box::new(Either::Right(wrapped))));
        }
        Ok(Either::Right(Box::new(Either::Left(
            self.connect_stream(stream, config, resolver).await?,
        ))))
    }

    pub async fn connect_stream<Io>(
        &self,
        stream: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<SecuredStream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            Self::Standard(client) => client.connect_stream(stream).await.map(Either::Right),
            Self::Fingerprint(client) => client
                .connect_stream(stream, config, resolver)
                .await
                .map(Either::Right),
            Self::Ech(client) => client
                .connect_stream(stream, config, resolver)
                .await
                .map(Either::Left),
            Self::Reality(client) => client.connect(stream).await.map(Either::Right),
            Self::Tcp(_) => Err(invalid(
                "TCP security mode does not support nested stream wrapping",
            )),
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct EchOptions {
    enable: bool,
    config: String,
    query_server_name: String,
}

pub(super) enum EchSource {
    Inline(Vec<u8>),
    Dns(String),
}

impl EchSource {
    pub(super) async fn config_bytes(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<Cow<'_, [u8]>> {
        let bytes = match self {
            Self::Inline(bytes) => Cow::Borrowed(bytes.as_slice()),
            Self::Dns(name) => Cow::Owned(resolve_ech(name, config, resolver).await?),
        };
        let length = bytes
            .first_chunk::<2>()
            .map(|prefix| usize::from(u16::from_be_bytes(*prefix)));
        if length != Some(bytes.len().saturating_sub(2)) {
            return Err(invalid("invalid ECH configuration list length"));
        }
        Ok(bytes)
    }
}

impl EchOptions {
    pub fn parse(&self, name: &str) -> io::Result<Option<EchSource>> {
        if !self.enable {
            return Ok(None);
        }
        let source = if !self.config.is_empty() {
            EchSource::Inline(
                crate::go_base64::STD
                    .decode(&self.config)
                    .map_err(invalid)?,
            )
        } else {
            let name = if self.query_server_name.is_empty() {
                name.to_owned()
            } else {
                self.query_server_name.clone()
            };
            EchSource::Dns(name)
        };
        Ok(Some(source))
    }
}

pub(super) struct EchClient {
    server_name: ServerName<'static>,
    settings: ClientSettings,
    source: EchSource,
    pin: PinGate,
}

impl EchClient {
    pub(super) fn with_pin(mut self, pin: PinGate) -> Self {
        self.pin = pin;
        self
    }

    pub fn new(
        server: &str,
        directory: &Path,
        options: Options<'_>,
        source: EchSource,
    ) -> io::Result<Self> {
        Ok(Self {
            server_name: parse_name(server)?,
            pin: PinGate::new(options.fingerprint),
            settings: ClientSettings::new(directory, options)?,
            source,
        })
    }

    pub async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<Stream<Io>> {
        Ok(Either::Right(Box::new(Either::Left(Either::Left(
            self.connect_stream(stream, config, resolver).await?,
        )))))
    }

    async fn connect_stream<Io>(
        &self,
        stream: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<TlsStream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        self.pin.check()?;
        let config = self.config(config, resolver).await?;
        let connector = TlsConnector::from(Arc::new(config));
        connector.connect(self.server_name.clone(), stream).await
    }

    pub(super) async fn config(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<ClientConfig> {
        let bytes = self.source.config_bytes(config, resolver).await?;
        let ech = EchConfig::new(
            EchConfigListBytes::from(bytes.as_ref()),
            ALL_SUPPORTED_SUITES,
        )
        .map_err(invalid)?;
        self.settings.config(DEFAULT_VERSIONS, Some(ech))
    }
}

/// A TLS client certificate and private key. Like mihomo, a pair read from files is
/// reloaded when the files change, and a pair that does not load keeps the previous one.
#[derive(Clone, Debug)]
pub(crate) struct ClientCredentials(Arc<CredentialSource>);

#[derive(Debug)]
struct CredentialSource {
    files: Option<(PathBuf, String, String)>,
    state: Mutex<CredentialState>,
}

#[derive(Debug)]
struct CredentialState {
    versions: Option<CredentialVersions>,
    /// Versions of the files that last failed to load.
    broken: Option<CredentialVersions>,
    generation: u64,
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
}

type CredentialVersions = [(SystemTime, u64); 2];

impl ClientCredentials {
    /// Rereads the files when they changed. Returns whether the files as they are now load.
    fn refresh(&self, state: &mut CredentialState) -> bool {
        let Some((directory, certificate, private_key)) = &self.0.files else {
            return true;
        };
        let Ok(current) = credential_versions(directory, certificate, private_key) else {
            return false;
        };
        if Some(current) == state.versions {
            return true;
        }
        if Some(current) == state.broken {
            return false;
        }
        match load_credentials(directory, certificate, private_key) {
            Ok((certificates, key)) => {
                state.certificates = certificates;
                state.private_key = key;
                state.versions = Some(current);
                state.broken = None;
                state.generation += 1;
                true
            }
            Err(_) => {
                state.broken = Some(current);
                false
            }
        }
    }

    /// Fails when the certificate files as they are now do not load.
    pub(crate) fn usable(&self) -> io::Result<()> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.refresh(&mut state) {
            Ok(())
        } else {
            Err(invalid(
                "the TLS client certificate or private key does not load",
            ))
        }
    }

    /// Returns the current pair when its generation differs from `known`. Files that no
    /// longer load keep the previous pair.
    pub(crate) fn changed_since(
        &self,
        known: u64,
    ) -> Option<(u64, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.refresh(&mut state);
        (state.generation != known).then(|| {
            (
                state.generation,
                state.certificates.clone(),
                state.private_key.clone_key(),
            )
        })
    }
}

fn credential_versions(
    directory: &Path,
    certificate: &str,
    private_key: &str,
) -> io::Result<CredentialVersions> {
    let stamp = |path: &str| -> io::Result<(SystemTime, u64)> {
        let info = fs::metadata(directory.join(path))?;
        Ok((info.modified()?, info.len()))
    };
    Ok([stamp(certificate)?, stamp(private_key)?])
}

fn load_credentials(
    directory: &Path,
    certificate: &str,
    private_key: &str,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certificate = material(directory, certificate)?;
    let certificates = CertificateDer::pem_slice_iter(&certificate)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let private_key = material(directory, private_key)?;
    let private_key = PrivateKeyDer::from_pem_slice(&private_key).map_err(invalid)?;
    // mihomo only accepts a pair whose key matches the certificate.
    CertifiedKey::from_der(
        certificates.clone(),
        private_key.clone_key(),
        &default_provider(),
    )
    .map_err(invalid)?;
    Ok((certificates, private_key))
}

pub(super) fn client_credentials(
    directory: &Path,
    certificate: &str,
    private_key: &str,
) -> io::Result<Option<ClientCredentials>> {
    match (certificate, private_key) {
        ("", "") => Ok(None),
        ("", _) | (_, "") => Err(invalid(
            "TLS client authentication requires certificate and private-key",
        )),
        (certificate, private_key) => {
            let versions = credential_versions(directory, certificate, private_key).ok();
            let (certificates, key) = load_credentials(directory, certificate, private_key)?;
            let inline = |value: &str| value.contains("-----BEGIN ");
            let files = (!inline(certificate) && !inline(private_key)).then(|| {
                (
                    directory.to_owned(),
                    certificate.to_owned(),
                    private_key.to_owned(),
                )
            });
            Ok(Some(ClientCredentials(Arc::new(CredentialSource {
                files,
                state: Mutex::new(CredentialState {
                    versions,
                    broken: None,
                    generation: 1,
                    certificates,
                    private_key: key,
                }),
            }))))
        }
    }
}

/// Presents the current client certificate in each handshake.
#[derive(Debug)]
struct WatchedClientCertificate {
    credentials: ClientCredentials,
    provider: Arc<CryptoProvider>,
    key: Mutex<(u64, Option<Arc<CertifiedKey>>)>,
}

impl ResolvesClientCert for WatchedClientCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let mut key = self.key.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((generation, certificates, private_key)) = self.credentials.changed_since(key.0)
            && let Ok(loaded) = CertifiedKey::from_der(certificates, private_key, &self.provider)
        {
            *key = (generation, Some(Arc::new(loaded)));
        }
        key.1.clone()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl Client {
    pub(super) fn new(server: &str, directory: &Path, options: Options<'_>) -> io::Result<Self> {
        let config = tls_fingerprint::go_config(directory, &options, tls_fingerprint::Profile::Go)?;
        Ok(Self::with_config(server, config).with_pin(PinGate::new(options.fingerprint)))
    }

    pub(super) fn with_config(server: &str, config: Arc<rustls_shaped::ClientConfig>) -> Self {
        Self {
            server_name: (!server.is_empty())
                .then(|| parse_name(server).map_err(|error| error.to_string())),
            config,
            pin: PinGate::default(),
        }
    }

    pub(super) fn with_pin(self, pin: PinGate) -> Self {
        Self { pin, ..self }
    }

    pub async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: Io,
    ) -> io::Result<Stream<Io>> {
        Ok(Either::Right(Box::new(Either::Left(Either::Right(
            self.connect_stream(stream).await?,
        )))))
    }

    pub async fn connect_stream<Io>(&self, stream: Io) -> io::Result<shaped_tls::Stream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        self.pin.check()?;
        let name = match &self.server_name {
            Some(Ok(name)) => name.clone(),
            Some(Err(error)) => return Err(invalid(error.clone())),
            None => {
                return Err(invalid(
                    "either ServerName or InsecureSkipVerify must be specified",
                ));
            }
        };
        shaped_tls::Stream::connect(stream, Arc::clone(&self.config), name).await
    }
}

pub(super) fn client_config(
    directory: &Path,
    options: Options<'_>,
    versions: &[&'static SupportedProtocolVersion],
) -> io::Result<ClientConfig> {
    ClientSettings::new(directory, options)?.config(versions, None)
}

struct ClientSettings {
    provider: Arc<CryptoProvider>,
    verifier: Arc<Verifier>,
    credentials: Option<ClientCredentials>,
    alpn: Vec<Vec<u8>>,
}

impl ClientSettings {
    fn new(directory: &Path, options: Options<'_>) -> io::Result<Self> {
        let provider = Arc::new(default_provider());
        let certificates = CertificateCheck::new(
            options.skip_cert_verify,
            options.name_cert_verify,
            options.fingerprint,
        )?;
        let verifier = Arc::new(Verifier {
            certificates,
            signatures: provider.signature_verification_algorithms,
        });
        let alpn = options
            .alpn
            .unwrap_or_default()
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        Ok(Self {
            provider,
            verifier,
            credentials: client_credentials(directory, options.certificate, options.private_key)?,
            alpn,
        })
    }

    fn config(
        &self,
        versions: &[&'static SupportedProtocolVersion],
        ech: Option<EchConfig>,
    ) -> io::Result<ClientConfig> {
        let builder =
            ClientConfig::builder_with_details(self.provider.clone(), crate::ntp::time_provider());
        let builder = match ech {
            Some(ech) => builder.with_ech(ech.into()),
            None => builder.with_protocol_versions(versions),
        }
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(self.verifier.clone());
        let mut config = match &self.credentials {
            None => builder.with_no_client_auth(),
            Some(credentials) => {
                builder.with_client_cert_resolver(Arc::new(WatchedClientCertificate {
                    credentials: credentials.clone(),
                    provider: self.provider.clone(),
                    key: Mutex::new((0, None)),
                }))
            }
        };
        config.alpn_protocols = self.alpn.clone();
        // mihomo sets no client session cache, so its connections never resume.
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

#[derive(Debug)]
enum Check {
    Trusted,
    Embedded,
    ChainOnly(RootCertStore),
    Pinned([u8; 32]),
    /// An unusable pin. The reference only builds the TLS configuration when dialing, so
    /// such nodes load and every handshake fails.
    Invalid,
    Skip,
}

#[derive(Debug)]
pub(crate) struct CertificateCheck {
    check: Check,
    name: Option<ServerName<'static>>,
}

impl CertificateCheck {
    pub fn new(skip_verify: bool, verify_name: &str, fingerprint: &str) -> io::Result<Self> {
        let name = (!verify_name.is_empty())
            .then(|| parse_name(verify_name))
            .transpose()?;
        let check = if !fingerprint.is_empty() {
            parse_fingerprint(fingerprint).map_or(Check::Invalid, Check::Pinned)
        } else if skip_verify && name.is_none() {
            Check::Skip
        } else {
            Check::Trusted
        };
        Ok(Self { check, name })
    }

    pub fn verify(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
        signatures: WebPkiSupportedAlgorithms,
    ) -> Result<(), Error> {
        let active;
        let (roots, chain, name) = match self.check {
            Check::Skip => return Ok(()),
            Check::Invalid => return Err(rejected("certificate fingerprints do not match")),
            Check::ChainOnly(ref roots) => (Cow::Borrowed(roots), intermediates, None),
            Check::Trusted => {
                active = active_roots();
                (
                    Cow::Borrowed(active.as_ref()),
                    intermediates,
                    Some(self.name.as_ref().unwrap_or(server_name)),
                )
            }
            Check::Embedded => (
                Cow::Borrowed(&*EMBEDDED_ROOTS),
                intermediates,
                Some(self.name.as_ref().unwrap_or(server_name)),
            ),
            Check::Pinned(expected) => {
                if matches_fingerprint(end_entity, &expected) {
                    return Ok(());
                }
                let index = intermediates
                    .iter()
                    .position(|certificate| matches_fingerprint(certificate, &expected))
                    .ok_or_else(|| rejected("certificate fingerprints do not match"))?;
                let mut roots = RootCertStore::empty();
                roots.add(intermediates[index].clone())?;
                let name = self.name.as_ref().or_else(|| {
                    matches!(server_name, ServerName::DnsName(_)).then_some(server_name)
                });
                (Cow::Owned(roots), &intermediates[..index], name)
            }
        };
        // `crypto/tls` 自行校验时带前缀，`name-cert-verify` 与证书指纹走的 `VerifyConnection` 不带。
        let prefix = if self.name.is_some() || matches!(self.check, Check::Pinned(_)) {
            ""
        } else {
            go_error::VERIFY_FAILED
        };
        let failed = |reason: String| rejected(format!("{prefix}{reason}"));
        let details = go_error::Leaf::parse(end_entity);
        if let Some(reason) = details.expired(now) {
            return Err(failed(reason));
        }
        let leaf = ParsedCertificate::try_from(end_entity)?;
        if let Some(name) = name
            && verify_server_name(&leaf, name).is_err()
        {
            return Err(failed(details.mismatch(name)));
        }
        verify_server_cert_signed_by_trust_anchor(&leaf, &roots, chain, now, signatures.all)
            .or_else(|error| {
                // webpki 不接受把 CA 证书当作叶证书，Go 则信任直接放进根证书池的叶证书，
                // 例如 `openssl req -x509` 生成的自签名证书。
                if trusted_directly(&roots, end_entity) {
                    Ok(())
                } else {
                    Err(failed(go_error::chain_error(&error)))
                }
            })
    }
}

fn rejected(reason: impl Into<String>) -> Error {
    Error::General(reason.into())
}

fn trusted_directly(roots: &RootCertStore, certificate: &CertificateDer<'_>) -> bool {
    let mut own = RootCertStore::empty();
    own.add(certificate.clone().into_owned()).is_ok() && roots.roots.contains(&own.roots[0])
}

/// OpenVPN verifies the server-auth chain against its inline CA without a DNS name.
pub(super) fn chain_verifier(
    roots: RootCertStore,
    signatures: WebPkiSupportedAlgorithms,
) -> Arc<dyn ServerCertVerifier> {
    Arc::new(Verifier {
        certificates: CertificateCheck {
            check: Check::ChainOnly(roots),
            name: None,
        },
        signatures,
    })
}

#[derive(Debug)]
struct Verifier {
    certificates: CertificateCheck,
    signatures: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.certificates
            .verify(end_entity, intermediates, server_name, now, self.signatures)?;
        Ok(ServerCertVerified::assertion())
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

fn parse_name(name: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(name.to_owned()).map_err(invalid)
}

/// Rejects an unusable certificate pin for outbounds that build their TLS configuration
/// while loading, as HTTP, SOCKS5, Hysteria, Hysteria2, TUIC and Restls do in mihomo.
pub(crate) fn validate_fingerprint(value: &str) -> io::Result<()> {
    if value.is_empty() {
        return Ok(());
    }
    parse_fingerprint(value).map(drop)
}

fn parse_fingerprint(value: &str) -> io::Result<[u8; 32]> {
    if matches!(
        value,
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    ) {
        return Err(invalid(
            "`fingerprint` is used for TLS certificate pinning. If you need to specify the browser fingerprint, use `client-fingerprint`",
        ));
    }
    let compact = value.replace(':', "");
    let digits = compact.trim();
    let bytes = hex::decode(digits).map_err(|_| {
        // Go 按字节解码，先报非法字符，再报奇数长度。
        let reason = digits
            .bytes()
            .find(|byte| !byte.is_ascii_hexdigit())
            .map_or_else(
                || "odd length hex string".to_owned(),
                |byte| {
                    let character = char::from(byte);
                    if character.is_control() {
                        format!("invalid byte: U+{byte:04X}")
                    } else {
                        format!("invalid byte: U+{byte:04X} '{character}'")
                    }
                },
            );
        invalid(format!(
            "fingerprint string decode error: encoding/hex: {reason}"
        ))
    })?;
    bytes
        .try_into()
        .map_err(|_| invalid("fingerprint string length error,need sha256 fingerprint"))
}

fn matches_fingerprint(certificate: &CertificateDer<'_>, expected: &[u8; 32]) -> bool {
    digest(&SHA256, certificate.as_ref()).as_ref() == expected
}

pub(crate) fn material<'a>(directory: &Path, value: &'a str) -> io::Result<Cow<'a, [u8]>> {
    if value.contains("-----BEGIN ") {
        return Ok(Cow::Borrowed(value.as_bytes()));
    }
    let directory = directory.canonicalize()?;
    let path = directory.join(value).canonicalize()?;
    if !path.starts_with(&directory) || !path.is_file() {
        return Err(invalid(
            "expected a TLS key or certificate within the configuration directory",
        ));
    }
    fs::read(path).map(Cow::Owned)
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}
