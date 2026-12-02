use std::{
    borrow::Cow,
    fs, io,
    path::Path,
    sync::{Arc, LazyLock},
};

use aws_lc_rs::digest::{SHA256, digest};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        CertificateError, ClientConfig, DEFAULT_VERSIONS, DigitallySignedStruct, Error,
        RootCertStore, SignatureScheme, SupportedProtocolVersion,
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_cert_signed_by_trust_anchor, verify_server_name,
        },
        crypto::{
            WebPkiSupportedAlgorithms, aws_lc_rs::default_provider, verify_tls12_signature,
            verify_tls13_signature,
        },
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
        server::ParsedCertificate,
    },
};
use tokio_util::either::Either;

pub(crate) type Stream = Either<TcpStream, Box<TlsStream<TcpStream>>>;

static NATIVE_ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
});

static ORIGIN_CONNECTOR: LazyLock<TlsConnector> = LazyLock::new(|| {
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports the default versions")
        .with_root_certificates(Arc::new(NATIVE_ROOTS.clone()))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
});

pub(crate) async fn connect_origin<Stream>(
    stream: Stream,
    name: &str,
) -> io::Result<TlsStream<Stream>>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
{
    ORIGIN_CONNECTOR.connect(parse_name(name)?, stream).await
}

pub(super) struct Options<'a> {
    pub skip_cert_verify: bool,
    pub name_cert_verify: &'a str,
    pub fingerprint: &'a str,
    pub certificate: &'a str,
    pub private_key: &'a str,
    pub alpn: Option<&'a [String]>,
}

pub(super) struct Client {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

pub(crate) struct ClientCredentials {
    pub certificates: Vec<CertificateDer<'static>>,
    pub private_key: PrivateKeyDer<'static>,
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
            let certificate = material(directory, certificate)?;
            let certificates = CertificateDer::pem_slice_iter(&certificate)
                .collect::<Result<Vec<_>, _>>()
                .map_err(invalid)?;
            let private_key = material(directory, private_key)?;
            let private_key = PrivateKeyDer::from_pem_slice(&private_key).map_err(invalid)?;
            Ok(Some(ClientCredentials {
                certificates,
                private_key,
            }))
        }
    }
}

impl Client {
    pub fn new(server: &str, directory: &Path, options: Options<'_>) -> io::Result<Self> {
        Self::with_config(server, client_config(directory, options, DEFAULT_VERSIONS)?)
    }

    pub fn with_config(server: &str, config: ClientConfig) -> io::Result<Self> {
        Ok(Self {
            server_name: parse_name(server)?,
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    pub async fn connect(&self, stream: TcpStream) -> io::Result<Stream> {
        Ok(Either::Right(Box::new(self.connect_stream(stream).await?)))
    }

    pub async fn connect_stream<Io>(&self, stream: Io) -> io::Result<TlsStream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        self.connector
            .connect(self.server_name.clone(), stream)
            .await
    }
}

pub(super) fn client_config(
    directory: &Path,
    options: Options<'_>,
    versions: &[&'static SupportedProtocolVersion],
) -> io::Result<ClientConfig> {
    let provider = default_provider();
    let verifier = Verifier {
        certificates: CertificateCheck::new(
            options.skip_cert_verify,
            options.name_cert_verify,
            options.fingerprint,
        )?,
        signatures: provider.signature_verification_algorithms,
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match client_credentials(directory, options.certificate, options.private_key)?
    {
        None => builder.with_no_client_auth(),
        Some(credentials) => builder
            .with_client_auth_cert(credentials.certificates, credentials.private_key)
            .map_err(invalid)?,
    };
    if let Some(protocols) = options.alpn {
        config.alpn_protocols = protocols
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
    }
    Ok(config)
}

#[derive(Debug)]
enum Check {
    Trusted,
    Pinned([u8; 32]),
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
            Check::Pinned(parse_fingerprint(fingerprint)?)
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
        let (roots, chain, name) = match self.check {
            Check::Skip => return Ok(()),
            Check::Trusted => (
                Cow::Borrowed(&*NATIVE_ROOTS),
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
                    .ok_or(CertificateError::ApplicationVerificationFailure)?;
                let mut roots = RootCertStore::empty();
                roots.add(intermediates[index].clone())?;
                let name = self.name.as_ref().or_else(|| {
                    matches!(server_name, ServerName::DnsName(_)).then_some(server_name)
                });
                (Cow::Owned(roots), &intermediates[..index], name)
            }
        };
        let leaf = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(&leaf, &roots, chain, now, signatures.all)?;
        if let Some(name) = name {
            verify_server_name(&leaf, name)?;
        }
        Ok(())
    }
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

fn parse_fingerprint(value: &str) -> io::Result<[u8; 32]> {
    let compact = value.replace(':', "");
    let hex = compact.trim();
    let mut fingerprint = [0; 32];
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("expected a SHA-256 TLS certificate fingerprint"));
    }
    for (index, byte) in fingerprint.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..][..2], 16).map_err(invalid)?;
    }
    Ok(fingerprint)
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
