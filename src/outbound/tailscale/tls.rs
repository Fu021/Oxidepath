//! TLS for the control plane and DERP, verified against system roots as `tlsdial` does.
use std::{io, sync::Arc};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
        client::{
            WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{CryptoProvider, aws_lc_rs::default_provider},
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};

use crate::outbound::tls::SYSTEM_ROOTS;

/// How a server certificate is checked.
pub(super) enum Verify<'a> {
    /// System roots only: mihomo hands tsnet the certificate pool captured while parsing,
    /// before `tls.custom-certificates` are added.
    Roots,
    /// System roots, checking the certificate against another name (`DERPNode.CertName`).
    Named(&'a str),
    /// The SHA-256 of the leaf certificate (`sha256-raw:` cert names).
    Pinned([u8; 32]),
    None,
}

#[derive(Debug)]
struct Checker {
    inner: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    mode: Mode,
}

#[derive(Debug)]
enum Mode {
    Roots(Option<ServerName<'static>>),
    Pinned([u8; 32]),
    None,
}

impl ServerCertVerifier for Checker {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match &self.mode {
            Mode::None => Ok(ServerCertVerified::assertion()),
            Mode::Pinned(expected) => {
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity);
                if digest.as_ref() == expected {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(Error::General("certificate hash mismatch".into()))
                }
            }
            Mode::Roots(name) => match &self.inner {
                Some(inner) => inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    name.as_ref().unwrap_or(server_name),
                    ocsp,
                    now,
                ),
                None => Err(Error::General("no trusted root certificates".into())),
            },
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, Error> {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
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

fn parse_name(name: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(name.to_owned()).map_err(|e| io::Error::other(e.to_string()))
}

pub(super) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    name: &str,
    verify: Verify<'_>,
) -> io::Result<TlsStream<S>> {
    let provider = Arc::new(default_provider());
    let roots: Arc<RootCertStore> = Arc::new(SYSTEM_ROOTS.clone());
    let inner = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .ok();
    let mode = match verify {
        Verify::Roots => Mode::Roots(None),
        Verify::Named(other) => Mode::Roots(Some(parse_name(other)?)),
        Verify::Pinned(hash) => Mode::Pinned(hash),
        Verify::None => Mode::None,
    };
    let checker = Checker {
        inner,
        provider: provider.clone(),
        mode,
    };
    let config = ClientConfig::builder_with_details(provider, crate::ntp::time_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(checker))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
        .connect(parse_name(name)?, stream)
        .await
}
