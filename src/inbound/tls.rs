use std::{io, path::Path, sync::Arc};

use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
        SignatureScheme,
        client::danger::HandshakeSignatureValid,
        crypto::{
            CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs::default_provider,
            verify_tls12_signature, verify_tls13_signature,
        },
        pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
        server::{
            ParsedCertificate, WebPkiClientVerifier,
            danger::{ClientCertVerified, ClientCertVerifier},
        },
    },
};

use crate::outbound::tls_material;

#[derive(Hash)]
pub(crate) struct Options<'a> {
    pub certificate: &'a str,
    pub private_key: &'a str,
    pub client_auth_type: &'a str,
    pub client_auth_cert: &'a str,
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
        let provider = Arc::new(default_provider());
        let verifier = self.verifier(directory, &provider)?;
        let (certificate, private_key) = match (self.certificate, self.private_key) {
            ("", "") if verifier.offer_client_auth() => {
                return Err(invalid("client-auth requires a TLS certificate"));
            }
            ("", "") => return Ok(None),
            ("", _) | (_, "") => return Err(invalid("TLS requires certificate and private-key")),
            pair => pair,
        };
        let certificate = tls_material(directory, certificate)?;
        let chain = CertificateDer::pem_slice_iter(&certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let private_key = tls_material(directory, private_key)?;
        let key = PrivateKeyDer::from_pem_slice(&private_key).map_err(io::Error::other)?;
        let mut config = ServerConfig::builder_with_details(provider, crate::ntp::time_provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(io::Error::other)?;
        config.alpn_protocols = alpn;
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

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
