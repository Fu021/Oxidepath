use std::{
    fmt, io,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{PrivateKey, UnparsedPublicKey, X25519, agree},
    hkdf::{HKDF_SHA256, Salt},
    hmac::{HMAC_SHA512, Key, verify},
    rand as secure_random,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls_shaped::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
        FixedX25519KeyShare, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        WebPkiSupportedAlgorithms,
        aws_lc_rs::{default_provider, kx_group},
        verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::tunnel::shaped_tls;

use super::{
    CertificateCheck,
    tls_fingerprint::{self, Mode, Profile},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Options {
    public_key: String,
    short_id: String,
    support_x25519mlkem768: bool,
}

struct Config {
    public_key: [u8; 32],
    short_id: [u8; 8],
    hybrid: bool,
}

impl Options {
    pub fn enabled(&self) -> bool {
        !self.public_key.is_empty()
    }

    pub fn client(
        &self,
        name: &str,
        fingerprint: &str,
        tls: bool,
        network: &str,
    ) -> io::Result<Option<Client>> {
        let Some(config) = self.parse()? else {
            return Ok(None);
        };
        if !tls {
            return Err(invalid("REALITY requires TLS"));
        }
        if network == "ws" {
            return Ok(None);
        }
        Client::new(name, config, fingerprint).map(Some)
    }

    fn parse(&self) -> io::Result<Option<Config>> {
        if !self.enabled() {
            return Ok(None);
        }
        let encoded = self.public_key.replace(['\r', '\n'], "");
        let public_key = URL_SAFE_NO_PAD
            .decode(encoded)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| invalid("invalid REALITY public key"))?;
        let encoded = self.short_id.as_bytes();
        let mut short_id = [0; 8];
        if encoded.len() > 2 * short_id.len() || !encoded.len().is_multiple_of(2) {
            return Err(invalid("invalid REALITY short ID length"));
        }
        for (pair, byte) in encoded.chunks_exact(2).zip(&mut short_id) {
            let high = char::from(pair[0]).to_digit(16);
            let low = char::from(pair[1]).to_digit(16);
            *byte = high
                .zip(low)
                .map(|(high, low)| ((high << 4) | low) as u8)
                .ok_or_else(|| invalid("invalid REALITY short ID"))?;
        }
        Ok(Some(Config {
            public_key,
            short_id,
            hybrid: self.support_x25519mlkem768,
        }))
    }
}

pub(super) struct Client {
    config: Config,
    name: ServerName<'static>,
    profile: Option<Profile>,
    cover: Arc<CertificateCheck>,
}

impl Client {
    fn new(name: &str, config: Config, fingerprint: &str) -> io::Result<Self> {
        Ok(Self {
            config,
            name: ServerName::try_from(name.to_owned()).map_err(invalid)?,
            profile: Profile::parse(fingerprint)?,
            cover: Arc::new(CertificateCheck::new(false, "", "")?),
        })
    }

    pub async fn connect<Io>(&self, socket: Io) -> io::Result<shaped_tls::Stream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = self
            .profile
            .ok_or_else(|| invalid("REALITY requires a client fingerprint"))?;
        let mut provider = default_provider();
        provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
        if self.config.hybrid {
            provider.kx_groups.insert(0, kx_group::X25519MLKEM768);
        }
        let session = Arc::new(Session::new(
            &self.config,
            Arc::clone(&self.cover),
            provider.signature_verification_algorithms,
        )?);
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls_shaped::version::TLS13])
            .map_err(invalid)?
            .dangerous()
            .with_custom_certificate_verifier(session.clone())
            .with_no_client_auth();
        let mode = Mode::Reality {
            hybrid: self.config.hybrid,
        };
        tls_fingerprint::configure(&mut config, profile, mode);
        config.client_hello_customizer = Some(Arc::new(Hello {
            fingerprint: tls_fingerprint::ClientHello { profile, mode },
            session: session.clone(),
        }));
        config.resumption = Resumption::disabled();
        let mut stream =
            shaped_tls::Stream::connect(socket, Arc::new(config), self.name.clone()).await?;
        if session.authenticated.load(Ordering::Relaxed) {
            return Ok(stream);
        }
        let _ = stream.shutdown().await;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY authentication failed",
        ))
    }
}

struct Session {
    secret: [u8; 32],
    exchange: [u8; 32],
    short_id: [u8; 8],
    key: OnceLock<[u8; 32]>,
    authenticated: AtomicBool,
    cover: Arc<CertificateCheck>,
    signatures: WebPkiSupportedAlgorithms,
}

impl Session {
    fn new(
        config: &Config,
        cover: Arc<CertificateCheck>,
        signatures: WebPkiSupportedAlgorithms,
    ) -> io::Result<Self> {
        let mut secret = [0; 32];
        secure_random::fill(&mut secret).map_err(invalid)?;
        let private = PrivateKey::from_private_key(&X25519, &secret).map_err(invalid)?;
        let peer = UnparsedPublicKey::new(&X25519, config.public_key);
        let exchange = agree(
            &private,
            peer,
            invalid("invalid REALITY key exchange"),
            |shared| shared.try_into().map_err(invalid),
        )?;
        Ok(Self {
            secret,
            exchange,
            short_id: config.short_id,
            key: OnceLock::new(),
            authenticated: AtomicBool::new(false),
            cover,
            signatures,
        })
    }

    fn authenticates(&self, certificate: &CertificateDer<'_>) -> Option<()> {
        let parsed = ParsedCertificate::try_from(certificate).ok()?;
        let spki = parsed.subject_public_key_info();
        let public_key = spki
            .as_ref()
            .strip_prefix(b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00")
            .filter(|key| key.len() == 32)?;
        let mut certificate = certificate.as_ref();
        let mut body = der_value(&mut certificate, 0x30)?;
        der_value(&mut body, 0x30)?;
        der_value(&mut body, 0x30)?;
        let signature = der_value(&mut body, 0x03)?.strip_prefix(&[0])?;
        let key = Key::new(HMAC_SHA512, self.key.get()?);
        verify(&key, public_key, signature).ok()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Session").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Hello {
    fingerprint: tls_fingerprint::ClientHello,
    session: Arc<Session>,
}

impl ClientHelloCustomizer for Hello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = self
            .fingerprint
            .build_client_hello_plan(context)?
            .unwrap_or_default();
        Ok(Some(
            plan.with_fixed_x25519(FixedX25519KeyShare::new(self.session.secret))
                .with_finalizer(self.session.clone()),
        ))
    }
}

impl FinalizesClientHello for Session {
    fn finalize_client_hello(&self, hello: &mut Vec<u8>) -> Result<(), Error> {
        let invalid = || Error::General("invalid REALITY ClientHello".into());
        let random: [u8; 32] = hello
            .get(6..38)
            .and_then(|value| value.try_into().ok())
            .ok_or_else(invalid)?;
        if hello.get(38) != Some(&32) {
            return Err(invalid());
        }
        hello.get_mut(39..71).ok_or_else(invalid)?.fill(0);
        let mut key = [0; 32];
        Salt::new(HKDF_SHA256, &random[..20])
            .extract(&self.exchange)
            .expand(&[b"REALITY"], HKDF_SHA256)
            .and_then(|material| material.fill(&mut key))
            .map_err(|_| invalid())?;
        self.key.set(key).map_err(|_| invalid())?;
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| invalid())?);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?;
        let mut payload = [0; 16];
        payload[..8].copy_from_slice(&now.as_secs().to_be_bytes());
        payload[..3].copy_from_slice(&[1, 8, 2]);
        payload[8..].copy_from_slice(&self.short_id);
        let nonce = Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| invalid())?;
        let tag = aead
            .seal_in_place_separate_tag(nonce, Aad::from(hello.as_slice()), &mut payload)
            .map_err(|_| invalid())?;
        hello[39..55].copy_from_slice(&payload);
        hello[55..71].copy_from_slice(tag.as_ref());
        Ok(())
    }
}

impl ServerCertVerifier for Session {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.authenticates(end_entity).is_some() {
            self.authenticated.store(true, Ordering::Relaxed);
        } else {
            self.cover
                .verify(
                    end_entity,
                    intermediates,
                    name,
                    now,
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                        .signature_verification_algorithms,
                )
                .map_err(|error| Error::General(error.to_string()))?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("REALITY requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signature, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}

fn der_value<'a>(source: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    if *source.first()? != tag {
        return None;
    }
    let first = *source.get(1)?;
    let (start, size) = if first & 0x80 == 0 {
        (2, usize::from(first))
    } else {
        let after = 2 + usize::from(first & 0x7f);
        let size = source
            .get(2..after)?
            .iter()
            .try_fold(0_usize, |number, byte| {
                number.checked_mul(256)?.checked_add(usize::from(*byte))
            })?;
        (after, size)
    };
    let end = start.checked_add(size)?;
    let body = source.get(start..end)?;
    *source = &source[end..];
    Some(body)
}

fn invalid(error: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}
