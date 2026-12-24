mod fallback;
mod handshake;

use std::{
    collections::HashSet,
    io,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{PrivateKey, UnparsedPublicKey, X25519, agree},
    hmac,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    select,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig, SignatureAlgorithm, SignatureScheme,
        crypto::aws_lc_rs::{default_provider, sign::any_supported_type},
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer},
        server::CoverHandshake,
        sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
        version::TLS13,
    },
    server::TlsStream,
};

use crate::{
    inbound::tunnel::parse_target,
    runtime::Snapshot,
    tunnel::{
        Target, inner,
        reality::{authentication_key, short_id},
        replay::Replay,
        vision::RecordStream,
    },
};

use super::HANDSHAKE_TIMEOUT;

pub(super) type SecureStream = TlsStream<RecordStream<Replay<TcpStream>>>;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(in crate::inbound) struct Options {
    dest: String,
    private_key: String,
    short_id: Vec<String>,
    server_names: Vec<String>,
    max_time_difference: i64,
    proxy: String,
    limit_fallback_upload: fallback::Limit,
    limit_fallback_download: fallback::Limit,
}

impl Options {
    pub(in crate::inbound) fn enabled(&self) -> bool {
        !self.private_key.is_empty()
    }
}

pub(super) struct Server {
    destination: Option<Target>,
    proxy: String,
    private_key: PrivateKey,
    short_ids: HashSet<[u8; 8]>,
    server_names: HashSet<String>,
    max_time_difference: i64,
    signing_key: Arc<dyn SigningKey>,
    public_key: [u8; 32],
    upload: fallback::Limit,
    download: fallback::Limit,
}

impl Server {
    pub(super) fn new(options: Options) -> io::Result<Option<Self>> {
        if !options.enabled() {
            return Ok(None);
        }
        // Errors read like mihomo's `listener/reality` builder.
        let key = crate::go_base64::RAW_URL
            .decode(&options.private_key)
            .map_err(|_| {
                invalid(format!(
                    "decode private key: illegal base64 data at input byte {}",
                    raw_url_error_offset(&options.private_key)
                ))
            })?;
        if key.len() != 32 {
            return Err(invalid("invalid private key"));
        }
        let private_key = PrivateKey::from_private_key(&X25519, &key).map_err(io::Error::other)?;
        let short_ids = options
            .short_id
            .iter()
            .enumerate()
            .map(|(index, value)| {
                if value.len() / 2 > 8 {
                    return Err(invalid(format!("invalid short_id[{index}]: {value}")));
                }
                short_id(value).ok_or_else(|| {
                    invalid(format!(
                        "decode short_id[{index}] '{value}': {}",
                        hex_error(value)
                    ))
                })
            })
            .collect::<io::Result<_>>()?;
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).map_err(io::Error::other)?;
        let signing_key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_ref(),
        )))
        .map_err(io::Error::other)?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(io::Error::other)?;
        let public_key = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| invalid("invalid REALITY certificate public key"))?;
        Ok(Some(Self {
            destination: parse_target(&options.dest),
            proxy: options.proxy,
            private_key,
            short_ids,
            server_names: options.server_names.into_iter().collect(),
            max_time_difference: options.max_time_difference,
            signing_key,
            public_key,
            upload: options.limit_fallback_upload,
            download: options.limit_fallback_download,
        }))
    }

    pub(super) async fn accept(
        &self,
        mut stream: TcpStream,
        snapshot: &Snapshot,
    ) -> io::Result<Option<SecureStream>> {
        let destination = self
            .destination
            .clone()
            .ok_or_else(|| invalid("invalid REALITY destination"))?;
        let mut cover = timeout(
            HANDSHAKE_TIMEOUT,
            inner::connect(snapshot, &self.proxy, destination),
        )
        .await??;
        // The cover sees the original ClientHello whether authentication succeeds or fails.
        let greeting = handshake::read_greeting(&mut stream, &mut cover).await?;
        let Some(key) = greeting
            .handshake
            .and_then(|hello| self.authenticate(hello))
        else {
            fallback::relay(
                stream,
                cover,
                &greeting.received,
                self.upload,
                self.download,
            )
            .await?;
            return Ok(None);
        };
        let reply = timeout(HANDSHAKE_TIMEOUT, handshake::read_cover(&mut cover)).await??;
        let (hello, records, missing) = match reply {
            handshake::Cover::Handshake {
                hello,
                records,
                missing,
            } => (hello, records, missing),
            handshake::Cover::Other(received) => {
                fallback::relay(stream, cover, &received, self.upload, self.download).await?;
                return Ok(None);
            }
        };

        let mut provider = default_provider();
        provider
            .cipher_suites
            .retain(|suite| u16::from(suite.suite()) == hello.cipher);
        provider
            .kx_groups
            .retain(|group| u16::from(group.name()) == hello.group);
        let certified_key = CertifiedKey::new(
            vec![certificate(&self.public_key, &key)],
            Arc::new(RealitySigningKey(Arc::clone(&self.signing_key))),
        );
        let mut config =
            ServerConfig::builder_with_details(Arc::new(provider), crate::ntp::time_provider())
                .with_protocol_versions(&[&TLS13])
                .map_err(io::Error::other)?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
        config.cover = Some(CoverHandshake {
            random: hello.random,
            records,
        });
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let stream = RecordStream::new(Replay {
            prefix: greeting.wire,
            stream,
        });
        let handshake = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
        select! {
            result = handshake => result?.map(Some),
            // A cover which gives up ends the handshake, as it would for its own clients.
            error = cover_closed(cover, missing) => Err(error),
        }
    }

    fn authenticate(&self, mut message: Vec<u8>) -> Option<[u8; 32]> {
        let hello = handshake::Client::parse(&message)?;
        if !self.server_names.contains(hello.server_name) {
            return None;
        }
        let x25519 = UnparsedPublicKey::new(&X25519, hello.x25519_share);
        let key = agree(&self.private_key, x25519, (), |exchange| {
            authentication_key(exchange, &hello.random).map_err(|_| ())
        })
        .ok()?;
        let iv = Nonce::try_assume_unique_for_key(&hello.random[20..]).ok()?;
        let mut session_id = hello.session_id;
        message[39..71].fill(0);
        let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).ok()?);
        let plaintext = aead
            .open_in_place(iv, Aad::from(message), &mut session_id)
            .ok()?;
        let id: [u8; 8] = plaintext.get(8..16)?.try_into().ok()?;
        let timestamp = u32::from_be_bytes(plaintext.get(4..8)?.try_into().ok()?);
        (self.short_ids.contains(&id) && self.valid_time(timestamp)).then_some(key)
    }

    fn valid_time(&self, timestamp: u32) -> bool {
        if self.max_time_difference == 0 {
            return true;
        }
        let time = UNIX_EPOCH + Duration::from_secs(u64::from(timestamp));
        let now = crate::ntp::now();
        let distance = now
            .duration_since(time)
            .unwrap_or_else(|error| error.duration());
        u64::try_from(self.max_time_difference)
            .is_ok_and(|maximum| distance <= Duration::from_micros(maximum))
    }
}

#[derive(Debug)]
struct RealitySigningKey(Arc<dyn SigningKey>);

impl SigningKey for RealitySigningKey {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // Authenticated REALITY peers use Ed25519 even when the browser profile omits it.
        self.0.choose_scheme(&[SignatureScheme::ED25519])
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

/// Completes when the cover closes the connection instead of waiting for the client.
async fn cover_closed(mut cover: impl AsyncRead + Unpin, missing: usize) -> io::Error {
    let mut rest = (&mut cover).take(missing as u64);
    let received = match tokio::io::copy(&mut rest, &mut tokio::io::sink()).await {
        Ok(_) => cover.read(&mut [0; 1]).await,
        Err(error) => Err(error),
    };
    match received {
        Ok(0) => io::ErrorKind::UnexpectedEof.into(),
        Ok(_) => std::future::pending().await,
        Err(error) => error,
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// REALITY places HMAC-SHA512 of the public key in the certificate signature.
// The TLS CertificateVerify message still uses the Ed25519 private key.
fn certificate(public: &[u8], key: &[u8; 32]) -> CertificateDer<'static> {
    const BEFORE_PUBLIC_KEY: &[u8] = b"\x30\x81\xaf\x30\x63\xa0\x03\x02\x01\x02\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x30\x00\x30\x22\x18\x0f\x30\x30\x30\x31\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x18\x0f\x30\x30\x30\x31\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x30\x00\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    const BEFORE_SIGNATURE: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00";
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, key), public);
    let mut der = Vec::with_capacity(BEFORE_PUBLIC_KEY.len() + 32 + BEFORE_SIGNATURE.len() + 64);
    der.extend_from_slice(BEFORE_PUBLIC_KEY);
    der.extend_from_slice(public);
    der.extend_from_slice(BEFORE_SIGNATURE);
    der.extend_from_slice(mac.as_ref());
    CertificateDer::from(der)
}

/// The offset Go's `base64.RawURLEncoding` reports for text it cannot decode.
fn raw_url_error_offset(text: &str) -> usize {
    let valid = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
    text.bytes()
        .position(|byte| !valid(byte))
        .unwrap_or_else(|| text.len().saturating_sub(1))
}

/// Go's `encoding/hex` error for a short ID that does not decode.
fn hex_error(text: &str) -> String {
    // `%#U` of the offending byte; Go adds the quoted character when it prints.
    match text.bytes().find(|byte| !byte.is_ascii_hexdigit()) {
        Some(byte) if byte.is_ascii_graphic() || byte == b' ' => {
            format!(
                "encoding/hex: invalid byte: U+{byte:04X} '{}'",
                char::from(byte)
            )
        }
        Some(byte) => format!("encoding/hex: invalid byte: U+{byte:04X}"),
        None => "encoding/hex: odd length hex string".into(),
    }
}
