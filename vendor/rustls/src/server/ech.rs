//! Server-side Encrypted Client Hello, added for Oxidepath.
//!
//! The behaviour follows Go's `crypto/tls` server (as vendored by mihomo through
//! `metacubex/tls`): every configured key is tried in turn regardless of the
//! advertised config id, a failed decryption silently continues with the outer
//! hello, and no retry configurations are sent.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::common_state::CommonState;
use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkeSuite};
use crate::enums::{AlertDescription, ContentType};
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::HpkeKem;
use crate::msgs::handshake::{
    ClientHelloPayload, EncryptedClientHello, EncryptedClientHelloOuter, HandshakeMessagePayload,
    HandshakePayload, HpkeSymmetricCipherSuite,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::sync::Arc;

const ECH_VERSION: u16 = 0xfe0d;
const ECH_EXTENSION: u16 = 0xfe0d;
const ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

/// An encoded `ECHConfig` together with the KEM private key that opens it.
#[derive(Clone)]
pub struct EchServerKey {
    config: Vec<u8>,
    kem: HpkeKem,
    private_key: Vec<u8>,
}

impl EchServerKey {
    /// Parse one `ECHConfig` (including its version and length prefix) and keep
    /// the matching private key.
    pub fn new(config: Vec<u8>, private_key: Vec<u8>) -> Result<Self, Error> {
        let invalid = || Error::General("invalid ECH config".into());
        let mut r = Reader::init(&config);
        let version = u16::read(&mut r).map_err(|_| invalid())?;
        if version != ECH_VERSION {
            return Err(Error::General("unsupported ECH config version".into()));
        }
        let length = usize::from(u16::read(&mut r).map_err(|_| invalid())?);
        let mut contents = r.sub(length).map_err(|_| invalid())?;
        if r.any_left() {
            return Err(invalid());
        }
        let _config_id = u8::read(&mut contents).map_err(|_| invalid())?;
        let kem = HpkeKem::read(&mut contents).map_err(|_| invalid())?;
        Ok(Self {
            config,
            kem,
            private_key,
        })
    }
}

impl fmt::Debug for EchServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EchServerKey")
            .field("kem", &self.kem)
            .finish_non_exhaustive()
    }
}

/// Supplies the current ECH keys for each handshake, so they can change while the
/// server runs.
pub trait EchKeySource: fmt::Debug + Send + Sync {
    /// Keys tried in order for each offer.
    fn keys(&self) -> Arc<[EchServerKey]>;
}

impl EchKeySource for Arc<[EchServerKey]> {
    fn keys(&self) -> Arc<[EchServerKey]> {
        self.clone()
    }
}

/// Keys and HPKE implementations a server uses to accept ECH.
#[derive(Clone, Debug)]
pub struct EchServerConfig {
    /// Source of the keys tried for each offer.
    pub keys: Arc<dyn EchKeySource>,
    /// HPKE suites available for decryption.
    pub hpke_suites: &'static [&'static dyn Hpke],
}

/// ECH acceptance carried across the handshake.
pub(super) struct EchServerState {
    /// `None` when the client sent an inner-type extension directly.
    opener: Option<Box<dyn HpkeOpener>>,
    config_id: u8,
    suite: HpkeSymmetricCipherSuite,
}

fn client_hello<'a>(m: &'a Message<'_>) -> Option<(&'a ClientHelloPayload, &'a [u8])> {
    match &m.payload {
        MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(hello)),
            encoded,
        } => Some((hello, encoded.bytes())),
        _ => None,
    }
}

/// Process the first ClientHello.  Returns the state when ECH is accepted, with the
/// reconstructed inner hello when it was encrypted.
pub(super) fn accept(
    config: Option<&EchServerConfig>,
    m: &Message<'_>,
    common: &mut CommonState,
) -> Result<Option<(Option<Message<'static>>, EchServerState)>, Error> {
    let Some((hello, raw)) = client_hello(m) else {
        return Ok(None);
    };
    let outer = match &hello.encrypted_client_hello {
        None => return Ok(None),
        Some(EncryptedClientHello::Inner) => {
            return Ok(Some((
                None,
                EchServerState {
                    opener: None,
                    config_id: 0,
                    suite: HpkeSymmetricCipherSuite::default(),
                },
            )));
        }
        Some(EncryptedClientHello::Outer(outer)) => outer,
    };
    let Some(config) = config else {
        return Ok(None);
    };
    for key in config.keys.keys().iter() {
        let suite = HpkeSuite {
            kem: key.kem,
            sym: outer.cipher_suite,
        };
        let Some(hpke) = config
            .hpke_suites
            .iter()
            .find(|hpke| hpke.suite() == suite)
        else {
            continue;
        };
        let mut info = b"tls ech\x00".to_vec();
        info.extend_from_slice(&key.config);
        let Ok(mut opener) = hpke.setup_opener(
            &EncapsulatedSecret(outer.enc.0.clone()),
            &info,
            &HpkePrivateKey::from(key.private_key.clone()),
        ) else {
            continue;
        };
        let Ok(encoded_inner) = open(&mut *opener, raw, outer) else {
            continue;
        };
        let inner = decode_inner(m, raw, &encoded_inner).ok_or_else(|| {
            common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::InvalidEncryptedClientHello,
            )
        })?;
        return Ok(Some((
            Some(inner),
            EchServerState {
                opener: Some(opener),
                config_id: outer.config_id,
                suite: outer.cipher_suite,
            },
        )));
    }
    Ok(None)
}

/// Process the ClientHello that follows an accepting HelloRetryRequest.
pub(super) fn accept_retry(
    state: &mut EchServerState,
    m: &Message<'_>,
    common: &mut CommonState,
) -> Result<Option<Message<'static>>, Error> {
    let Some((hello, raw)) = client_hello(m) else {
        return Ok(None);
    };
    let outer = match (&hello.encrypted_client_hello, &mut state.opener) {
        (None, _) => {
            return Err(common.send_fatal_alert(
                AlertDescription::MissingExtension,
                PeerMisbehaved::InvalidEncryptedClientHello,
            ));
        }
        (Some(EncryptedClientHello::Inner), None) => return Ok(None),
        (Some(EncryptedClientHello::Outer(outer)), Some(_)) => outer,
        _ => {
            return Err(common.send_fatal_alert(
                AlertDescription::DecodeError,
                PeerMisbehaved::InvalidEncryptedClientHello,
            ));
        }
    };
    if outer.cipher_suite != state.suite || outer.config_id != state.config_id || !outer.enc.0.is_empty()
    {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::InvalidEncryptedClientHello,
        ));
    }
    let opener = state.opener.as_mut().expect("checked above");
    let encoded_inner = open(&mut **opener, raw, outer).map_err(|_| {
        common.send_fatal_alert(
            AlertDescription::DecryptError,
            PeerMisbehaved::InvalidEncryptedClientHello,
        )
    })?;
    decode_inner(m, raw, &encoded_inner)
        .map(Some)
        .ok_or_else(|| {
            common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::InvalidEncryptedClientHello,
            )
        })
}

fn open(
    opener: &mut dyn HpkeOpener,
    raw: &[u8],
    outer: &EncryptedClientHelloOuter,
) -> Result<Vec<u8>, Error> {
    let payload = &outer.payload.0;
    let mut aad = raw[4..].to_vec();
    if let Some(start) = aad
        .windows(payload.len())
        .position(|window| window == payload.as_slice())
    {
        aad[start..start + payload.len()].fill(0);
    }
    opener.open(&aad, payload)
}

struct RawHello<'a> {
    session_id: &'a [u8],
    extensions: Vec<(u16, &'a [u8])>,
}

fn read_u8_prefixed<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let length = usize::from(u8::read(r).ok()?);
    r.take(length)
}

fn read_u16_prefixed<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let length = usize::from(u16::read(r).ok()?);
    r.take(length)
}

fn read_extensions(data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut r = Reader::init(data);
    let mut extensions = Vec::new();
    while r.any_left() {
        let kind = u16::read(&mut r).ok()?;
        extensions.push((kind, read_u16_prefixed(&mut r)?));
    }
    Some(extensions)
}

fn read_outer(raw: &[u8]) -> Option<RawHello<'_>> {
    let mut r = Reader::init(raw.get(4..)?);
    r.take(2 + 32)?;
    let session_id = read_u8_prefixed(&mut r)?;
    read_u16_prefixed(&mut r)?;
    read_u8_prefixed(&mut r)?;
    let extensions = read_extensions(read_u16_prefixed(&mut r)?)?;
    Some(RawHello {
        session_id,
        extensions,
    })
}

fn push_u16_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// Rebuild the ClientHelloInner from its encoding, as in Go's `decodeInnerClientHello`.
fn decode_inner(m: &Message<'_>, raw: &[u8], encoded: &[u8]) -> Option<Message<'static>> {
    let outer = read_outer(raw)?;
    let mut r = Reader::init(encoded);
    let version_and_random = r.take(2 + 32)?;
    if !read_u8_prefixed(&mut r)?.is_empty() {
        return None;
    }
    let cipher_suites = read_u16_prefixed(&mut r)?;
    let compression = read_u8_prefixed(&mut r)?;
    let extensions = read_extensions(read_u16_prefixed(&mut r)?)?;
    if r.rest().iter().any(|byte| *byte != 0) {
        return None;
    }

    let mut rebuilt = Vec::new();
    let mut outer_seen = false;
    for (kind, data) in extensions {
        if kind != ECH_OUTER_EXTENSIONS {
            rebuilt.extend_from_slice(&kind.to_be_bytes());
            push_u16_prefixed(&mut rebuilt, data);
            continue;
        }
        if outer_seen {
            return None;
        }
        outer_seen = true;
        let mut list = Reader::init(data);
        let referenced = read_u8_prefixed(&mut list)?;
        if list.any_left() || referenced.is_empty() || referenced.len() % 2 != 0 {
            return None;
        }
        // References must follow the outer order without repeats.
        let mut index = 0;
        for pair in referenced.chunks_exact(2) {
            let wanted = u16::from_be_bytes([pair[0], pair[1]]);
            if wanted == ECH_EXTENSION || wanted == ECH_OUTER_EXTENSIONS {
                return None;
            }
            let found = outer.extensions[index..]
                .iter()
                .position(|(kind, _)| *kind == wanted)?;
            let (kind, data) = outer.extensions[index + found];
            rebuilt.extend_from_slice(&kind.to_be_bytes());
            push_u16_prefixed(&mut rebuilt, data);
            index += found + 1;
        }
    }

    let mut body = Vec::new();
    body.extend_from_slice(version_and_random);
    body.push(outer.session_id.len() as u8);
    body.extend_from_slice(outer.session_id);
    push_u16_prefixed(&mut body, cipher_suites);
    body.push(compression.len() as u8);
    body.extend_from_slice(compression);
    push_u16_prefixed(&mut body, &rebuilt);
    let length = u32::try_from(body.len()).ok()?;
    if length >= 1 << 24 {
        return None;
    }
    let mut message = Vec::with_capacity(body.len() + 4);
    message.push(1);
    message.extend_from_slice(&length.to_be_bytes()[1..]);
    message.extend_from_slice(&body);

    let payload = MessagePayload::new(ContentType::Handshake, m.version, &message)
        .ok()?
        .into_owned();
    let MessagePayload::Handshake {
        parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(inner)),
        ..
    } = &payload
    else {
        return None;
    };
    if !matches!(inner.encrypted_client_hello, Some(EncryptedClientHello::Inner)) {
        return None;
    }
    match &inner.supported_versions {
        Some(versions) if versions.tls13 && !versions.tls12 => {}
        _ => return None,
    }
    Some(Message {
        version: m.version,
        payload,
    })
}
