//! mihomo's Sudoku protocol: a puzzle-based byte obfuscation layer carrying an AEAD
//! record stream, keyed by a pre-shared key or Ed25519 key material.

mod codec;
mod go_rand;
pub(crate) mod http_mask;
pub(crate) mod mux;
pub(crate) mod split;
pub(crate) mod table;
pub(crate) mod websocket;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral},
    digest::{SHA256, digest},
    hkdf::{HKDF_SHA256, KeyType, Prk, Salt},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use curve25519_dalek::{Scalar, edwards::CompressedEdwardsY};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::tunnel::Target;

use codec::{Decoder, Encoder};
pub(crate) use table::Table;

const RECORD_HEADER: usize = 12;
const MAX_FRAME_BODY: usize = 65535;
const TAG: usize = 16;
const KEY_UPDATE_BYTES: u64 = 32 << 20;
const READ_CHUNK: usize = 32 * 1024;

const KIP_MAGIC: &[u8; 3] = b"kip";
pub(crate) const KIP_CLIENT_HELLO: u8 = 0x01;
pub(crate) const KIP_SERVER_HELLO: u8 = 0x02;
pub(crate) const KIP_OPEN_TCP: u8 = 0x10;
pub(crate) const KIP_START_MUX: u8 = 0x11;
pub(crate) const KIP_START_UOT: u8 = 0x12;
pub(crate) const KIP_KEEP_ALIVE: u8 = 0x14;
const KIP_FEATURES: u32 = 1 | 1 << 1 | 1 << 2 | 1 << 4;
const HELLO_MINIMUM: usize = 8 + 8 + 16 + 32 + 4;
const HANDSHAKE_SKEW: u64 = 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Aead {
    ChaCha20Poly1305,
    Aes128Gcm,
    None,
}

impl Aead {
    pub fn parse(method: &str) -> io::Result<Self> {
        match method {
            "" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "none" => Ok(Self::None),
            _ => Err(invalid(format!(
                "invalid aead-method: {method}, must be one of: aes-128-gcm, chacha20-poly1305, none"
            ))),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::None => "none",
        }
    }
}

/// Settings shared by both peers of one connection.
#[derive(Clone)]
pub(crate) struct Settings {
    pub aead: Aead,
    pub padding: (u8, u8),
    pub pure_downlink: bool,
}

/// `ResolvePadding` plus mihomo's 0–100 and min ≤ max validation.
pub(crate) fn padding(minimum: Option<i64>, maximum: Option<i64>) -> io::Result<(u8, u8)> {
    let mut low = minimum.unwrap_or(10);
    let mut high = maximum.unwrap_or(30);
    if minimum.is_none() && maximum.is_some() && high < low {
        low = high;
    }
    if maximum.is_none() && minimum.is_some() && high < low {
        high = low;
    }
    if !(0..=100).contains(&low) {
        return Err(invalid(format!(
            "padding-min must be between 0 and 100, got {low}"
        )));
    }
    if !(0..=100).contains(&high) {
        return Err(invalid(format!(
            "padding-max must be between 0 and 100, got {high}"
        )));
    }
    if high < low {
        return Err(invalid(format!(
            "padding-max ({high}) must be >= padding-min ({low})"
        )));
    }
    Ok((low as u8, high as u8))
}

/// `ClientAEADSeed`: Ed25519 private material becomes its public key; PSKs stay as-is.
pub(crate) fn client_seed(key: &str) -> String {
    let key = key.trim();
    let Some(bytes) = decode_hex(key) else {
        return key.to_owned();
    };
    if bytes.len() == 32
        && let Some(point) = CompressedEdwardsY::from_slice(&bytes)
            .ok()
            .and_then(|point| point.decompress())
    {
        return encode_hex(point.compress().as_bytes());
    }
    let scalar =
        |bytes: &[u8]| Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes.try_into().ok()?));
    let sum = match bytes.len() {
        32 => scalar(&bytes),
        64 => scalar(&bytes[..32])
            .zip(scalar(&bytes[32..]))
            .map(|(r, k)| r + k),
        _ => None,
    };
    match sum {
        Some(sum) => encode_hex(
            curve25519_dalek::EdwardsPoint::mul_base(&sum)
                .compress()
                .as_bytes(),
        ),
        None => key.to_owned(),
    }
}

/// `ServerAEADSeed` resolves to the same canonical seed as the client.
pub(crate) fn server_seed(key: &str) -> String {
    client_seed(key)
}

/// `kipUserHashFromKey`: hex keys hash their raw bytes.
fn user_hash(key: &str) -> [u8; 8] {
    let key = key.trim();
    let mut out = [0; 8];
    if key.is_empty() {
        return out;
    }
    let sum = match decode_hex(key).filter(|bytes| !bytes.is_empty()) {
        Some(bytes) => digest(&SHA256, &bytes),
        None => digest(&SHA256, key.as_bytes()),
    };
    out.copy_from_slice(&sum.as_ref()[..8]);
    out
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(value.get(index..index + 2)?, 16).ok())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(prk: &Prk, info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    prk.expand(&[info], Length(32))
        .and_then(|okm| okm.fill(&mut out))
        .expect("32-byte HKDF output");
    out
}

/// `derivePSKDirectionalBases`: (client→server, server→client).
fn psk_bases(seed: &str) -> ([u8; 32], [u8; 32]) {
    let sum = digest(&SHA256, seed.as_bytes());
    let prk = Prk::new_less_safe(HKDF_SHA256, sum.as_ref());
    (
        expand(&prk, b"sudoku-psk-c2s"),
        expand(&prk, b"sudoku-psk-s2c"),
    )
}

fn session_bases(seed: &str, shared: &[u8], nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let sum = digest(&SHA256, seed.as_bytes());
    let prk = Salt::new(HKDF_SHA256, sum.as_ref()).extract(&[shared, nonce].concat());
    (
        expand(&prk, b"sudoku-session-c2s"),
        expand(&prk, b"sudoku-session-s2c"),
    )
}

fn random_counter<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    loop {
        SystemRandom::new()
            .fill(&mut bytes)
            .expect("system randomness");
        if bytes.iter().any(|&b| b != 0) && bytes.iter().any(|&b| b != 0xff) {
            return bytes;
        }
    }
}

/// One direction of the AEAD record layer.
struct Keys {
    aead: Aead,
    base: [u8; 32],
    epoch: u32,
    key: Option<(u32, LessSafeKey)>,
}

impl Keys {
    fn new(aead: Aead, base: [u8; 32]) -> Self {
        Self {
            aead,
            base,
            epoch: 0,
            key: None,
        }
    }

    fn key(&mut self, epoch: u32) -> &LessSafeKey {
        if self
            .key
            .as_ref()
            .is_none_or(|(current, _)| *current != epoch)
        {
            let mut message = b"sudoku-record:".to_vec();
            message.extend_from_slice(self.aead.name().as_bytes());
            message.extend_from_slice(&epoch.to_be_bytes());
            let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &self.base), &message);
            let key = match self.aead {
                Aead::Aes128Gcm => UnboundKey::new(&AES_128_GCM, &tag.as_ref()[..16]),
                _ => UnboundKey::new(&CHACHA20_POLY1305, tag.as_ref()),
            }
            .expect("record key");
            self.key = Some((epoch, LessSafeKey::new(key)));
        }
        &self.key.as_ref().expect("record key").1
    }
}

struct Sealer {
    keys: Keys,
    seq: u64,
    sent: u64,
    updates: u64,
}

impl Sealer {
    fn new(aead: Aead, base: [u8; 32]) -> Self {
        let mut keys = Keys::new(aead, base);
        keys.epoch = u32::from_be_bytes(random_counter());
        Self {
            keys,
            seq: u64::from_be_bytes(random_counter()),
            sent: 0,
            updates: 0,
        }
    }

    fn seal(&mut self, plain: &[u8], encoder: &mut Encoder, out: &mut Vec<u8>) -> io::Result<()> {
        if self.keys.aead == Aead::None {
            encoder.encode(plain, out);
            return Ok(());
        }
        for chunk in plain.chunks(MAX_FRAME_BODY - RECORD_HEADER - TAG) {
            let mut header = [0; RECORD_HEADER];
            header[..4].copy_from_slice(&self.keys.epoch.to_be_bytes());
            header[4..].copy_from_slice(&self.seq.to_be_bytes());
            self.seq = self.seq.wrapping_add(1);
            let mut frame = Vec::with_capacity(2 + RECORD_HEADER + chunk.len() + TAG);
            frame.extend_from_slice(&((RECORD_HEADER + chunk.len() + TAG) as u16).to_be_bytes());
            frame.extend_from_slice(&header);
            let mut body = chunk.to_vec();
            let epoch = self.keys.epoch;
            self.keys
                .key(epoch)
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(header),
                    Aad::from(header),
                    &mut body,
                )
                .map_err(|_| io::Error::other("Sudoku record encryption failed"))?;
            frame.extend_from_slice(&body);
            encoder.encode(&frame, out);
            self.sent += chunk.len() as u64;
            if self.sent >= KEY_UPDATE_BYTES * (self.updates + 1) {
                self.keys.epoch = self.keys.epoch.wrapping_add(1);
                self.updates += 1;
                self.seq = u64::from_be_bytes(random_counter());
            }
        }
        Ok(())
    }
}

struct Opener {
    keys: Keys,
    /// The next expected (epoch, sequence), once the first record arrived.
    position: Option<(u32, u64)>,
}

impl Opener {
    fn new(aead: Aead, base: [u8; 32]) -> Self {
        Self {
            keys: Keys::new(aead, base),
            position: None,
        }
    }

    /// Opens every complete record in `input`, appending plaintext to `out`.
    fn open(&mut self, input: &mut Vec<u8>, out: &mut Vec<u8>) -> io::Result<()> {
        if self.keys.aead == Aead::None {
            out.append(input);
            return Ok(());
        }
        let mut offset = 0;
        while let Some(length) = input.get(offset..offset + 2) {
            let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
            if length < RECORD_HEADER {
                return Err(invalid_data("frame too short"));
            }
            let Some(body) = input.get_mut(offset + 2..offset + 2 + length) else {
                break;
            };
            let (header, sealed) = body.split_at_mut(RECORD_HEADER);
            let header: [u8; RECORD_HEADER] = (&*header).try_into().expect("record header");
            let epoch = u32::from_be_bytes(header[..4].try_into().expect("epoch"));
            let seq = u64::from_be_bytes(header[4..].try_into().expect("sequence"));
            if let Some((expected_epoch, expected_seq)) = self.position
                && (epoch < expected_epoch
                    || (epoch == expected_epoch && seq != expected_seq)
                    || epoch - expected_epoch > 8)
            {
                return Err(invalid_data("Sudoku record out of order"));
            }
            let plain = self
                .keys
                .key(epoch)
                .open_in_place(
                    Nonce::assume_unique_for_key(header),
                    Aad::from(header),
                    sealed,
                )
                .map_err(|_| invalid_data("Sudoku record decryption failed"))?;
            out.extend_from_slice(plain);
            self.position = Some((epoch, seq.wrapping_add(1)));
            offset += 2 + length;
        }
        input.drain(..offset);
        Ok(())
    }
}

/// A Sudoku connection after the obfuscation and record layers are set up.
pub(crate) struct Stream<Io> {
    io: Io,
    encoder: Encoder,
    decoder: Decoder,
    sealer: Sealer,
    opener: Opener,
    decoded: Vec<u8>,
    plain: Vec<u8>,
    plain_offset: usize,
    pending: Vec<u8>,
    pending_offset: usize,
    raw: Box<[u8]>,
    /// Raw bytes kept until the handshake succeeds, for fallback replay.
    recorded: Option<Vec<u8>>,
    eof: bool,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        io: Io,
        encoder: Encoder,
        decoder: Decoder,
        aead: Aead,
        send: [u8; 32],
        receive: [u8; 32],
        recorded: Option<Vec<u8>>,
    ) -> Self {
        Self {
            io,
            encoder,
            decoder,
            sealer: Sealer::new(aead, send),
            opener: Opener::new(aead, receive),
            decoded: Vec::new(),
            plain: Vec::new(),
            plain_offset: 0,
            pending: Vec::new(),
            pending_offset: 0,
            raw: vec![0; READ_CHUNK].into_boxed_slice(),
            recorded,
            eof: false,
        }
    }

    fn feed(&mut self, wire: &[u8]) -> io::Result<()> {
        self.decoder.decode(wire, &mut self.decoded)?;
        if self.plain_offset == self.plain.len() {
            self.plain.clear();
            self.plain_offset = 0;
        }
        self.opener.open(&mut self.decoded, &mut self.plain)
    }

    fn rekey(&mut self, send: [u8; 32], receive: [u8; 32]) {
        let aead = self.sealer.keys.aead;
        self.sealer = Sealer::new(aead, send);
        self.opener = Opener::new(aead, receive);
    }

    pub fn into_inner(self) -> Io {
        self.io
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            let written = ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.pending[self.pending_offset..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_offset += written;
        }
        self.pending.clear();
        self.pending_offset = 0;
        Poll::Ready(Ok(()))
    }

    async fn read_message(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut header = [0; 6];
        self.read_exact(&mut header).await?;
        if &header[..3] != KIP_MAGIC {
            return Err(invalid_data("kip protocol error: bad magic"));
        }
        let mut payload = vec![0; usize::from(u16::from_be_bytes([header[4], header[5]]))];
        self.read_exact(&mut payload).await?;
        Ok((header[3], payload))
    }

    pub async fn write_message(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let mut message = Vec::with_capacity(6 + payload.len());
        message.extend_from_slice(KIP_MAGIC);
        message.push(kind);
        message.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        message.extend_from_slice(payload);
        self.write_all(&message).await?;
        self.flush().await
    }

    /// `ReadServerSession`: the first control message after the handshake.
    pub async fn read_session(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            let (kind, payload) = self.read_message().await?;
            if kind != KIP_KEEP_ALIVE {
                return Ok((kind, payload));
            }
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_offset < this.plain.len() {
                let count = buf.remaining().min(this.plain.len() - this.plain_offset);
                buf.put_slice(&this.plain[this.plain_offset..this.plain_offset + count]);
                this.plain_offset += count;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut raw = ReadBuf::new(&mut this.raw);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut raw))?;
            let filled = raw.filled().len();
            if filled == 0 {
                this.eof = true;
                continue;
            }
            let wire = this.raw[..filled].to_vec();
            if let Some(recorded) = &mut this.recorded {
                recorded.extend_from_slice(&wire);
            }
            this.feed(&wire)?;
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = buf.len().min(MAX_FRAME_BODY - RECORD_HEADER - TAG);
        let mut out = std::mem::take(&mut this.pending);
        this.sealer
            .seal(&buf[..accepted], &mut this.encoder, &mut out)?;
        this.pending = out;
        // The data is accepted; flushing continues in later polls.
        let _ = this.poll_pending(cx)?;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Client configuration for one outbound.
pub(crate) struct Client {
    pub key: String,
    pub seed: String,
    pub tables: Vec<Arc<Table>>,
    pub settings: Settings,
}

struct PendingHello {
    private: EphemeralPrivateKey,
    nonce: [u8; 16],
}

impl Client {
    /// `ClientHandshake`: obfuscation, PSK records, then the KIP key exchange.
    pub async fn handshake<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: Io,
    ) -> io::Result<Stream<Io>> {
        let (mut stream, hello) = self.begin(io).await?;
        self.finish(&mut stream, hello).await?;
        Ok(stream)
    }

    // The HTTP transports can send the same hello in the opening HTTP
    // request and receive its reply before a bidirectional stream exists.
    async fn begin<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: Io,
    ) -> io::Result<(Stream<Io>, PendingHello)> {
        let (table, hint) = if self.tables.len() == 1 {
            (Arc::clone(&self.tables[0]), None)
        } else {
            let mut pick = [0];
            SystemRandom::new()
                .fill(&mut pick)
                .map_err(|_| io::Error::other("random table pick failed"))?;
            let table = Arc::clone(&self.tables[usize::from(pick[0]) % self.tables.len()]);
            let hint = table.hint;
            (table, Some(hint))
        };
        let encoder = Encoder::pure(Arc::clone(&table), true, self.settings.padding);
        let decoder = if !self.settings.pure_downlink {
            Decoder::packed(Arc::clone(&table))
        } else {
            Decoder::pure(Arc::clone(&table), false)
        };
        let (c2s, s2c) = psk_bases(&self.seed);
        let mut stream = Stream::new(io, encoder, decoder, self.settings.aead, c2s, s2c, None);

        let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| io::Error::other("ecdh generate failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| io::Error::other("ecdh generate failed"))?;
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("nonce generate failed"))?;
        let mut hello = Vec::with_capacity(HELLO_MINIMUM + 4);
        hello.extend_from_slice(&unix_now().to_be_bytes());
        hello.extend_from_slice(&user_hash(&self.key));
        hello.extend_from_slice(&nonce);
        hello.extend_from_slice(public.as_ref());
        hello.extend_from_slice(&KIP_FEATURES.to_be_bytes());
        if let Some(hint) = hint {
            hello.extend_from_slice(&hint.to_be_bytes());
        }
        stream.write_message(KIP_CLIENT_HELLO, &hello).await?;
        Ok((stream, PendingHello { private, nonce }))
    }

    async fn finish<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut Stream<Io>,
        PendingHello { private, nonce }: PendingHello,
    ) -> io::Result<()> {
        let (kind, payload) = stream.read_message().await?;
        if kind != KIP_SERVER_HELLO {
            return Err(invalid_data(format!(
                "unexpected handshake message: {kind}"
            )));
        }
        if payload.len() != 16 + 32 + 4 {
            return Err(invalid_data(format!(
                "kip protocol error: server hello bad len: {}",
                payload.len()
            )));
        }
        if payload[..16] != nonce {
            return Err(invalid_data("handshake nonce mismatch"));
        }
        let shared = agree_ephemeral(
            private,
            UnparsedPublicKey::new(&X25519, &payload[16..48]),
            io::Error::other("ecdh failed"),
            |shared| Ok(shared.to_vec()),
        )?;
        let (c2s, s2c) = session_bases(&self.seed, &shared, &nonce);
        stream.rekey(c2s, s2c);
        Ok(())
    }
}

/// Server configuration for one listener.
pub(crate) struct Server {
    pub seed: String,
    pub tables: Vec<Arc<Table>>,
    pub settings: Settings,
    replay: Mutex<Replay>,
}

#[derive(Default)]
struct Replay {
    seen: std::collections::HashMap<([u8; 8], [u8; 16]), Instant>,
    pruned: Option<Instant>,
}

impl Replay {
    fn allow(&mut self, user: [u8; 8], nonce: [u8; 16], now: Instant) -> bool {
        const TTL: Duration = Duration::from_secs(60);
        if self
            .pruned
            .is_none_or(|pruned| now.duration_since(pruned) > TTL / 2)
            || self.seen.len() > 4096
        {
            self.seen.retain(|_, expires| now < *expires);
            self.pruned = Some(now);
        }
        if self
            .seen
            .get(&(user, nonce))
            .is_some_and(|expires| now < *expires)
        {
            return false;
        }
        self.seen.insert((user, nonce), now + TTL);
        true
    }
}

/// A rejected handshake with every raw byte already consumed, for fallback replay.
pub(crate) struct Suspicious<Io> {
    pub io: Io,
    pub recorded: Vec<u8>,
    /// What mihomo names as failing, empty when `error` says it all.
    pub stage: &'static str,
    pub error: io::Error,
}

const READ_FAILED: &str = "handshake read failed: ";

enum Probe {
    Match,
    More,
    Mismatch,
}

impl Server {
    pub fn new(seed: String, tables: Vec<Arc<Table>>, settings: Settings) -> Self {
        Self {
            seed,
            tables,
            settings,
            replay: Mutex::default(),
        }
    }

    fn streams_for(&self, table: &Arc<Table>) -> (Encoder, Decoder) {
        let encoder = if self.settings.pure_downlink {
            Encoder::pure(Arc::clone(table), false, self.settings.padding)
        } else {
            Encoder::packed(Arc::clone(table), self.settings.padding)
        };
        (encoder, Decoder::pure(Arc::clone(table), true))
    }

    fn probe(&self, table: &Arc<Table>, wire: &[u8]) -> Probe {
        let (c2s, _) = psk_bases(&self.seed);
        let mut decoder = Decoder::pure(Arc::clone(table), true);
        let mut opener = Opener::new(self.settings.aead, c2s);
        let mut decoded = Vec::new();
        let mut plain = Vec::new();
        if decoder.decode(wire, &mut decoded).is_err()
            || opener.open(&mut decoded, &mut plain).is_err()
        {
            return Probe::Mismatch;
        }
        let Some(header) = plain.get(..6) else {
            return Probe::More;
        };
        if &header[..3] != KIP_MAGIC || header[3] != KIP_CLIENT_HELLO {
            return Probe::Mismatch;
        }
        let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let Some(payload) = plain.get(6..6 + length) else {
            return Probe::More;
        };
        if payload.len() < HELLO_MINIMUM || skewed(payload) {
            return Probe::Mismatch;
        }
        Probe::Match
    }

    /// `ServerHandshake` after any HTTP mask was consumed: `prefix` holds the mask bytes and
    /// `buffered` the raw bytes already read past them.
    pub async fn handshake<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: Io,
        prefix: Vec<u8>,
        mut buffered: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> Result<Stream<Io>, Suspicious<Io>> {
        let mut table = Arc::clone(&self.tables[0]);
        if self.tables.len() > 1 {
            let mut candidates = self.tables.clone();
            loop {
                let mut next = Vec::new();
                let mut found = None;
                for candidate in candidates {
                    match self.probe(&candidate, &buffered) {
                        Probe::Match => {
                            found = Some(candidate);
                            break;
                        }
                        Probe::More => next.push(candidate),
                        Probe::Mismatch => {}
                    }
                }
                if let Some(found) = found {
                    table = found;
                    break;
                }
                if next.len() == 1 {
                    table = next.remove(0);
                    break;
                }
                candidates = next;
                let recorded = [prefix.as_slice(), &buffered].concat();
                let failed = |io, stage, error| Suspicious {
                    io,
                    recorded,
                    stage,
                    error,
                };
                if candidates.is_empty() {
                    let error = invalid_data("handshake table selection failed");
                    return Err(failed(io, "", error));
                }
                if buffered.len() >= 64 * 1024 {
                    let error = invalid_data("handshake probe exceeded 65536 bytes");
                    return Err(failed(io, "", error));
                }
                let mut chunk = [0; 4096];
                match tokio::time::timeout_at(deadline, io.read(&mut chunk)).await {
                    Ok(Ok(read)) if read > 0 => buffered.extend_from_slice(&chunk[..read]),
                    result => {
                        let error = match result {
                            Ok(Ok(_)) => io::ErrorKind::UnexpectedEof.into(),
                            Ok(Err(error)) => error,
                            Err(_) => io::ErrorKind::TimedOut.into(),
                        };
                        return Err(failed(io, "handshake probe read failed: ", error));
                    }
                }
            }
        }
        let (encoder, decoder) = self.streams_for(&table);
        let (c2s, s2c) = psk_bases(&self.seed);
        let mut stream = Stream::new(
            io,
            encoder,
            decoder,
            self.settings.aead,
            s2c,
            c2s,
            Some(prefix),
        );
        if let Some(recorded) = &mut stream.recorded {
            recorded.extend_from_slice(&buffered);
        }
        let result = match stream.feed(&buffered) {
            Ok(()) => match tokio::time::timeout_at(deadline, stream.read_message()).await {
                Ok(Ok(message)) => {
                    tokio::time::timeout_at(deadline, self.accept(&mut stream, &table, message))
                        .await
                        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                        .map_err(|error| ("", error))
                }
                Ok(Err(error)) => Err((READ_FAILED, error)),
                Err(_) => Err((READ_FAILED, io::ErrorKind::TimedOut.into())),
            },
            Err(error) => Err((READ_FAILED, error)),
        };
        match result {
            Ok(()) => {
                stream.recorded = None;
                Ok(stream)
            }
            Err((stage, error)) => {
                let recorded = stream.recorded.take().unwrap_or_default();
                Err(Suspicious {
                    io: stream.into_inner(),
                    recorded,
                    stage,
                    error,
                })
            }
        }
    }

    async fn accept<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut Stream<Io>,
        selected: &Arc<Table>,
        (kind, hello): (u8, Vec<u8>),
    ) -> io::Result<()> {
        if kind != KIP_CLIENT_HELLO {
            return Err(invalid_data(format!(
                "unexpected handshake message: {kind}"
            )));
        }
        if hello.len() < HELLO_MINIMUM {
            return Err(invalid_data(
                "decode client hello failed: kip protocol error: client hello too short",
            ));
        }
        if skewed(&hello) {
            return Err(invalid_data("time skew/replay"));
        }
        let user: [u8; 8] = hello[8..16].try_into().expect("user hash");
        let nonce: [u8; 16] = hello[16..32].try_into().expect("nonce");
        if !self
            .replay
            .lock()
            .expect("replay set")
            .allow(user, nonce, Instant::now())
        {
            return Err(invalid_data("replay"));
        }
        let features = u32::from_be_bytes(hello[64..68].try_into().expect("features"));
        if let Some(hint) = hello.get(68..72) {
            let hint = u32::from_be_bytes(hint.try_into().expect("hint"));
            if selected.hint != hint {
                let hinted = self
                    .tables
                    .iter()
                    .find(|table| table.hint == hint)
                    .ok_or_else(|| {
                        invalid_data(format!(
                            "resolve table hint failed: unknown table hint: {hint}"
                        ))
                    })?;
                if !Arc::ptr_eq(hinted, selected) {
                    if !(hinted.uplink.layout.ascii && selected.uplink.layout.ascii) {
                        return Err(invalid_data(format!(
                            "resolve table hint failed: table hint {hint} mismatches probed uplink table"
                        )));
                    }
                    stream.encoder = self.streams_for(hinted).0;
                }
            }
        }
        let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .map_err(|_| io::Error::other("ecdh generate failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| io::Error::other("ecdh generate failed"))?;
        let shared = agree_ephemeral(
            private,
            UnparsedPublicKey::new(&X25519, &hello[32..64]),
            invalid_data("ecdh failed"),
            |shared| Ok(shared.to_vec()),
        )?;
        let (c2s, s2c) = session_bases(&self.seed, &shared, &nonce);
        let mut reply = Vec::with_capacity(52);
        reply.extend_from_slice(&nonce);
        reply.extend_from_slice(public.as_ref());
        reply.extend_from_slice(&(features & KIP_FEATURES).to_be_bytes());
        stream.write_message(KIP_SERVER_HELLO, &reply).await?;
        stream.rekey(s2c, c2s);
        Ok(())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn skewed(hello: &[u8]) -> bool {
    let sent = i64::from_be_bytes(hello[..8].try_into().expect("timestamp"));
    (unix_now() as i64).abs_diff(sent) > HANDSHAKE_SKEW
}

/// `AppendAddress`: SOCKS5 encoding with IPv4-mapped IPv6 unmapped.
pub(crate) fn encode_address(target: &Target, out: &mut Vec<u8>) -> io::Result<()> {
    let host = target
        .host
        .split_once('%')
        .map_or(target.host.as_str(), |(host, _)| host);
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let length = u8::try_from(host.len()).map_err(|_| invalid("domain too long"))?;
            out.extend_from_slice(&[3, length]);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

/// `socks5.SplitAddr`: the address at the start of `input` and its length.
pub(crate) fn decode_address(input: &[u8]) -> Option<(Target, usize)> {
    let (host, length) = match *input.first()? {
        1 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(input.get(1..5)?).ok()?).to_string(),
            5,
        ),
        4 => (
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(input.get(1..17)?).ok()?).to_string(),
            17,
        ),
        3 => {
            let size = usize::from(*input.get(1)?);
            (
                String::from_utf8_lossy(input.get(2..2 + size)?).into_owned(),
                2 + size,
            )
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(input.get(length..length + 2)?.try_into().ok()?);
    Some((Target { host, port }, length + 2))
}

/// `writeDatagram`: `u16 address length | u16 payload length | address | payload`.
pub(crate) fn datagram(address: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(payload.len())
        .map_err(|_| invalid(format!("payload too large: {}", payload.len())))?;
    let mut frame = vec![0; 4];
    encode_address(
        &Target {
            host: address.ip().to_string(),
            port: address.port(),
        },
        &mut frame,
    )?;
    let address_length = (frame.len() - 4) as u16;
    frame[..2].copy_from_slice(&address_length.to_be_bytes());
    frame[2..4].copy_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Parses one complete datagram frame from the front of `buffer`, if present.
pub(crate) fn take_datagram(buffer: &mut Vec<u8>) -> io::Result<Option<(Target, Vec<u8>)>> {
    let Some(header) = buffer.get(..4) else {
        return Ok(None);
    };
    let address_length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let payload_length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if address_length == 0 {
        return Err(invalid_data(format!(
            "invalid address length: {address_length}"
        )));
    }
    let total = 4 + address_length + payload_length;
    if buffer.len() < total {
        return Ok(None);
    }
    let (target, _) = decode_address(&buffer[4..4 + address_length])
        .ok_or_else(|| invalid_data("decode address: invalid address"))?;
    let payload = buffer[4 + address_length..total].to_vec();
    buffer.drain(..total);
    Ok(Some((target, payload)))
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

fn invalid_data(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(5)
    }

    fn settings(aead: Aead, pure_downlink: bool) -> Settings {
        Settings {
            aead,
            padding: (10, 30),
            pure_downlink,
        }
    }

    #[tokio::test]
    async fn client_and_server_agree() {
        for (mode, aead, pure) in [
            ("prefer_entropy", Aead::ChaCha20Poly1305, true),
            ("prefer_ascii", Aead::Aes128Gcm, false),
            ("up_ascii_down_entropy", Aead::None, true),
        ] {
            let key = "shared-key";
            let client = Client {
                key: key.into(),
                seed: client_seed(key),
                tables: table::tables(&client_seed(key), mode, "", &[]).unwrap(),
                settings: settings(aead, pure),
            };
            let server = Server::new(
                server_seed(key),
                table::server_tables(&server_seed(key), mode, "", &[]).unwrap(),
                settings(aead, pure),
            );
            let (left, right) = tokio::io::duplex(1 << 16);
            let serve = async move {
                let Ok(mut stream) = server
                    .handshake(right, Vec::new(), Vec::new(), deadline())
                    .await
                else {
                    panic!("server handshake failed");
                };
                let (kind, payload) = stream.read_session().await.unwrap();
                assert_eq!(kind, KIP_OPEN_TCP);
                let mut echo = vec![0; 100_000];
                stream.read_exact(&mut echo).await.unwrap();
                stream.write_all(&echo).await.unwrap();
                stream.flush().await.unwrap();
                payload
            };
            let connect = async {
                let mut stream = client.handshake(left).await.unwrap();
                let mut address = Vec::new();
                encode_address(
                    &Target {
                        host: "example.com".into(),
                        port: 443,
                    },
                    &mut address,
                )
                .unwrap();
                stream.write_message(KIP_OPEN_TCP, &address).await.unwrap();
                let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
                stream.write_all(&data).await.unwrap();
                stream.flush().await.unwrap();
                let mut back = vec![0; data.len()];
                stream.read_exact(&mut back).await.unwrap();
                assert_eq!(back, data);
                address
            };
            let (payload, address) = tokio::join!(serve, connect);
            assert_eq!(payload, address);
        }
    }

    #[test]
    fn ed25519_keys_share_one_seed() {
        // A split private key r||k and the master scalar r+k resolve to the same public key.
        let r = Scalar::from(7u64);
        let k = Scalar::from(11u64);
        let split = encode_hex(&[r.to_bytes(), k.to_bytes()].concat());
        let master = encode_hex(&(r + k).to_bytes());
        let public = encode_hex(
            curve25519_dalek::EdwardsPoint::mul_base(&(r + k))
                .compress()
                .as_bytes(),
        );
        assert_eq!(client_seed(&split), public);
        // The fixture pair in compat/sudoku_cases.py: r = 7, k = 11.
        assert_eq!(
            client_seed(
                "07000000000000000000000000000000000000000000000000000000000000000b00000000000000000000000000000000000000000000000000000000000000"
            ),
            "4ab075e0903e4e35b096d4d64e0e81bca5c3968aeae8e87d98d80b7e8426112e"
        );
        assert_eq!(server_seed(&public), public);
        assert_eq!(client_seed("plain-psk"), "plain-psk");
        let _ = master;
    }
}
