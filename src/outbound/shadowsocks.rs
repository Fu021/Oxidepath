use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::{
    aead::{
        AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, Algorithm, BoundKey, CHACHA20_POLY1305,
        LessSafeKey, MAX_TAG_LEN, NONCE_LEN, Nonce, NonceSequence, OpeningKey, SealingKey,
        UnboundKey,
    },
    error::Unspecified,
    hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt},
    rand,
};
use serde::Deserialize;
use shadowsocks::crypto::CipherKind;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, snell::obfs, statistics::make_id, uot},
};

use super::{encode_socks_address, group::invalid, shadowsocks2022, shadowtls, tls, v2ray_plugin};

const MAX_KEY: usize = 32;
const MAX_CHUNK: usize = 0x3fff;
const MAX_DATAGRAM: usize = 65507;
const LENGTH_RECORD: usize = 2 + MAX_TAG_LEN;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct ShadowsocksOptions {
    name: String,
    server: String,
    port: u16,
    password: String,
    cipher: String,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    udp_over_tcp: bool,
    #[serde(default)]
    udp_over_tcp_version: i64,
    #[serde(default)]
    plugin: String,
    #[serde(default)]
    plugin_opts: serde_json::Value,
    #[serde(default)]
    client_fingerprint: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ObfsPluginOptions {
    mode: String,
    host: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ShadowTlsPluginOptions {
    version: Option<i32>,
    password: String,
    host: String,
    alpn: Option<Vec<String>>,
    fingerprint: String,
    certificate: String,
    private_key: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
}

enum Plugin {
    None,
    Obfs(obfs::Mode),
    ShadowTls(Box<shadowtls::Client>),
    V2ray(Box<v2ray_plugin::Client>),
}

impl Plugin {
    fn parse(options: &ShadowsocksOptions, directory: &Path) -> io::Result<Self> {
        let raw = if options.plugin_opts.is_null() {
            serde_json::json!({})
        } else {
            options.plugin_opts.clone()
        };
        match options.plugin.as_str() {
            "" => Ok(Self::None),
            "obfs" => {
                let parsed: ObfsPluginOptions = serde_json::from_value(raw).map_err(|error| {
                    invalid(format!("invalid Shadowsocks obfs options: {error}"))
                })?;
                Ok(Self::Obfs(obfs::Mode::from_shadowsocks(
                    &parsed.mode,
                    parsed.host,
                    options.port,
                )?))
            }
            "shadow-tls" => {
                let parsed: ShadowTlsPluginOptions =
                    serde_json::from_value(raw).map_err(|error| {
                        invalid(format!("invalid Shadowsocks shadow-tls options: {error}"))
                    })?;
                if parsed.host.is_empty() {
                    return Err(invalid("Shadowsocks shadow-tls plugin requires host"));
                }
                let client = shadowtls::Client::new(
                    shadowtls::Options {
                        version: parsed.version.unwrap_or(2),
                        password: &parsed.password,
                        server: &parsed.host,
                        client_fingerprint: &options.client_fingerprint,
                        tls: tls::Options {
                            skip_cert_verify: parsed.skip_cert_verify,
                            name_cert_verify: &parsed.name_cert_verify,
                            fingerprint: &parsed.fingerprint,
                            certificate: &parsed.certificate,
                            private_key: &parsed.private_key,
                            alpn: parsed.alpn.as_deref(),
                        },
                    },
                    directory,
                )?;
                Ok(Self::ShadowTls(Box::new(client)))
            }
            "v2ray-plugin" => {
                let parsed: v2ray_plugin::Options =
                    serde_json::from_value(raw).map_err(|error| {
                        invalid(format!("invalid Shadowsocks v2ray-plugin options: {error}"))
                    })?;
                Ok(Self::V2ray(Box::new(v2ray_plugin::Client::new(
                    parsed, directory,
                )?)))
            }
            plugin => Err(invalid(format!(
                "unsupported Shadowsocks plugin {plugin:?}"
            ))),
        }
    }

    async fn wrap(
        &self,
        socket: TcpStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<TransportStream> {
        match self {
            Self::None => Ok(Either::Left(socket)),
            Self::Obfs(mode) => Ok(Either::Right(Box::new(Either::Left(obfs::Socket::new(
                socket,
                mode.clone(),
            ))))),
            Self::ShadowTls(client) => Ok(Either::Right(Box::new(Either::Right(Either::Left(
                client.connect(socket).await?,
            ))))),
            Self::V2ray(client) => Ok(Either::Right(Box::new(Either::Right(Either::Right(
                client.connect(socket, config, resolver).await?,
            ))))),
        }
    }
}

pub(super) type TransportStream =
    Either<TcpStream, Box<Either<obfs::Socket, Either<shadowtls::Stream, v2ray_plugin::Stream>>>>;

pub(crate) struct Shadowsocks {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub uot: Option<uot::Version>,
    credentials: CipherCredentials,
    plugin: Plugin,
}

enum CipherCredentials {
    Legacy(Credentials),
    Aead2022(Box<shadowsocks2022::Credentials>),
}

pub(crate) type ShadowsocksStream = Either<LegacyStream, Box<shadowsocks2022::Stream>>;

#[derive(Clone)]
struct Credentials {
    algorithm: &'static Algorithm,
    key: [u8; MAX_KEY],
}

struct KeyLength(usize);

impl KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Default)]
struct Sequence(u128);

impl NonceSequence for Sequence {
    fn advance(&mut self) -> Result<Nonce, Unspecified> {
        if self.0 >= 1 << (8 * NONCE_LEN) {
            return Err(Unspecified);
        }
        let nonce = self.0.to_le_bytes();
        self.0 += 1;
        Nonce::try_assume_unique_for_key(&nonce[..NONCE_LEN])
    }
}

impl Credentials {
    fn new(algorithm: &'static Algorithm, password: &str) -> Self {
        let mut key = [0; MAX_KEY];
        let mut previous = None::<md5::Digest>;
        for block in key[..algorithm.key_len()].chunks_mut(16) {
            let mut context = md5::Context::new();
            if let Some(digest) = previous {
                context.consume(digest.0);
            }
            context.consume(password.as_bytes());
            let digest = context.finalize();
            block.copy_from_slice(&digest.0[..block.len()]);
            previous = Some(digest);
        }
        Self { algorithm, key }
    }

    fn key_len(&self) -> usize {
        self.algorithm.key_len()
    }

    fn session_key(&self, salt: &[u8]) -> Result<UnboundKey, Unspecified> {
        let prk =
            Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(&self.key[..self.key_len()]);
        let mut key = [0; MAX_KEY];
        let key = &mut key[..self.key_len()];
        prk.expand(&[b"ss-subkey"], KeyLength(key.len()))?
            .fill(key)?;
        UnboundKey::new(self.algorithm, key)
    }

    fn append_salt(&self, frame: &mut Vec<u8>) -> io::Result<UnboundKey> {
        frame.resize(self.key_len(), 0);
        rand::fill(frame).map_err(|_| crypto_error())?;
        self.session_key(frame).map_err(|_| crypto_error())
    }
}

impl Shadowsocks {
    pub fn new(options: ShadowsocksOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty()
            || options.server.is_empty()
            || options.port == 0
            || options.password.is_empty()
        {
            return Err(invalid(
                "Shadowsocks outbounds require a name, server, nonzero port and password",
            ));
        }
        let plugin = Plugin::parse(&options, directory)?;
        let uot_version = match options.udp_over_tcp_version {
            0 | 1 => uot::Version::V1,
            2 => uot::Version::V2,
            version => {
                return Err(invalid(format!(
                    "unsupported UDP over TCP version {version}"
                )));
            }
        };
        let server = Target {
            host: options.server,
            port: options.port,
        };
        let algorithm = match options.cipher.as_str() {
            "aes-128-gcm" => Some(&AES_128_GCM),
            "aes-192-gcm" => Some(&AES_192_GCM),
            "aes-256-gcm" => Some(&AES_256_GCM),
            "chacha20-ietf-poly1305" => Some(&CHACHA20_POLY1305),
            _ => None,
        };
        let credentials = match algorithm {
            Some(algorithm) => {
                CipherCredentials::Legacy(Credentials::new(algorithm, &options.password))
            }
            None => {
                let method = options
                    .cipher
                    .parse::<CipherKind>()
                    .ok()
                    .filter(CipherKind::is_aead_2022)
                    .ok_or_else(|| {
                        invalid(format!(
                            "unsupported Shadowsocks cipher {:?}",
                            options.cipher
                        ))
                    })?;
                CipherCredentials::Aead2022(Box::new(shadowsocks2022::Credentials::new(
                    &server,
                    method,
                    &options.password,
                )?))
            }
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server,
            udp: options.udp,
            uot: options.udp_over_tcp.then_some(uot_version),
            credentials,
            plugin,
        })
    }

    pub async fn connect(
        &self,
        socket: TcpStream,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<ShadowsocksStream> {
        let socket = self.plugin.wrap(socket, config, resolver).await?;
        let credentials = match &self.credentials {
            CipherCredentials::Legacy(credentials) => credentials,
            CipherCredentials::Aead2022(credentials) => {
                return credentials
                    .connect(socket, target)
                    .await
                    .map(Box::new)
                    .map(Either::Right);
            }
        };
        let mut address = Vec::new();
        encode_socks_address(target, &mut address)?;
        let mut stream = LegacyStream {
            socket,
            credentials: credentials.clone(),
            reader: StreamReader {
                key: None,
                phase: Phase::Salt,
                frame: vec![0; credentials.key_len()],
                offset: 0,
            },
            writer: StreamWriter::new(credentials)?,
        };
        stream.writer.queue(&address)?;
        stream.flush().await?;
        Ok(Either::Left(stream))
    }

    pub async fn associate(&self, address: SocketAddr) -> io::Result<ShadowsocksAssociation> {
        let socket = crate::egress::udp(address, None).await?;
        socket.connect(address).await?;
        Ok(match &self.credentials {
            CipherCredentials::Legacy(credentials) => {
                ShadowsocksAssociation::Legacy(LegacyAssociation {
                    socket,
                    credentials: credentials.clone(),
                    received: vec![0; u16::MAX as usize],
                    outgoing: Vec::new(),
                })
            }
            CipherCredentials::Aead2022(credentials) => {
                ShadowsocksAssociation::Aead2022(Box::new(credentials.associate(socket)))
            }
        })
    }

    pub async fn associate_uot(
        &self,
        socket: TcpStream,
        version: uot::Version,
        address: SocketAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<ShadowsocksAssociation> {
        let stream = self
            .connect(socket, &version.target(), config, resolver)
            .await?;
        Ok(ShadowsocksAssociation::Uot(Box::new(
            uot::Association::new(stream, version, address),
        )))
    }
}

pub(crate) enum ShadowsocksAssociation {
    Legacy(LegacyAssociation),
    Aead2022(Box<shadowsocks2022::Association>),
    Uot(Box<uot::Association<ShadowsocksStream>>),
}

impl ShadowsocksAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Legacy(association) => association.send(address, payload).await,
            Self::Aead2022(association) => association.send(address, payload).await,
            Self::Uot(association) => association.send(address, payload).await,
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::Legacy(association) => association.receive().await,
            Self::Aead2022(association) => association.receive().await,
            Self::Uot(association) => association.receive().await,
        }
    }
}

pub(crate) struct LegacyAssociation {
    socket: UdpSocket,
    credentials: Credentials,
    received: Vec<u8>,
    outgoing: Vec<u8>,
}

impl LegacyAssociation {
    async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let salt_len = self.credentials.key_len();
        let address_len = if address.is_ipv4() { 7 } else { 19 };
        if salt_len + address_len + payload.len() + MAX_TAG_LEN > MAX_DATAGRAM {
            return Err(invalid("Shadowsocks UDP packet too large"));
        }
        let key = LessSafeKey::new(self.credentials.append_salt(&mut self.outgoing)?);
        match address.ip() {
            IpAddr::V4(ip) => {
                self.outgoing.push(1);
                self.outgoing.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                self.outgoing.push(4);
                self.outgoing.extend_from_slice(&ip.octets());
            }
        }
        self.outgoing
            .extend_from_slice(&address.port().to_be_bytes());
        self.outgoing.extend_from_slice(payload);
        let tag = key
            .seal_in_place_separate_tag(zero_nonce(), Aad::empty(), &mut self.outgoing[salt_len..])
            .map_err(|_| crypto_error())?;
        self.outgoing.extend_from_slice(tag.as_ref());
        self.socket.send(&self.outgoing).await?;
        Ok(())
    }

    async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let count = self.socket.recv(&mut self.received).await?;
            let salt_len = self.credentials.key_len();
            if count < salt_len + MAX_TAG_LEN {
                continue;
            }
            let (salt, ciphertext) = self.received[..count].split_at_mut(salt_len);
            let key = LessSafeKey::new(
                self.credentials
                    .session_key(salt)
                    .map_err(|_| crypto_error())?,
            );
            if let Ok(plaintext) = key.open_in_place(zero_nonce(), Aad::empty(), ciphertext)
                && let Some((source, payload)) = decode_datagram(plaintext)
            {
                return Ok((source, payload.to_vec()));
            }
        }
    }
}

pub(super) fn decode_datagram(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (ip, offset) = match packet.first()? {
        1 => {
            let octets: [u8; 4] = packet.get(1..5)?.try_into().ok()?;
            (IpAddr::from(octets), 5)
        }
        4 => {
            let octets: [u8; 16] = packet.get(1..17)?.try_into().ok()?;
            (IpAddr::from(octets).to_canonical(), 17)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    Some((SocketAddr::new(ip, port), &packet[offset + 2..]))
}

fn zero_nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Shadowsocks AEAD operation failed",
    )
}

pub(crate) struct LegacyStream {
    socket: TransportStream,
    credentials: Credentials,
    reader: StreamReader,
    writer: StreamWriter,
}

enum Phase {
    Salt,
    Length,
    Payload,
    Plaintext,
}

struct StreamReader {
    key: Option<OpeningKey<Sequence>>,
    phase: Phase,
    frame: Vec<u8>,
    offset: usize,
}

impl StreamReader {
    fn poll_read(
        &mut self,
        socket: &mut TransportStream,
        credentials: &Credentials,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while output.remaining() != 0 {
            if matches!(self.phase, Phase::Plaintext) {
                let count = output.remaining().min(self.frame.len() - self.offset);
                output.put_slice(&self.frame[self.offset..self.offset + count]);
                self.offset += count;
                if self.offset == self.frame.len() {
                    self.phase = Phase::Length;
                    self.frame.resize(LENGTH_RECORD, 0);
                    self.offset = 0;
                }
                if count != 0 {
                    break;
                }
            }
            while self.offset < self.frame.len() {
                let mut input = ReadBuf::new(&mut self.frame[self.offset..]);
                ready!(Pin::new(&mut *socket).poll_read(context, &mut input))?;
                if input.filled().is_empty() {
                    return if self.offset == 0 && matches!(self.phase, Phase::Salt | Phase::Length)
                    {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                self.offset += input.filled().len();
            }
            match self.phase {
                Phase::Salt => {
                    let key = credentials
                        .session_key(&self.frame)
                        .map_err(|_| crypto_error())?;
                    self.key = Some(OpeningKey::new(key, Sequence::default()));
                    self.frame.resize(LENGTH_RECORD, 0);
                    self.phase = Phase::Length;
                }
                Phase::Length | Phase::Payload => {
                    let data = self
                        .key
                        .as_mut()
                        .unwrap()
                        .open_in_place(Aad::empty(), &mut self.frame)
                        .map_err(|_| crypto_error())?;
                    if matches!(self.phase, Phase::Length) {
                        let length = usize::from(u16::from_be_bytes(data.try_into().unwrap()));
                        if length > MAX_CHUNK {
                            return Poll::Ready(Err(crypto_error()));
                        }
                        self.frame.resize(length + MAX_TAG_LEN, 0);
                        self.phase = Phase::Payload;
                    } else {
                        let length = data.len();
                        self.frame.truncate(length);
                        self.phase = Phase::Plaintext;
                    }
                }
                Phase::Plaintext => unreachable!(),
            }
            self.offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

struct StreamWriter {
    key: SealingKey<Sequence>,
    frame: Vec<u8>,
    offset: usize,
}

impl StreamWriter {
    fn new(credentials: &Credentials) -> io::Result<Self> {
        let mut frame = Vec::new();
        let key = credentials.append_salt(&mut frame)?;
        Ok(Self {
            key: SealingKey::new(key, Sequence::default()),
            frame,
            offset: 0,
        })
    }

    fn queue(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut length = (payload.len() as u16).to_be_bytes();
        let tag = self
            .key
            .seal_in_place_separate_tag(Aad::empty(), &mut length)
            .map_err(|_| crypto_error())?;
        self.frame.extend_from_slice(&length);
        self.frame.extend_from_slice(tag.as_ref());
        let start = self.frame.len();
        self.frame.extend_from_slice(payload);
        let tag = self
            .key
            .seal_in_place_separate_tag(Aad::empty(), &mut self.frame[start..])
            .map_err(|_| crypto_error())?;
        self.frame.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn poll_drain(
        &mut self,
        socket: &mut TransportStream,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.offset < self.frame.len() {
            let count =
                ready!(Pin::new(&mut *socket).poll_write(context, &self.frame[self.offset..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += count;
        }
        self.frame.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for LegacyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        stream
            .reader
            .poll_read(&mut stream.socket, &stream.credentials, context, output)
    }
}

impl AsyncWrite for LegacyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        let count = payload.len().min(MAX_CHUNK);
        if count != 0 {
            stream.writer.queue(&payload[..count])?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        Pin::new(&mut stream.socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        Pin::new(&mut stream.socket).poll_shutdown(context)
    }
}
