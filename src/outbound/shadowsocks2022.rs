use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::{Duration, Instant, SystemTime},
};

use base64::{
    Engine, alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD},
};
use chacha20::{cipher::consts::U10, hchacha};
use chacha20poly1305::{
    ChaCha8Poly1305, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use hyper::body::Buf;
use shadowsocks::{
    ServerAddr, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::{
        socks5::Address,
        tcprelay::crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
        udprelay::{
            crypto_io::{decrypt_server_payload, encrypt_client_payload},
            options::UdpSocketControlData,
        },
    },
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::bytes::BytesMut;

use crate::tunnel::Target;

use super::{
    datagram::DatagramTransport,
    encode_socks_address,
    group::invalid,
    shadowsocks::{TransportStream, decode_datagram},
};

const KEY_ENCODING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);
const SESSION_ROTATION_INTERVAL: Duration = Duration::from_secs(60);
const WINDOW_BLOCKS: usize = 128;
const BLOCK_BITS: u64 = u64::BITS as u64;
const MAX_PACKET_DISTANCE: u64 = (WINDOW_BLOCKS as u64 - 1) * BLOCK_BITS;
const CHACHA8_NONCE_SIZE: usize = 24;
const CHACHA8_TAG_SIZE: usize = 16;
const MAX_REQUEST_PADDING: u16 = 900;
const RESPONSE_HEADER_OVERHEAD: usize = 1 + 8 + 2 + 16;
const MAX_RESPONSE_HEADER: usize = 2 * 32 + RESPONSE_HEADER_OVERHEAD;

pub(super) struct Credentials {
    config: ServerConfig,
    context: SharedContext,
}

pub(crate) struct Stream {
    inner: CryptoStream<ResponseHeaderStream>,
    context: SharedContext,
    checked_response: bool,
}

impl Credentials {
    pub fn new(server: &Target, method: CipherKind, password: &str) -> io::Result<Self> {
        let password = password
            .split(':')
            .map(|key| {
                let key = KEY_ENCODING
                    .decode(key.replace(['\r', '\n'], ""))
                    .map_err(|_| invalid("invalid Shadowsocks 2022 key"))?;
                if key.len() != method.key_len() {
                    return Err(invalid("invalid Shadowsocks 2022 key length"));
                }
                Ok(STANDARD.encode(key))
            })
            .collect::<io::Result<Vec<_>>>()?
            .join(":");
        let server_addr = match server.host.parse() {
            Ok(ip) => ServerAddr::SocketAddr(SocketAddr::new(ip, server.port)),
            Err(_) => ServerAddr::DomainName(server.host.clone(), server.port),
        };
        let config = ServerConfig::new(server_addr, password, method)
            .map_err(|_| invalid("invalid Shadowsocks 2022 key"))?;
        Ok(Self {
            config,
            context: Context::new_shared(ServerType::Local),
        })
    }

    pub async fn connect(&self, socket: TransportStream, target: &Target) -> io::Result<Stream> {
        let mut request = Vec::new();
        encode_socks_address(target, &mut request)?;
        let padding = rand::random_range(1..=MAX_REQUEST_PADDING);
        request.extend_from_slice(&padding.to_be_bytes());
        request.resize(request.len() + usize::from(padding), 0);
        let socket = ResponseHeaderStream {
            socket,
            header: [0; MAX_RESPONSE_HEADER],
            length: 2 * self.config.method().salt_len() + RESPONSE_HEADER_OVERHEAD,
            filled: 0,
            delivered: 0,
        };
        let inner = CryptoStream::from_stream_with_identity(
            &self.context,
            socket,
            StreamType::Client,
            self.config.method(),
            self.config.key(),
            self.config.identity_keys(),
            None,
        );
        let mut stream = Stream {
            inner,
            context: self.context.clone(),
            checked_response: false,
        };
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(stream)
    }

    pub fn associate(self: &Arc<Self>, socket: DatagramTransport) -> Association {
        let codec = if self.config.method() == CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 {
            DatagramCodec::ChaCha8 {
                key: self.config.key().try_into().unwrap(),
                outgoing: Vec::new(),
            }
        } else {
            DatagramCodec::Standard {
                credentials: Arc::clone(self),
                outgoing: BytesMut::new(),
            }
        };
        let mut control = UdpSocketControlData::default();
        control.client_session_id = rand::random();
        Association {
            socket,
            codec,
            control,
            received: vec![0; usize::from(u16::MAX) + 1],
            sessions: ServerSessions::default(),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let filled = buffer.filled().len();
        ready!(Pin::new(&mut stream.inner).poll_read_decrypted(context, &stream.context, buffer))?;
        if !stream.checked_response && buffer.filled().len() > filled {
            if stream.inner.received_request_nonce() != Some(stream.inner.sent_nonce()) {
                buffer.set_filled(filled);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "received TCP response header with unmatched salt",
                )));
            }
            stream.checked_response = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_write_encrypted(context, buffer)
            .map_err(Into::into)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.poll_flush(context).map_err(Into::into)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .inner
            .poll_shutdown(context)
            .map_err(Into::into)
    }
}

struct ResponseHeaderStream {
    socket: TransportStream,
    header: [u8; MAX_RESPONSE_HEADER],
    length: usize,
    filled: usize,
    delivered: usize,
}

impl AsyncRead for ResponseHeaderStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if stream.delivered == stream.length {
            return Pin::new(&mut stream.socket).poll_read(context, destination);
        }
        if destination.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while stream.filled < stream.length {
            let mut buffer = ReadBuf::new(&mut stream.header[stream.filled..stream.length]);
            ready!(Pin::new(&mut stream.socket).poll_read(context, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(if stream.filled == 0 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            stream.filled += buffer.filled().len();
        }
        let end = stream
            .length
            .min(stream.delivered + destination.remaining());
        destination.put_slice(&stream.header[stream.delivered..end]);
        stream.delivered = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ResponseHeaderStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(context)
    }
}

pub(crate) struct Association {
    socket: DatagramTransport,
    codec: DatagramCodec,
    control: UdpSocketControlData,
    received: Vec<u8>,
    sessions: ServerSessions,
}

enum DatagramCodec {
    Standard {
        credentials: Arc<Credentials>,
        outgoing: BytesMut,
    },
    ChaCha8 {
        key: [u8; 32],
        outgoing: Vec<u8>,
    },
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.control.packet_id = self
            .control
            .packet_id
            .checked_add(1)
            .ok_or_else(|| invalid("Shadowsocks 2022 packet counter exhausted"))?;
        let packet: &[u8] = match &mut self.codec {
            DatagramCodec::Standard {
                credentials,
                outgoing,
            } => {
                outgoing.clear();
                encrypt_client_payload(
                    &credentials.context,
                    credentials.config.method(),
                    credentials.config.key(),
                    &Address::SocketAddress(address),
                    &self.control,
                    credentials.config.identity_keys(),
                    payload,
                    outgoing,
                );
                outgoing
            }
            DatagramCodec::ChaCha8 { key, outgoing } => {
                encode_chacha8(key, outgoing, &self.control, address, payload)?;
                outgoing
            }
        };
        self.socket.send(packet).await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let count = self.socket.recv(&mut self.received).await?;
            let (address, control, payload) = match &self.codec {
                DatagramCodec::Standard { credentials, .. } => {
                    match decrypt_server_payload(
                        &credentials.context,
                        credentials.config.method(),
                        credentials.config.key(),
                        &mut self.received[..count],
                    ) {
                        Ok((size, Address::SocketAddress(address), Some(control))) => {
                            (address, control, &self.received[..size])
                        }
                        _ => continue,
                    }
                }
                DatagramCodec::ChaCha8 { key, .. } => {
                    let Some(packet) = decode_chacha8(key, &mut self.received[..count]) else {
                        continue;
                    };
                    packet
                }
            };
            if control.client_session_id != self.control.client_session_id {
                continue;
            }
            if self
                .sessions
                .accept(control.server_session_id, control.packet_id, Instant::now())
            {
                return Ok((
                    SocketAddr::new(address.ip().to_canonical(), address.port()),
                    payload.to_vec(),
                ));
            }
        }
    }
}

fn chacha8_cipher(key: &[u8; 32], extended: &[u8]) -> (ChaCha8Poly1305, Nonce) {
    let subkey = hchacha::<U10>(key.into(), extended[..16].into());
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&extended[16..]);
    (ChaCha8Poly1305::new(&subkey), nonce)
}

fn encode_chacha8(
    key: &[u8; 32],
    packet: &mut Vec<u8>,
    control: &UdpSocketControlData,
    address: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let extended: [u8; CHACHA8_NONCE_SIZE] = rand::random();
    let padding = if address.port() == 53 && payload.len() < 900 {
        rand::random_range(1..=900 - payload.len())
    } else {
        0
    };
    packet.clear();
    packet.extend_from_slice(&extended);
    packet.extend_from_slice(&control.client_session_id.to_be_bytes());
    packet.extend_from_slice(&control.packet_id.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&unix_timestamp()?.to_be_bytes());
    packet.extend_from_slice(&(padding as u16).to_be_bytes());
    packet.resize(packet.len() + padding, 0);
    Address::SocketAddress(address).write_to_buf(packet);
    packet.extend_from_slice(payload);
    let (cipher, nonce) = chacha8_cipher(key, &extended);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, &[], &mut packet[CHACHA8_NONCE_SIZE..])
        .map_err(|_| io::Error::other("failed to encrypt Shadowsocks 2022 datagram"))?;
    packet.extend_from_slice(&tag);
    Ok(())
}

fn decode_chacha8<'a>(
    key: &[u8; 32],
    packet: &'a mut [u8],
) -> Option<(SocketAddr, UdpSocketControlData, &'a [u8])> {
    let (extended, encrypted) = packet.split_at_mut_checked(CHACHA8_NONCE_SIZE)?;
    let (body, tag) = encrypted.split_at_mut(encrypted.len().checked_sub(CHACHA8_TAG_SIZE)?);
    let (cipher, nonce) = chacha8_cipher(key, extended);
    cipher
        .decrypt_in_place_detached(&nonce, &[], body, (&*tag).into())
        .ok()?;
    let mut data = &*body;
    if data.len() < 8 + 8 + 1 + 8 + 8 + 2 {
        return None;
    }
    let server_session_id = data.get_u64();
    let packet_id = data.get_u64();
    if data.get_u8() != 1 || unix_timestamp().ok()?.abs_diff(data.get_u64()) > 30 {
        return None;
    }
    let client_session_id = data.get_u64();
    let padding = usize::from(data.get_u16());
    let (address, payload) = decode_datagram(data.get(padding..)?)?;
    let mut control = UdpSocketControlData::default();
    control.server_session_id = server_session_id;
    control.client_session_id = client_session_id;
    control.packet_id = packet_id;
    Some((address, control, payload))
}

fn unix_timestamp() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}

#[derive(Default)]
struct ServerSessions {
    current: Option<ServerSession>,
    previous: Option<(ServerSession, Instant)>,
}

struct ServerSession {
    id: u64,
    window: PacketWindow,
}

impl ServerSessions {
    fn accept(&mut self, id: u64, packet_id: u64, now: Instant) -> bool {
        if let Some(current) = &mut self.current
            && current.id == id
        {
            return current.window.accept(packet_id);
        }
        if let Some((previous, last_seen)) = &mut self.previous {
            if previous.id == id {
                if previous.window.accept(packet_id) {
                    *last_seen = now;
                    return true;
                }
                return false;
            }
            if now.duration_since(*last_seen) < SESSION_ROTATION_INTERVAL {
                return false;
            }
        }
        let mut window = PacketWindow::new();
        window.accept(packet_id);
        self.previous = self
            .current
            .replace(ServerSession { id, window })
            .map(|session| (session, now));
        true
    }
}

struct PacketWindow {
    latest: u64,
    blocks: [u64; WINDOW_BLOCKS],
}

impl PacketWindow {
    fn new() -> Self {
        Self {
            latest: 0,
            blocks: [0; WINDOW_BLOCKS],
        }
    }

    fn accept(&mut self, packet_id: u64) -> bool {
        if self.latest.saturating_sub(packet_id) > MAX_PACKET_DISTANCE {
            return false;
        }
        let block = packet_id / BLOCK_BITS;
        if packet_id > self.latest {
            let previous_block = self.latest / BLOCK_BITS;
            if block - previous_block >= WINDOW_BLOCKS as u64 {
                self.blocks.fill(0);
            } else {
                for cleared in previous_block + 1..=block {
                    self.blocks[cleared as usize % WINDOW_BLOCKS] = 0;
                }
            }
            self.latest = packet_id;
        }
        let bits = &mut self.blocks[block as usize % WINDOW_BLOCKS];
        let mask = 1 << (packet_id % BLOCK_BITS);
        let fresh = *bits & mask == 0;
        *bits |= mask;
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::{BLOCK_BITS, MAX_PACKET_DISTANCE, PacketWindow, ServerSessions};
    use std::time::{Duration, Instant};

    #[test]
    fn accepts_reordered_packets_at_the_window_boundary_once() {
        let mut window = PacketWindow::new();
        assert!(window.accept(MAX_PACKET_DISTANCE + BLOCK_BITS));
        assert!(!window.accept(BLOCK_BITS - 1));
        assert!(window.accept(BLOCK_BITS));
        assert!(!window.accept(BLOCK_BITS));
        assert!(window.accept(MAX_PACKET_DISTANCE + BLOCK_BITS + 1));
        assert!(window.accept(u64::MAX));
        assert!(window.accept(u64::MAX - MAX_PACKET_DISTANCE));
        assert!(!window.accept(u64::MAX - MAX_PACKET_DISTANCE));
    }

    #[test]
    fn retains_previous_session_until_it_has_been_idle_for_a_minute() {
        let now = Instant::now();
        let mut sessions = ServerSessions::default();
        assert!(sessions.accept(1, 1, now));
        assert!(sessions.accept(2, 1, now));
        assert!(!sessions.accept(1, 1, now));
        assert!(sessions.accept(1, 2, now + Duration::from_secs(1)));
        assert!(!sessions.accept(3, 1, now + Duration::from_secs(60)));
        assert!(sessions.accept(3, 1, now + Duration::from_secs(61)));
        assert!(sessions.accept(2, 2, now + Duration::from_secs(61)));
        assert!(!sessions.accept(1, 3, now + Duration::from_secs(61)));
    }
}
