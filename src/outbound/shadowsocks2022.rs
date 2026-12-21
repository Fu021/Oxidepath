use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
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
    datagram::DatagramTransport, encode_socks_address, group::invalid, shadowsocks::TransportStream,
};

const SESSION_ROTATION_INTERVAL: Duration = Duration::from_secs(60);
const WINDOW_BLOCKS: usize = 128;
const BLOCK_BITS: u64 = u64::BITS as u64;
const MAX_PACKET_DISTANCE: u64 = (WINDOW_BLOCKS as u64 - 1) * BLOCK_BITS;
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
                let key = crate::go_base64::STD
                    .decode(key)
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
        let mut control = UdpSocketControlData::default();
        control.client_session_id = rand::random();
        Association {
            socket,
            credentials: Arc::clone(self),
            outgoing: BytesMut::new(),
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
    credentials: Arc<Credentials>,
    outgoing: BytesMut,
    control: UdpSocketControlData,
    received: Vec<u8>,
    sessions: ServerSessions,
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.control.packet_id = self
            .control
            .packet_id
            .checked_add(1)
            .ok_or_else(|| invalid("Shadowsocks 2022 packet counter exhausted"))?;
        self.outgoing.clear();
        let credentials = &self.credentials;
        encrypt_client_payload(
            &credentials.context,
            credentials.config.method(),
            credentials.config.key(),
            &Address::SocketAddress(address),
            &self.control,
            credentials.config.identity_keys(),
            payload,
            &mut self.outgoing,
        );
        self.socket.send(&self.outgoing).await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let count = self.socket.recv(&mut self.received).await?;
            let credentials = &self.credentials;
            let (address, control, payload) = match decrypt_server_payload(
                &credentials.context,
                credentials.config.method(),
                credentials.config.key(),
                &mut self.received[..count],
            ) {
                Ok((size, Address::SocketAddress(address), Some(control))) => {
                    (address, control, &self.received[..size])
                }
                _ => continue,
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
