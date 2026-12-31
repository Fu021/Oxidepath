//! QUIC 的虚拟 UDP 套接字。每个客户端地址先做 tsudoku 握手，确认凭据后才把
//! 完整的 QUIC 报文交给端点。首包与握手可以连续发送，丢失响应时重发原响应。

use aws_lc_rs::{
    encoding::AsDer,
    signature::{Ed25519KeyPair, KeyPair},
};
use futures_util::FutureExt;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use super::{
    codec::{Direction, Key},
    datagram::{Decoder, Encoder, hello_padding},
    handshake::{Client, Hello, Server},
};

const IDLE: Duration = Duration::from_secs(60);
pub(super) type Public = Arc<OnceLock<Vec<u8>>>;

struct Peer {
    encoder: Encoder,
    decoder: Decoder,
    hello: Vec<u8>,
    reply: Vec<u8>,
    name: Arc<str>,
    secret: Key,
    received: Instant,
}

enum Mode {
    Client {
        remote: SocketAddr,
        client: Arc<Client>,
        hello: Option<Box<Hello>>,
        public: Public,
        encoder: Box<Encoder>,
        decoder: Option<Box<Decoder>>,
    },
    Server {
        server: Arc<Server>,
        peers: HashMap<SocketAddr, Box<Peer>>,
        swept: Instant,
    },
}

struct SocketState {
    mode: Mode,
    wire: Vec<u8>,
    meta: RecvMeta,
    offset: usize,
}

pub(super) struct Socket {
    socket: Arc<dyn AsyncUdpSocket>,
    state: Mutex<SocketState>,
}
impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SudokuSocket").finish_non_exhaustive()
    }
}

impl Mode {
    fn decode<'a>(
        &'a mut self,
        socket: &dyn AsyncUdpSocket,
        meta: RecvMeta,
        mut wire: &[u8],
    ) -> Option<&'a [u8]> {
        let from = meta.addr;
        match self {
            Self::Client {
                remote,
                client,
                hello,
                public,
                decoder,
                ..
            } => {
                if from != *remote {
                    return None;
                }
                if let Some(packet) = hello {
                    // 读取的是内存切片，不等待网络。离散握手包不跨边界拼接。
                    let keys = client.finish(packet, &mut wire).now_or_never()?.ok()?;
                    let key = Ed25519KeyPair::from_seed_unchecked(&keys.export).ok()?;
                    let der = key.public_key().as_der().ok()?;
                    public.set(der.as_ref().to_vec()).ok()?;
                    *decoder = Some(Box::new(Decoder::new(
                        &keys.up,
                        &keys.down,
                        Direction::Down,
                        keys.layout,
                    )));
                    *hello = None;
                    return None;
                }
                decoder.as_mut()?.decode(wire)
            }
            Self::Server {
                server,
                peers,
                swept,
            } => {
                let now = Instant::now();
                if now.duration_since(*swept) > IDLE {
                    peers.retain(|_, p| now.duration_since(p.received) < IDLE);
                    *swept = now;
                }
                let peer = match peers.entry(from) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        if wire.len() > 1400 {
                            return None;
                        }
                        let mut input = wire;
                        let accepted = server
                            .accept(&mut input, hello_padding(server.rate))
                            .now_or_never()?
                            .ok()?;
                        let keys = accepted.keys;
                        entry.insert(Box::new(Peer {
                            encoder: Encoder::new(
                                &keys.up,
                                &keys.down,
                                Direction::Down,
                                keys.layout,
                                server.rate,
                            ),
                            decoder: Decoder::new(&keys.up, &keys.up, Direction::Up, keys.layout),
                            hello: wire.to_vec(),
                            reply: accepted.reply,
                            name: accepted.name,
                            secret: keys.export,
                            received: now,
                        }))
                    }
                };
                if peer.hello == wire {
                    let _ = socket.try_send(&Transmit {
                        destination: from,
                        ecn: None,
                        contents: &peer.reply,
                        segment_size: None,
                        src_ip: meta.dst_ip,
                    });
                    return None;
                }
                let packet = peer.decoder.decode(wire)?;
                if !packet.is_empty() {
                    peer.received = now;
                }
                Some(packet)
            }
        }
    }
}
impl Socket {
    fn new(socket: Arc<dyn AsyncUdpSocket>, mode: Mode) -> Arc<Self> {
        let size = if socket.max_receive_segments() > 1 {
            65536
        } else {
            2048
        };
        Arc::new(Self {
            socket,
            state: Mutex::new(SocketState {
                mode,
                wire: vec![0; size],
                meta: RecvMeta::default(),
                offset: 0,
            }),
        })
    }
    pub(super) fn client(
        socket: Arc<dyn AsyncUdpSocket>,
        remote: SocketAddr,
        client: Arc<Client>,
        public: Public,
    ) -> io::Result<Arc<Self>> {
        let hello = Box::new(client.hello(hello_padding(client.rate))?);
        let encoder = Box::new(Encoder::new(
            &hello.up,
            &hello.up,
            Direction::Up,
            client.layout,
            client.rate,
        ));
        Ok(Self::new(
            socket,
            Mode::Client {
                remote,
                client,
                hello: Some(hello),
                public,
                encoder,
                decoder: None,
            },
        ))
    }
    pub(super) fn server(socket: Arc<dyn AsyncUdpSocket>, server: Arc<Server>) -> Arc<Self> {
        Self::new(
            socket,
            Mode::Server {
                server,
                peers: HashMap::new(),
                swept: Instant::now(),
            },
        )
    }
    pub(super) fn peer(&self, remote: SocketAddr) -> Option<(Arc<str>, Key)> {
        let state = self.state.lock().unwrap();
        let Mode::Server { peers, .. } = &state.mode else {
            return None;
        };
        let peer = peers.get(&remote)?;
        Some((Arc::clone(&peer.name), peer.secret))
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let send = |wire: &[u8]| {
            self.socket.try_send(&Transmit {
                contents: wire,
                segment_size: None,
                ..transmit.clone()
            })
        };
        match &mut self.state.lock().unwrap().mode {
            Mode::Client { hello, encoder, .. } => {
                if let Some(hello) = hello {
                    send(&hello.bytes)?;
                }
                encoder.send(transmit.contents, send)
            }
            Mode::Server { peers, .. } => {
                if let Some(peer) = peers.get_mut(&transmit.destination) {
                    peer.encoder.send(transmit.contents, send)?;
                }
                Ok(())
            }
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        let SocketState {
            mode,
            wire,
            meta,
            offset,
        } = &mut *state;
        // 一次只向 Quinn 交付一条完整报文。内核合并接收时保留同一批的后续片段。
        for _ in 0..32 {
            if *offset >= meta.len {
                let mut raw = [RecvMeta::default()];
                let n = match ready!(self.socket.poll_recv(
                    cx,
                    &mut [IoSliceMut::new(wire)],
                    &mut raw
                )) {
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                    other => other?,
                };
                if n == 0 || raw[0].stride == 0 || raw[0].len > wire.len() {
                    continue;
                }
                *meta = raw[0];
                *offset = 0;
            }
            let end = meta.len.min(*offset + meta.stride);
            let piece = &wire[*offset..end];
            *offset = end;
            if let Some(msg) = mode.decode(self.socket.as_ref(), *meta, piece)
                && !msg.is_empty()
                && let Some(output) = bufs[0].get_mut(..msg.len())
            {
                output.copy_from_slice(msg);
                metadata[0] = RecvMeta {
                    len: msg.len(),
                    stride: msg.len(),
                    ecn: None,
                    ..*meta
                };
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn may_fragment(&self) -> bool {
        false
    }
}
