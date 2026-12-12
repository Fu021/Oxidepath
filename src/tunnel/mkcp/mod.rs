//! mKCP stream transport for VMess. Each UDP address and conversation ID
//! identifies an independent reliable byte stream on a shared listener.
mod session;
mod wire;

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::SocketAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU16, Ordering},
    },
};

use serde::Deserialize;
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
};

use session::{Endpoint, Session};
use wire::Codec;

#[derive(Default, Deserialize, Hash)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Config {
    pub enable: bool,
    mtu: u32,
    tti: u32,
    uplink_capacity: u32,
    downlink_capacity: u32,
    congestion: bool,
    write_buffer: u32,
    read_buffer: u32,
    seed: String,
    header: String,
}

fn default_if_zero(value: u32, default: u32) -> u32 {
    if value == 0 { default } else { value }
}

impl Config {
    pub fn revision(&self) -> u64 {
        let mut hash = DefaultHasher::new();
        self.hash(&mut hash);
        hash.finish()
    }

    fn tti(&self) -> u32 {
        default_if_zero(self.tti, 50).min(1000)
    }
    fn mtu(&self) -> u32 {
        default_if_zero(self.mtu, 1350).min(65480)
    }

    fn mss(&self, codec: &Codec) -> usize {
        (self.mtu() as usize)
            .saturating_sub(codec.overhead() + wire::DATA_HEADER)
            .max(576)
    }

    fn in_flight(&self, send: bool) -> u32 {
        let capacity = if send {
            default_if_zero(self.uplink_capacity, 5)
        } else {
            default_if_zero(self.downlink_capacity, 20)
        };
        (capacity.wrapping_mul(1024 * 1024) / self.mtu() / (1000 / self.tti())).clamp(8, 4096)
    }

    fn send_limit(&self) -> usize {
        (default_if_zero(self.write_buffer, 2 * 1024 * 1024) / self.mtu()).min(4095) as usize + 1
    }

    fn receive_limit(&self) -> usize {
        default_if_zero(self.read_buffer, 2 * 1024 * 1024).min(16 * 1024 * 1024) as usize
    }

    fn stream(&self) -> (DuplexStream, DuplexStream) {
        duplex(default_if_zero(self.read_buffer, 64 * 1024).min(2 * 1024 * 1024) as usize)
    }
}

static CONVERSATION: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(rand::random()));

pub(crate) fn client(
    association: crate::outbound::Socks5Association,
    cfg: Arc<Config>,
) -> io::Result<DuplexStream> {
    let id = CONVERSATION.fetch_add(1, Ordering::Relaxed);
    let mut control = association.control;
    let socket = Arc::new(association.datagrams);
    let codec = Arc::new(Codec::new(&cfg.header, &cfg.seed)?);
    let (app, stream) = cfg.stream();
    let (tx, rx) = mpsc::channel(1024);
    let session = Session {
        endpoint: Endpoint::Client(socket.clone()),
        codec: codec.clone(),
        cfg,
        id,
    };
    tokio::spawn(async move {
        let receive = async {
            let mut packet = vec![0; 65536];
            while let Ok(n) = socket.recv(&mut packet).await {
                if let Some(raw) = codec.open(&mut packet[..n])
                    && let Some((seg, _)) = wire::read(raw)
                    && seg.id == id
                {
                    let _ = tx.try_send(raw.to_vec());
                }
            }
        };
        tokio::select! {
            () = control.closed() => {}
            () = receive => {}
            _ = session.run(stream, rx) => {}
        }
    });
    Ok(app)
}

pub(crate) async fn serve(
    socket: UdpSocket,
    cfg: Arc<Config>,
    accept: mpsc::Sender<(SocketAddr, DuplexStream)>,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let codec = Arc::new(Codec::new(&cfg.header, &cfg.seed)?);
    let mut clients = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut packet = vec![0; 65536];
    loop {
        tokio::select! {
            Some(Ok(key)) = tasks.join_next(), if !tasks.is_empty() => {
                clients.remove(&key);
            }
            result = socket.recv_from(&mut packet) => {
                let (n, remote) = result?;
                let Some(raw) = codec.open(&mut packet[..n]) else { continue };
                let Some((first, _)) = wire::read(raw) else { continue };
                let id = first.id;
                let key = (remote, id);
                let tx = match clients.entry(key) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        if first.command == wire::TERMINATE || tasks.len() >= 4096 {
                            continue;
                        }
                        let (app, stream) = cfg.stream();
                        if accept.try_send((remote, app)).is_err() {
                            continue;
                        }
                        let (tx, rx) = mpsc::channel(256);
                        let session = Session {
                            endpoint: Endpoint::Listener(socket.clone(), remote),
                            codec: codec.clone(),
                            cfg: cfg.clone(),
                            id,
                        };
                        tasks.spawn(async move {
                            let _ = session.run(stream, rx).await;
                            key
                        });
                        entry.insert(tx)
                    }
                };
                let _ = tx.try_send(raw.to_vec());
            }
        }
    }
}

/// An mKCP conversation with a packet transport supplied by the caller.
pub(crate) struct PacketStream {
    pub app: DuplexStream,
    pub incoming: mpsc::Sender<Vec<u8>>,
    pub outgoing: mpsc::Receiver<Vec<u8>>,
}

pub(crate) fn over_packets(
    cfg: Arc<Config>,
    server: bool,
    capacity: usize,
) -> io::Result<PacketStream> {
    let codec = Arc::new(Codec::new(&cfg.header, &cfg.seed)?);
    let (app, stream) = cfg.stream();
    let (incoming, mut packets) = mpsc::channel::<Vec<u8>>(256);
    let (writer, outgoing) = mpsc::channel(capacity.clamp(1, 65536));
    tokio::spawn(async move {
        // The HTTP session ID scopes the mKCP conversation. Only a valid
        // first packet may supply the server's conversation number.
        let mut decode = async || {
            while let Some(mut packet) = packets.recv().await {
                if let Some(data) = codec.open(&mut packet)
                    && let Some((first, _)) = wire::read(data)
                {
                    return Some((first.id, first.command, data.to_vec()));
                }
            }
            None
        };
        let (tx, rx) = mpsc::channel(256);
        let id = if server {
            let Ok(Some((id, cmd, data))) =
                tokio::time::timeout(std::time::Duration::from_secs(30), decode()).await
            else {
                return;
            };
            if cmd == wire::TERMINATE {
                return;
            }
            let _ = tx.try_send(data);
            id
        } else {
            CONVERSATION.fetch_add(1, Ordering::Relaxed)
        };
        let session = Session {
            endpoint: Endpoint::Packets(writer),
            codec: codec.clone(),
            cfg,
            id,
        };
        let input = async {
            while let Some((conv, _, data)) = decode().await {
                if conv == id {
                    let _ = tx.try_send(data);
                }
            }
        };
        tokio::select! {
            () = input => {}
            _ = session.run(stream, rx) => {}
        }
    });
    Ok(PacketStream {
        app,
        incoming,
        outgoing,
    })
}
