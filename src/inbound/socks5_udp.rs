use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    future, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::Config,
    dns, egress,
    outbound::{
        AnyTlsAssociation, EasyTierAssociation, Entry, GostRelayAssociation, IpAssociation,
        MieruAssociation, MuxAssociation, NaiveAssociation, Policy, ShadowQuicAssociation,
        ShadowsocksAssociation, Socks5Controls, Socks5Datagrams, Socks5Outbound, Socks5Relay,
        SsrAssociation, SudokuAssociation, TrojanAssociation, TrustTunnelAssociation,
        TuicAssociation, VlessAssociation, VmessAssociation, WireGuardAssociation,
    },
    runtime::{Runtime, Snapshot},
    tunnel::{
        Network, Route, Target, hysteria, hysteria2, reported, retry_proxy_dial,
        retry_within_budget, route_target,
        sniffer::{Detected, UdpProbe},
        statistics::{DialReport, Guard, Manager, Metadata, Uploads, dial_label},
    },
};

use super::{Binding, Listener, Peer, Protocol, transparent, tunnel::Tunnel};

const MAX_PACKET: usize = u16::MAX as usize;
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 解析目标或建立出站会话的总时限。
const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(10);
const QUEUE_SIZE: usize = 128;
const SHORTCUT_TARGETS: usize = 128;
const MAX_CLIENTS: usize = 1024;
/// 直连和 SOCKS5 会话每次被唤醒后最多连续转发的回包数。
const REPLY_BATCH: usize = 16;

pub(super) struct Packet {
    pub target: Target,
    pub payload: Vec<u8>,
}

/// TUN may borrow buffer space from a shared budget during bursts. Return
/// that space as soon as the session takes the packet off the queue.
pub(super) enum PacketQueue {
    Plain(mpsc::Receiver<Packet>),
    Tun(mpsc::Receiver<(Packet, Option<OwnedSemaphorePermit>)>),
}

impl From<mpsc::Receiver<Packet>> for PacketQueue {
    fn from(receiver: mpsc::Receiver<Packet>) -> Self {
        Self::Plain(receiver)
    }
}

impl PacketQueue {
    pub(super) async fn recv(&mut self) -> Option<Packet> {
        match self {
            Self::Plain(receiver) => receiver.recv().await,
            Self::Tun(receiver) => receiver.recv().await.map(|(packet, _)| packet),
        }
    }
}

pub(super) trait DatagramReply {
    fn send(
        &mut self,
        buffer: &mut Vec<u8>,
        source: SocketAddr,
        payload: &[u8],
    ) -> impl Future<Output = ()> + Send;
}

/// 会话主循环通过它回包。主循环很大，按每种入站传输各编译一份会让程序多出十几 MiB 代码。
trait ReplySink: Send {
    /// 同步完成时返回 None，否则由会话等这次发送结束后再处理下一包。
    fn send<'a>(
        &'a mut self,
        buffer: &'a mut Vec<u8>,
        source: SocketAddr,
        payload: &'a [u8],
    ) -> Option<BoxFuture<'a, ()>>;
}

impl<Reply: DatagramReply + Send> ReplySink for Reply {
    fn send<'a>(
        &'a mut self,
        buffer: &'a mut Vec<u8>,
        source: SocketAddr,
        payload: &'a [u8],
    ) -> Option<BoxFuture<'a, ()>> {
        Some(Box::pin(DatagramReply::send(self, buffer, source, payload)))
    }
}

/// 共用会话的回包出口。最近一次收包的监听套接字决定是否加 SOCKS5 头。
struct ReplyTarget(std::sync::Mutex<(Arc<UdpSocket>, bool)>);

impl ReplyTarget {
    fn new(socket: Arc<UdpSocket>, framed: bool) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new((socket, framed))))
    }

    fn update(&self, socket: &Arc<UdpSocket>, framed: bool) {
        let mut current = self.0.lock().unwrap();
        if !Arc::ptr_eq(&current.0, socket) || current.1 != framed {
            *current = (Arc::clone(socket), framed);
        }
    }
}

/// Replies from whichever SOCKS5 or tunnel socket last received from the client.
struct SharedReply {
    target: Arc<ReplyTarget>,
    peer: SocketAddr,
}

impl ReplySink for SharedReply {
    fn send<'a>(
        &'a mut self,
        buffer: &'a mut Vec<u8>,
        source: SocketAddr,
        payload: &'a [u8],
    ) -> Option<BoxFuture<'a, ()>> {
        let (socket, framed) = self.target.0.lock().unwrap().clone();
        let data = if framed {
            encode(buffer, source, payload);
            &buffer[..]
        } else {
            payload
        };
        let peer = self.peer;
        // 沿用本包开始时的回包套接字和编码，等待可写期间其他监听器可能接手同一会话。
        match socket.try_send_to(data, peer) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Some(Box::pin(async move {
                let _ = socket.send_to(data, peer).await;
            })),
            _ => None,
        }
    }
}

/// 只复用一个 IP 的显示文本，不保存域名解析结果、端口或路由。每个监听器一份。
#[derive(Default)]
struct IpText {
    ip: Option<IpAddr>,
    text: String,
}

impl IpText {
    fn get(&mut self, ip: IpAddr) -> &str {
        if self.ip != Some(ip) {
            self.text.clear();
            write!(self.text, "{ip}").unwrap();
            self.ip = Some(ip);
        }
        &self.text
    }
}

enum DatagramHost<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

fn datagram(packet: &[u8]) -> Option<(DatagramHost<'_>, u16, &[u8])> {
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut offset = 4;
    let host = match *packet.get(3)? {
        1 => {
            let address: [u8; 4] = packet.get(offset..offset + 4)?.try_into().ok()?;
            offset += 4;
            DatagramHost::Ip(Ipv4Addr::from(address).into())
        }
        4 => {
            let address: [u8; 16] = packet.get(offset..offset + 16)?.try_into().ok()?;
            offset += 16;
            DatagramHost::Ip(Ipv6Addr::from(address).into())
        }
        3 => {
            let length = usize::from(*packet.get(offset)?);
            offset += 1;
            let host = std::str::from_utf8(packet.get(offset..offset + length)?).ok()?;
            offset += length;
            if host.is_empty() {
                return None;
            }
            DatagramHost::Name(host)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    offset += 2;
    Some((host, port, &packet[offset..]))
}

fn parse<'a>(packet: &'a [u8], ip: &'a mut IpText) -> Option<(&'a str, u16, &'a [u8])> {
    let (host, port, payload) = datagram(packet)?;
    let text = match host {
        DatagramHost::Ip(addr) => ip.get(addr),
        DatagramHost::Name(name) => name,
    };
    Some((text, port, payload))
}

fn parse_reply(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (host, port, payload) = datagram(packet)?;
    let ip = match host {
        DatagramHost::Ip(addr) => addr,
        DatagramHost::Name(name) => name.parse().ok()?,
    };
    Some((SocketAddr::new(ip.to_canonical(), port), payload))
}

fn encode(packet: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
    packet.clear();
    packet.extend_from_slice(&[0, 0, 0]);
    match source.ip().to_canonical() {
        IpAddr::V4(address) => {
            packet.push(1);
            packet.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            packet.push(4);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
}

enum Destination {
    Ip(IpAddr),
    HostsLookup(String),
}

enum FramedAssociation {
    Mux(Box<MuxAssociation>),
    Snell(Box<crate::tunnel::snell::Association>),
    Mieru(Box<MieruAssociation>),
    Sudoku(Box<SudokuAssociation>),
    Ssr(Box<SsrAssociation>),
    GostRelay(Box<GostRelayAssociation>),
    Naive(Box<NaiveAssociation>),
    TrustTunnel(Box<TrustTunnelAssociation>),
    Vless(VlessAssociation),
    Vmess(Box<VmessAssociation>),
}

impl FramedAssociation {
    async fn send(
        &mut self,
        address: SocketAddr,
        payload: &[u8],
        source: &SocketAddr,
    ) -> io::Result<()> {
        match self {
            Self::Mux(association) => association.send(address, payload).await,
            Self::Snell(association) => association.send(address, payload).await,
            Self::Mieru(association) => association.send(address, payload).await,
            Self::Sudoku(association) => association.send(address, payload).await,
            Self::Ssr(association) => association.send(address, payload).await,
            Self::GostRelay(association) => association.send(address, payload).await,
            Self::Naive(association) => association.send(address, payload).await,
            Self::TrustTunnel(association) => association.send(address, payload).await,
            Self::Vless(association) => association.send(address, payload, Some(source)).await,
            Self::Vmess(association) => association.send(address, payload, Some(source)).await,
        }
    }

    async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::Mux(association) => association.receive().await,
            Self::Snell(association) => association.receive().await,
            Self::Mieru(association) => association.receive().await,
            Self::Sudoku(association) => association.receive().await,
            Self::Ssr(association) => association.receive().await,
            Self::GostRelay(association) => association.receive().await,
            Self::Naive(association) => association.receive().await,
            Self::TrustTunnel(association) => association.receive().await,
            Self::Vless(association) => association.receive().await,
            Self::Vmess(association) => association.receive().await,
        }
    }
}

enum PacketAssociation {
    Hysteria(Box<hysteria::Association>),
    Hysteria2(hysteria2::Association),
    Ip(Box<IpAssociation>),
    ShadowQuic(Box<ShadowQuicAssociation>),
    Tuic(TuicAssociation),
    WireGuard(Box<WireGuardAssociation>),
    EasyTier(Box<EasyTierAssociation>),
}

/// Associations that resolve targets inside their own IP tunnel.
enum IpTunnel<'a> {
    Ip(&'a IpAssociation),
    WireGuard(&'a WireGuardAssociation),
    EasyTier(&'a EasyTierAssociation),
}

impl PacketAssociation {
    fn ip_tunnel(&self) -> Option<IpTunnel<'_>> {
        match self {
            Self::Ip(association) => Some(IpTunnel::Ip(association)),
            Self::WireGuard(association) => Some(IpTunnel::WireGuard(association)),
            Self::EasyTier(association) => Some(IpTunnel::EasyTier(association)),
            _ => None,
        }
    }

    async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Hysteria(association) => association.send(address, payload).await,
            Self::Hysteria2(association) => association.send(address, payload).await,
            Self::Ip(association) => association.send(address, payload).await,
            Self::ShadowQuic(association) => association.send(address, payload).await,
            Self::Tuic(association) => association.send(address, payload).await,
            Self::WireGuard(association) => association.send(address, payload).await,
            Self::EasyTier(association) => association.send(address, payload).await,
        }
    }

    async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::Hysteria(association) => association.receive().await,
            Self::Hysteria2(association) => association.receive().await,
            Self::Ip(association) => association.receive().await,
            Self::ShadowQuic(association) => association.receive().await,
            Self::Tuic(association) => association.receive().await,
            Self::WireGuard(association) => association.receive().await,
            Self::EasyTier(association) => association.receive().await,
        }
    }
}

struct Session {
    sender: mpsc::Sender<Packet>,
    reply: Option<Arc<ReplyTarget>>,
    shortcut: Arc<Shortcut>,
}

/// 直连和 SOCKS5 会话的上行捷径。目标已由会话解析过、且没有数据报在会话中排队时，监听任务直接从会话的
/// 出站套接字发出数据报，会话任务只转发回包。
#[derive(Default)]
struct Shortcut {
    /// 已交给会话、尚未处理完的数据报数。
    queued: AtomicUsize,
    path: std::sync::Mutex<Option<ReadyPath>>,
}

enum Uplink {
    Direct(Arc<UdpSocket>),
    Socks5(Arc<Socks5Datagrams>, Arc<Config>),
}

struct ReadyPath {
    socket: Uplink,
    /// 保存实际发往套接字的 IP（含双栈套接字上的 IPv4 映射地址），端口取自当前数据报。
    socket_ips: HashMap<String, IpAddr>,
    uploads: Uploads,
    cancelled: watch::Receiver<bool>,
    loading: Arc<AtomicBool>,
    last_sent: Instant,
}

impl Shortcut {
    /// 发出数据报并返回 `true`；需要由会话处理时返回 `false`。
    fn send(&self, host: &str, port: u16, payload: &[u8], scratch: &mut Vec<u8>) -> bool {
        if self.queued.load(Ordering::Acquire) != 0 {
            return false;
        }
        let mut path = self.path.lock().unwrap();
        let Some(path) = path.as_mut() else {
            return false;
        };
        let Some(ip) = path.socket_ips.get(host) else {
            return false;
        };
        if path.loading.load(Ordering::Acquire) || *path.cancelled.borrow() {
            return false;
        }
        let address = SocketAddr::new(*ip, port);
        let result = match &path.socket {
            Uplink::Direct(socket) => socket.try_send_to(payload, address),
            Uplink::Socks5(socket, config) => {
                // 同一目标可能更换端口。逐包检查本机监听端口和各前置连接的取消状态。
                if config.listens_on(address, true) || socket.cancelled() {
                    return false;
                }
                encode(scratch, address, payload);
                socket.try_send(scratch)
            }
        };
        match result {
            Ok(_) => {
                path.uploads.add(payload.len());
                path.last_sent = Instant::now();
                true
            }
            Err(error) => error.kind() != io::ErrorKind::WouldBlock,
        }
    }

    fn last_sent(&self) -> Option<Instant> {
        let path = self.path.lock().unwrap();
        path.as_ref().map(|path| path.last_sent)
    }
}

/// 会话处理完一个排队数据报。
struct Processed<'a>(&'a Shortcut);

impl Drop for Processed<'_> {
    fn drop(&mut self) {
        self.0.queued.fetch_sub(1, Ordering::Release);
    }
}

/// 会话结束时收回捷径，随后的数据报不会再从旧套接字发出。
struct ShortcutOwner(Arc<Shortcut>);

impl ShortcutOwner {
    fn remember(
        &self,
        key: &str,
        ip: IpAddr,
        guard: &Guard,
        snapshot: &Snapshot,
        uplink: impl FnOnce() -> Uplink,
    ) {
        let mut slot = self.0.path.lock().unwrap();
        let path = slot.get_or_insert_with(|| ReadyPath {
            socket: uplink(),
            socket_ips: HashMap::new(),
            uploads: guard.uploads(),
            cancelled: guard.cancelled.clone(),
            loading: snapshot.loading_state(),
            last_sent: Instant::now(),
        });
        // 避免为大量目标再复制一份地址表。超过上限仍按会话的完整地址表转发。
        if path.socket_ips.len() < SHORTCUT_TARGETS {
            path.socket_ips.insert(key.to_owned(), ip);
        }
    }
}

impl Drop for ShortcutOwner {
    fn drop(&mut self) {
        self.0.path.lock().unwrap().take();
    }
}

type Sessions = Mutex<HashMap<SocketAddr, Session>>;

/// mihomo 的 UDP NAT 表只按客户端地址区分。同一客户端发往不同 SOCKS5 入站的数据报共用首个会话的
/// 出站与连接记录，回包从最近一次收包的入站发出。
static SHARED_SESSIONS: LazyLock<Arc<Sessions>> = LazyLock::new(Arc::default);

/// TProxy 与端口转发按监听器分别建会话。固定版的端口转发也共用上面的表，因此源端口相同时，
/// 后一个转发会沿用前一个的出站，绕过自己的 `proxy`（#3052）。
fn sessions_for(source: &Source) -> Arc<Sessions> {
    match source {
        Source::Binding(binding) if binding.protocol != Protocol::Tproxy => {
            Arc::clone(&SHARED_SESSIONS)
        }
        _ => Arc::default(),
    }
}

struct Relay {
    sessions: Arc<Sessions>,
    slots: Arc<Semaphore>,
    listener: Arc<UdpSocket>,
    source: Source,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
}

/// Where datagrams come from: SOCKS5 UDP framing on an inbound binding, or
/// raw payloads that a tunnel forwards to its fixed target.
pub(super) enum Source {
    Binding(Binding),
    Tunnel(Arc<Tunnel>),
}

pub async fn listen(
    socket: UdpSocket,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    listen_source(socket, Source::Binding(binding), runtime, manager, stop).await
}

pub(super) async fn listen_source(
    socket: UdpSocket,
    source: Source,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let transparent =
        matches!(&source, Source::Binding(binding) if binding.protocol == Protocol::Tproxy);
    let relay = Relay {
        sessions: sessions_for(&source),
        slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
        listener: Arc::new(socket),
        source,
        runtime,
        manager,
    };
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; MAX_PACKET];
    let mut ip = IpText::default();
    let mut scratch = Vec::new();
    loop {
        let (size, peer, destination, dscp) = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                tasks.shutdown().await;
                relay.sessions.lock().await.retain(|_, session| !session.sender.is_closed());
                return Ok(());
            }
            result = async {
                if matches!(&relay.source, Source::Binding(binding) if binding.protocol == Protocol::Tproxy) {
                    transparent::receive(&relay.listener, &mut buffer).await
                } else {
                    relay.listener.recv_from(&mut buffer).await.map(|(size, peer)| (size, peer, None, 0))
                }
            } => result?,
            // 没有新会话时也要回收已结束的任务。收包优先，持续繁忙时在创建会话前另行清理。
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let packet = match &relay.source {
            Source::Binding(_) if transparent => {
                let Some(addr) = destination else {
                    continue;
                };
                Some((
                    ip.get(addr.ip().to_canonical()),
                    addr.port(),
                    &buffer[..size],
                ))
            }
            Source::Binding(_) => parse(&buffer[..size], &mut ip),
            Source::Tunnel(tunnel) => Some((
                tunnel.target.host.as_str(),
                tunnel.target.port,
                &buffer[..size],
            )),
        };
        let Some((host, port, payload)) = packet else {
            continue;
        };
        // 直连捷径借用地址和数据，只有交给会话任务时才需复制。
        let owned = || Packet {
            target: Target {
                host: host.to_owned(),
                port,
            },
            payload: payload.to_vec(),
        };
        let mut session_map = relay.sessions.lock().await;
        if let Some(session) = session_map.get(&peer) {
            if let Some(reply) = &session.reply {
                reply.update(&relay.listener, matches!(relay.source, Source::Binding(_)));
            }
            if session.shortcut.send(host, port, payload, &mut scratch) {
                continue;
            }
            session.shortcut.queued.fetch_add(1, Ordering::Relaxed);
            match session.sender.try_send(owned()) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    session.shortcut.queued.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    session_map.remove(&peer);
                    relay.start_session(packet, peer, dscp, &mut session_map, &mut tasks);
                }
            }
        } else {
            relay.start_session(owned(), peer, dscp, &mut session_map, &mut tasks);
        }
    }
}

impl Relay {
    fn start_session(
        &self,
        packet: Packet,
        peer: SocketAddr,
        dscp: u8,
        session_map: &mut HashMap<SocketAddr, Session>,
        tasks: &mut JoinSet<()>,
    ) {
        let snapshot = self.runtime.snapshot();
        if snapshot.loading() {
            return;
        }
        let (inbound, inbound_type) = match &self.source {
            Source::Binding(binding) => match binding.listener(&snapshot) {
                Some(listener) => (
                    listener,
                    if binding.protocol == Protocol::Tproxy {
                        "TProxy"
                    } else {
                        "Socks5"
                    },
                ),
                None => return,
            },
            Source::Tunnel(tunnel) => (Listener::Tunnel(Arc::clone(tunnel)), "Tunnel"),
        };
        let raw = matches!(self.source, Source::Tunnel(_));
        let transparent = matches!(&self.source, Source::Binding(binding) if binding.protocol == Protocol::Tproxy);
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            return;
        };
        let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
        let _ = sender.try_send(packet);
        let shortcut = Arc::new(Shortcut {
            queued: AtomicUsize::new(1),
            ..Shortcut::default()
        });
        let shared = (!transparent).then(|| ReplyTarget::new(Arc::clone(&self.listener), !raw));
        session_map.insert(
            peer,
            Session {
                sender: sender.clone(),
                reply: shared.clone(),
                shortcut: Arc::clone(&shortcut),
            },
        );
        let sessions = Arc::clone(&self.sessions);
        let socket = Arc::clone(&self.listener);
        let manager = Arc::clone(&self.manager);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _permit = permit;
            if let Ok(address) = socket.local_addr() {
                let inbound = Peer {
                    accepted_tcp: false,
                    source: peer,
                    inbound: address,
                    dscp,
                    listener: inbound,
                };
                let context = (inbound_type, "");
                let reply: Box<dyn ReplySink> = match shared {
                    Some(target) => Box::new(SharedReply { target, peer }),
                    None => Box::new(transparent::Reply::new(peer, sender.clone())),
                };
                let shortcut = Some(ShortcutOwner(shortcut));
                Box::pin(serve_session(
                    receiver.into(),
                    reply,
                    &snapshot,
                    &inbound,
                    &manager,
                    context,
                    shortcut,
                ))
                .await;
            }
            let mut sessions = sessions.lock().await;
            if sessions
                .get(&peer)
                .is_some_and(|current| current.sender.same_channel(&sender))
            {
                sessions.remove(&peer);
            }
        });
    }
}

async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => future::pending().await,
    }
}

async fn association_closed(control: Option<&mut Socks5Controls>) {
    match control {
        Some(control) => control.closed().await,
        None => future::pending().await,
    }
}

async fn receive_socks5(
    relay: Option<&mut Socks5Relay<Arc<Socks5Datagrams>>>,
    buffer: &mut [u8],
) -> io::Result<usize> {
    match relay {
        Some(relay) => relay.recv(buffer).await,
        None => future::pending().await,
    }
}

async fn receive_trojan(
    association: Option<&mut TrojanAssociation>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    match association {
        Some(association) => association.receive().await,
        None => future::pending().await,
    }
}

async fn receive_shadowsocks(
    association: Option<&mut ShadowsocksAssociation>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    match association {
        Some(association) => association.receive().await,
        None => future::pending().await,
    }
}

async fn receive_framed(
    association: Option<&mut FramedAssociation>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    match association {
        Some(association) => association.receive().await,
        None => future::pending().await,
    }
}

async fn receive_anytls(
    association: Option<&mut AnyTlsAssociation>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    match association {
        Some(association) => association.receive().await,
        None => future::pending().await,
    }
}

async fn receive_packet_association(
    association: Option<&mut PacketAssociation>,
) -> io::Result<(SocketAddr, Vec<u8>)> {
    match association {
        Some(association) => association.receive().await,
        None => future::pending().await,
    }
}

/// 套接字建立后先登记端口再发送，否则连回本进程的首包可能赶在登记之前被检查。
async fn send_direct(
    socket: &mut Option<Arc<UdpSocket>>,
    registration: &mut Option<crate::outbound::loopback::Registration>,
    detector: Option<&Arc<crate::outbound::loopback::Detector>>,
    source: SocketAddr,
    address: SocketAddr,
    payload: &[u8],
    options: egress::SocketOptions<'_>,
) -> io::Result<IpAddr> {
    let socket = match socket {
        Some(socket) => socket,
        None => {
            let opened = egress::udp_direct_with(address, source.port(), options).await?;
            *registration =
                detector.and_then(|detector| detector.register_port(opened.local_addr()));
            socket.insert(Arc::new(opened))
        }
    };
    let target = egress::dual_stack_target(socket, address);
    socket.send_to(payload, target).await?;
    Ok(target.ip())
}

async fn send_reply(
    reply: &mut dyn ReplySink,
    source: SocketAddr,
    payload: &[u8],
    reverse: &HashMap<IpAddr, IpAddr>,
    guard: Option<&Guard>,
    encoded: &mut Vec<u8>,
) {
    if let Some(guard) = guard {
        // 同一轮 select 里关闭通知和回包可能同时就绪。直连和 SOCKS5 还会一次取出
        // 多个包，因此每次计数、回送前都要确认会话没有被控制器关闭。
        if *guard.cancelled.borrow() {
            return;
        }
        guard.downloaded(payload.len());
    }
    let source = SocketAddr::new(
        *reverse.get(&source.ip()).unwrap_or(&source.ip()),
        source.port(),
    );
    if let Some(pending) = reply.send(encoded, source, payload) {
        pending.await;
    }
}

async fn cancelled(guard: &mut Option<Guard>) {
    match guard {
        Some(guard) => {
            let _ = guard.cancelled.changed().await;
        }
        None => future::pending().await,
    }
}

async fn sniff_initial(
    mut probe: UdpProbe<'_>,
    first: &Packet,
    receiver: &mut PacketQueue,
    pending: &mut VecDeque<Packet>,
    config: &Config,
) -> Option<Detected> {
    if let Some(detected) = probe.sniff(&first.payload, config).ok()? {
        return Some(detected);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buffered = first.payload.len();
    while pending.len() < QUEUE_SIZE && buffered < 4 * MAX_PACKET {
        let packet = timeout_at(deadline, receiver.recv()).await.ok()??;
        // 与固定版一样按会话探测，不区分各数据报的目标。
        let outcome = probe.sniff(&packet.payload, config);
        buffered += packet.payload.len();
        pending.push_back(packet);
        if let Some(detected) = outcome.ok()? {
            return Some(detected);
        }
    }
    None
}

/// 建立 UDP 出站，每次失败按 mihomo 的格式记一条 `[UDP] dial … error` 日志。
async fn associate<Value>(
    deadline: Instant,
    label: &str,
    open: impl Future<Output = io::Result<Value>>,
) -> Option<Value> {
    let open = async {
        timeout_at(deadline, open)
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")))
    };
    reported(DialReport::udp(label), open).await.ok()
}

pub(super) fn run_session<'a>(
    receiver: impl Into<PacketQueue>,
    reply: impl DatagramReply + Send + 'a,
    snapshot: &'a Snapshot,
    inbound: &'a Peer,
    manager: &'a Arc<Manager>,
    context: (&'static str, &'a str),
) -> BoxFuture<'a, ()> {
    let reply = Box::new(reply);
    Box::pin(serve_session(
        receiver.into(),
        reply,
        snapshot,
        inbound,
        manager,
        context,
        None,
    ))
}

async fn serve_session(
    mut receiver: PacketQueue,
    mut reply: Box<dyn ReplySink + '_>,
    snapshot: &Snapshot,
    inbound: &Peer,
    manager: &Arc<Manager>,
    (inbound_type, user): (&'static str, &str),
    shortcut: Option<ShortcutOwner>,
) {
    let config = &snapshot.config;
    let resolver = snapshot.resolver.as_deref();
    let source = inbound.route_source(Network::Udp, inbound_type, user);
    let mut direct: Option<Arc<UdpSocket>> = None;
    let mut loopback = None;
    let mut direct_loopback = None;
    let mut association: Option<Socks5Outbound<Arc<Socks5Datagrams>>> = None;
    let mut trojan: Option<TrojanAssociation> = None;
    let mut shadowsocks: Option<ShadowsocksAssociation> = None;
    let mut framed = None;
    let mut anytls: Option<AnyTlsAssociation> = None;
    let mut packet_association = None;
    let mut first = true;
    // 只有首包选路。同一会话后续遇到新域名时仍需按该直连节点的 ip-version 选择地址。
    let mut direct_ip_version = None;
    let mut dns_route = false;
    let mut dns_queries = FuturesUnordered::new();
    let mut destinations = HashMap::<String, Destination>::new();
    let mut reverse = HashMap::<IpAddr, IpAddr>::new();
    // 各条回包路径在首次使用时才申请整包空间。直接申请零填充的 Vec，
    // 避免扩容时逐页写入尚未收到数据的部分。
    let mut buffer = Vec::new();
    let mut proxy_buffer = Vec::new();
    let mut encoded = Vec::new();
    let mut expires = Instant::now() + IDLE_TIMEOUT;
    let mut guard: Option<Guard> = None;
    let mut pending = VecDeque::new();
    let mut sniffed = None;
    let mut probed = false;
    let mut label = String::new();
    let mut idle = std::pin::pin!(sleep_until(expires));
    loop {
        let (relay, control) = match &mut association {
            Some(association) => (
                Some(&mut association.datagrams),
                Some(&mut association.control),
            ),
            None => (None, None),
        };
        tokio::select! {
            _ = cancelled(&mut guard) => break,
            _ = association_closed(control) => break,
            // 期限在每个数据报后推后，到点时才重设定时器。
            () = &mut idle => {
                if let Some(sent) = shortcut.as_ref().and_then(|shortcut| shortcut.0.last_sent()) {
                    expires = expires.max(sent + IDLE_TIMEOUT);
                }
                if expires <= Instant::now() {
                    break;
                }
                idle.as_mut().reset(expires);
            }
            packet = async {
                match pending.pop_front() {
                    Some(packet) => Some(packet),
                    None => receiver.recv().await,
                }
            } => {
                let Some(packet) = packet else { break };
                let _processed = shortcut.as_ref().map(|shortcut| Processed(&shortcut.0));
                if guard.as_ref().is_some_and(|guard| *guard.cancelled.borrow()) {
                    break;
                }
                if snapshot.loading() && !matches!(inbound.listener, Listener::Inner(_)) {
                    continue;
                }
                if first && !probed {
                    probed = true;
                    if let Some(probe) = config.sniffer.probe_udp(&packet.target, inbound.source.ip(), config, resolver) {
                        sniffed = sniff_initial(probe, &packet, &mut receiver, &mut pending, config).await;
                    }
                }
                let sniff_host = sniffed.as_ref().map_or("", |detected| detected.host.as_str());
                let original_ip = packet.target.host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
                let cached = destinations.get(&packet.target.host);
                let destination_key = cached.is_none().then(|| packet.target.host.clone());
                let mut target = packet.target;
                let mut route_info = None;
                if first {
                    if let Some(detected) = &sniffed && detected.override_destination {
                        crate::logging::log(crate::config::LogLevel::Debug, || {
                            let host = if original_ip.is_some() { "" } else { target.host.as_str() };
                            format!(
                                "[Sniffer] Sniff udp [{}]-->[{}] success, replace domain [{host}]-->[{}]",
                                inbound.source,
                                crate::tunnel::sniffer::join_host_port(&target.host, target.port),
                                detected.host
                            )
                        });
                        target.host.clone_from(&detected.host);
                    }
                    let source = crate::tunnel::RouteSource { sniff_host, ..source };
                    let Ok(Ok(Some(route))) = tokio::time::timeout(
                        Duration::from_secs(10),
                        route_target(target, source, config, resolver, Network::Udp),
                    ).await else { break };
                    label = dial_label(&route, inbound.source);
                    let Route {target: routed, selection, host, dns_mode, rule, source_asn, destination_asn, process, rematch_name, special_rules, ..} = route;
                    if selection.policy.is_reject() {
                        break;
                    }
                    if matches!(&selection.policy, Policy::Proxy(proxy) if
                        matches!(proxy.udp_adapter(), Entry::Http(_))
                            || matches!(proxy.udp_adapter(), Entry::Trojan(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Shadowsocks(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Snell(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Naive(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::TrustTunnel(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Vless(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Vmess(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::AnyTls(proxy) if !proxy.udp)) {
                        break;
                    }
                    loopback = config.outbounds.policy_loopback(&selection.policy).cloned();
                    if let Some(detector) = &loopback
                        && detector.check_packet(inbound.source, &routed.host).is_err()
                    {
                        break;
                    }
                    target = routed;
                    direct_ip_version = selection.policy.is_direct().then(|| {
                        selection.policy.direct_node().map(|node| node.dialing.ip_version()).unwrap_or_default()
                    });
                    dns_route = selection.policy.is_dns();
                    route_info = Some((selection, host, dns_mode, rule, source_asn, destination_asn, process, rematch_name, special_rules));
                } else if cached.is_none()
                    && let Some(ip) = original_ip
                    && let Some(resolver) = resolver
                {
                    match resolver.recover_host(ip) {
                        Ok(Some(crate::dns::MappedHost::Fake(host))) => target.host = host,
                        Ok(Some(crate::dns::MappedHost::Real(host))) => {
                            let (_, mapped) = config.hosts.resolve(&host);
                            if let Some(mapped) = mapped {
                                target.host = mapped.to_string();
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            crate::tunnel::log_unmapped(&error);
                            continue;
                        }
                    }
                }
                let ip_tunnel = if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && matches!(entry.udp_adapter(), Entry::Masque(_) | Entry::OpenVpn(_) | Entry::WireGuard(_) | Entry::EasyTier(_) | Entry::ZeroTier(_) | Entry::Tailscale(_))
                {
                    let open = async {
                        match entry.udp_adapter() {
                            Entry::Masque(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::Ip),
                            Entry::OpenVpn(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::Ip),
                            Entry::ZeroTier(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::Ip),
                            Entry::Tailscale(proxy) => Box::pin(proxy.associate(config, snapshot.resolver.as_ref())).await.map(Box::new).map(PacketAssociation::Ip),
                            Entry::WireGuard(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::WireGuard),
                            Entry::EasyTier(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::EasyTier),
                            _ => unreachable!(),
                        }
                    };
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, Box::pin(open)).await else {
                        break;
                    };
                    Some(opened)
                } else {
                    None
                };
                let address = if dns_route {
                    let address = target.host.parse::<IpAddr>().ok().or(original_ip)
                        .unwrap_or(IpAddr::from([127, 0, 0, 2]));
                    SocketAddr::new(address, target.port)
                } else if let (Some(Destination::Ip(ip)), None, None, None, None, None, None) =
                    (cached, &association, &trojan, &shadowsocks, &framed, &anytls, &packet_association)
                {
                    let address = SocketAddr::new(*ip, target.port);
                    if direct_ip_version.is_none() && config.listens_on(address, true) {
                        continue;
                    }
                    address
                } else {
                    match cached {
                        Some(Destination::HostsLookup(host)) => target.host.clone_from(host),
                        Some(Destination::Ip(ip)) => target.host = ip.to_string(),
                        None => {}
                    }
                    let (_, static_ip) = config.hosts.resolve(&target.host);
                    if let Some(ip) = static_ip {
                        target.host = ip.to_string();
                    }
                    let ip_tunnel_resolver = ip_tunnel.as_ref().or(packet_association.as_ref()).and_then(PacketAssociation::ip_tunnel);
                    let lookup = || async {
                        match ip_tunnel_resolver {
                            Some(IpTunnel::Ip(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            Some(IpTunnel::WireGuard(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            Some(IpTunnel::EasyTier(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            None if direct_ip_version.is_some() => config.lookup_direct(&target.host, target.port, resolver).await,
                            None => config.lookup(&target.host, target.port, resolver).await,
                        }
                        .map_err(|error| io::Error::new(error.kind(), format!("can't resolve ip: {error}")))
                    };
                    // 会话的首个数据报要拨号，解析失败随拨号一起重试；之后的数据报只解析一次。
                    let lookup = tokio::time::timeout(ASSOCIATE_TIMEOUT, async {
                        if route_info.is_some() {
                            reported(DialReport::udp(&label), retry_within_budget(|| Box::pin(lookup()))).await
                        } else {
                            lookup().await
                        }
                    });
                    let mut addresses = match tokio::select! {
                        biased;
                        _ = cancelled(&mut guard) => break,
                        _ = association_closed(association.as_mut().map(|association| &mut association.control)) => break,
                        result = lookup => result,
                    } {
                        Ok(Ok(addresses)) => addresses,
                        result => {
                            if route_info.is_none()
                                && let Ok(Err(error)) = result
                            {
                                crate::logging::log(crate::config::LogLevel::Warning, || {
                                    format!("[UDP] Resolve Ip error: {error}")
                                });
                            }
                            continue;
                        }
                    };
                    if target.host.parse::<IpAddr>().is_err()
                        && let Some(version) = direct_ip_version
                    {
                        version.order_addresses(&mut addresses);
                    }
                    // 直连允许发往本进程的监听地址，环路由回环检测在下一跳拒绝。
                    let Some(address) = addresses.into_iter().find(|address| direct_ip_version.is_some() || !config.listens_on(*address, true))
                    else { continue };
                    address
                };
                if let Some(ip_tunnel) = ip_tunnel {
                    packet_association = Some(ip_tunnel);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::Socks5(proxy) = entry.udp_adapter()
                {
                    let open = retry_proxy_dial(|| {
                        proxy.associate_outbound(config, snapshot.resolver.as_ref())
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    #[cfg(windows)]
                    if matches!(receiver, PacketQueue::Tun(_))
                        && let Socks5Relay::Socket(path) = &opened.datagrams
                    {
                        // Windows has a small default UDP receive queue. A TUN
                        // burst can return many replies before the next poll.
                        let socket = socket2::SockRef::from(path.socket());
                        let bytes = 4 << 20;
                        if socket.recv_buffer_size().is_ok_and(|size| size < bytes) {
                            let _ = socket.set_recv_buffer_size(bytes);
                        }
                    }
                    association = Some(opened.share_socket());
                    proxy_buffer = vec![0; MAX_PACKET];
                    // 固定版在拨号完成后开始计算空闲期限。
                    expires = Instant::now() + IDLE_TIMEOUT;
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::Trojan(proxy) = entry.udp_adapter()
                {
                    // mihomo retries a UDP dial like a TCP one.
                    let open = retry_proxy_dial(|| {
                        proxy.associate(address, config, snapshot.resolver.as_ref())
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    trojan = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::Shadowsocks(proxy) = entry.udp_adapter()
                {
                    let shared = snapshot.resolver.as_ref();
                    let open = retry_proxy_dial(|| async move {
                        if let Some(version) = proxy.uot {
                            return proxy
                                .associate_uot(version, address, config, shared)
                                .await;
                        }
                        let address = proxy.datagram_endpoint(config, resolver).await?;
                        proxy.associate(address, config, shared).await
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    shadowsocks = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::GostRelay(proxy) = entry.udp_adapter()
                {
                    let open = retry_proxy_dial(|| {
                        proxy.associate(address, config, snapshot.resolver.as_ref())
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    framed = Some(FramedAssociation::GostRelay(Box::new(opened)));
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && matches!(entry.udp_adapter(), Entry::Mieru(_) | Entry::Mux(_) | Entry::Snell(_) | Entry::Ssr(_) | Entry::Sudoku(_) | Entry::Naive(_) | Entry::TrustTunnel(_) | Entry::Vless(_) | Entry::Vmess(_))
                {
                    let shared = snapshot.resolver.as_ref();
                    let open = retry_proxy_dial(|| async move {
                        let resolver = shared;
                        match entry.udp_adapter() {
                            Entry::Mux(proxy) => proxy.associate(address, config, resolver).await.map(Box::new).map(FramedAssociation::Mux),
                            Entry::Snell(proxy) => {
                                Box::pin(proxy.associate(config, resolver))
                                    .await.map(Box::new).map(FramedAssociation::Snell)
                            }
                            Entry::Mieru(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(FramedAssociation::Mieru),
                            Entry::Ssr(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(FramedAssociation::Ssr),
                            Entry::Sudoku(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(FramedAssociation::Sudoku),
                            Entry::Naive(proxy) => proxy.associate(address, config, resolver).await.map(Box::new).map(FramedAssociation::Naive),
                            Entry::TrustTunnel(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(FramedAssociation::TrustTunnel),
                            Entry::Vless(proxy) => proxy.associate(address, config, resolver).await.map(FramedAssociation::Vless),
                            Entry::Vmess(proxy) => proxy.associate(address, config, resolver).await.map(Box::new).map(FramedAssociation::Vmess),
                            _ => unreachable!(),
                        }
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    framed = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::AnyTls(proxy) = entry.udp_adapter()
                {
                    let open = retry_proxy_dial(|| {
                        proxy.associate(address, config, snapshot.resolver.as_ref())
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    anytls = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && matches!(entry.udp_adapter(), Entry::Hysteria(_) | Entry::Hysteria2(_) | Entry::Tuic(_) | Entry::ShadowQuic(_))
                {
                    let shared = snapshot.resolver.as_ref();
                    let open = retry_proxy_dial(|| async move {
                        let resolver = shared;
                        match entry.udp_adapter() {
                            Entry::Hysteria(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(PacketAssociation::Hysteria),
                            Entry::Hysteria2(proxy) => proxy.associate(config, resolver).await.map(PacketAssociation::Hysteria2),
                            Entry::Tuic(proxy) => proxy.associate(address, config, resolver).await.map(PacketAssociation::Tuic),
                            Entry::ShadowQuic(proxy) => proxy.associate(config, resolver).await.map(Box::new).map(PacketAssociation::ShadowQuic),
                            _ => unreachable!(),
                        }
                    });
                    let Some(opened) = associate(Instant::now() + ASSOCIATE_TIMEOUT, &label, open).await else {
                        break;
                    };
                    packet_association = Some(opened);
                }
                // 固定版只记录 SOCKS5 中继的发送错误，会话保持，但空闲期限不刷新。
                let mut sent = true;
                let mut socket_ip = None;
                if let Some(association) = &mut association {
                    encode(&mut encoded, address, &packet.payload);
                    let pending = timeout_at(expires, association.datagrams.send(&encoded));
                    sent = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        () = association.control.closed() => break,
                        result = pending => match result {
                            Ok(result) => result.is_ok(),
                            Err(_) => break,
                        },
                    };
                } else if let Some(association) = &mut trojan {
                    let sent = timeout_at(expires, association.send(address, &packet.payload));
                    let result = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        result = sent => result,
                    };
                    if !matches!(result, Ok(Ok(()))) {
                        break;
                    }
                } else if let Some(association) = &mut framed {
                    let sent = timeout_at(expires, association.send(address, &packet.payload, &inbound.source));
                    let result = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        result = sent => result,
                    };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidInput => {
                            if first {
                                framed = None;
                            }
                            continue;
                        }
                        _ => break,
                    }
                } else if let Some(association) = &mut anytls {
                    let sent = timeout_at(expires, association.send(address, &packet.payload));
                    let result = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        result = sent => result,
                    };
                    if !matches!(result, Ok(Ok(()))) {
                        break;
                    }
                } else if let Some(association) = &mut packet_association {
                    let sent = timeout_at(expires, association.send(address, &packet.payload));
                    let result = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        result = sent => result,
                    };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidInput => {
                            if first {
                                packet_association = None;
                            }
                            continue;
                        }
                        _ => break,
                    }
                } else if let Some(association) = &mut shadowsocks {
                    let sent = timeout_at(expires, association.send(address, &packet.payload));
                    let result = tokio::select! {
                        _ = cancelled(&mut guard) => break,
                        result = sent => result,
                    };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidInput => {
                            if first {
                                shadowsocks = None;
                            }
                            continue;
                        }
                        _ => break,
                    }
                } else if !dns_route {
                    if buffer.is_empty() {
                        buffer = vec![0; MAX_PACKET];
                    }
                    let options = route_info
                        .as_ref()
                        .and_then(|(selection, ..)| selection.policy.direct_node())
                        .map(|node| node.dialing.socket_options())
                        .unwrap_or_default();
                    let Ok(ip) = send_direct(
                        &mut direct, &mut direct_loopback, loopback.as_ref(),
                        inbound.source, address, &packet.payload, options,
                    ).await else {
                        continue;
                    };
                    socket_ip = Some(ip);
                }
                if let Some((selection, host, dns_mode, rule, source_asn, destination_asn, process, rematch_name, special_rules)) = route_info {
                    let remote = match &selection.policy {
                        Policy::Proxy(entry) => entry.server().map_or_else(String::new, |server| server.host.clone()),
                        _ => String::new(),
                    };
                    guard = Some(manager.register(Metadata {
                        source: inbound.source, inbound: inbound.inbound, destination: Some(address.ip()), destination_port: address.port(), remote,
                        proxy: selection.policy.name().to_owned(), groups: selection.groups, provider: selection.provider,
                        network: "udp", inbound_type, dscp: inbound.dscp, inbound_name: inbound.listener.metadata_name(Network::Udp),
                        inbound_user: user.to_owned(), rematch_name, special_proxy: source.proxy.to_owned(), special_rules,
                        host, sniff_host: sniff_host.to_owned(), dns_mode, rule, source_asn, destination_asn, process,
                    }, config.settings().mode));
                }
                if let Some(guard) = &guard
                    && sent
                {
                    guard.uploaded(packet.payload.len());
                }
                if let Some(key) = destination_key {
                    let host = address.ip().to_string();
                    let destination = if config.hosts.find(&host).is_some() {
                        Destination::HostsLookup(host)
                    } else {
                        if sent && let (Some(shortcut), Some(guard)) = (&shortcut, &guard) {
                            if direct_ip_version.is_some() && let (Some(socket), Some(ip)) = (&direct, socket_ip) {
                                shortcut.remember(&key, ip, guard, snapshot, || Uplink::Direct(Arc::clone(socket)));
                            } else if let Some(Socks5Relay::Socket(socket)) = association.as_ref().map(|a| &a.datagrams) {
                                shortcut.remember(&key, address.ip(), guard, snapshot, || {
                                    Uplink::Socks5(Arc::clone(socket), Arc::clone(config))
                                });
                            }
                        }
                        Destination::Ip(address.ip())
                    };
                    destinations.insert(key, destination);
                }
                if let Some(original_ip) = original_ip {
                    reverse.entry(address.ip()).or_insert(original_ip);
                }
                if dns_route && packet.payload.len() <= usize::from(dns::HIJACK_UDP_LIMIT)
                    && dns_queries.len() < QUEUE_SIZE
                {
                    dns_queries.push(async move {
                        (address, dns::relay_query(&packet.payload, &config.dns_runtime, true).await)
                    });
                }
                first = false;
                if sent {
                    expires = Instant::now() + IDLE_TIMEOUT;
                }
            }
            Some((source, response)) = dns_queries.next() => {
                if let Some(response) = response {
                    send_reply(reply.as_mut(), source, &response, &reverse, guard.as_ref(), &mut encoded).await;
                    expires = Instant::now() + IDLE_TIMEOUT;
                }
            }
            result = receive(direct.as_deref(), &mut buffer) => {
                let mut result = result;
                let mut remaining = REPLY_BATCH;
                let failed = loop {
                    let Ok((size, source)) = result else { break true };
                    let source = SocketAddr::new(source.ip().to_canonical(), source.port());
                    send_reply(reply.as_mut(), source, &buffer[..size], &reverse, guard.as_ref(), &mut encoded).await;
                    remaining -= 1;
                    if remaining == 0 {
                        break false;
                    }
                    let Some(socket) = &direct else { break false };
                    result = socket.try_recv_from(&mut buffer);
                    if matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
                        break false;
                    }
                };
                if failed {
                    break;
                }
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_socks5(relay, &mut proxy_buffer) => {
                let mut result = result;
                let mut remaining = REPLY_BATCH;
                let failed = loop {
                    let Ok(size) = result else { break true };
                    let Some((source, payload)) = parse_reply(&proxy_buffer[..size]) else { break true };
                    send_reply(reply.as_mut(), source, payload, &reverse, guard.as_ref(), &mut encoded).await;
                    remaining -= 1;
                    if remaining == 0 {
                        break false;
                    }
                    let Some(next) = association.as_ref().and_then(|relay| relay.datagrams.try_recv(&mut proxy_buffer)) else {
                        break false;
                    };
                    result = next;
                };
                if failed {
                    break;
                }
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_trojan(trojan.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(reply.as_mut(), source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_shadowsocks(shadowsocks.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(reply.as_mut(), source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_framed(framed.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(reply.as_mut(), source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_anytls(anytls.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(reply.as_mut(), source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_packet_association(packet_association.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(reply.as_mut(), source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_datagram_borrows_exact_payload() {
        let mut ip = IpText::default();
        for address in [
            "127.0.0.1:53",
            "[::1]:65535",
            "[2001:db8::1234]:4567",
            "127.0.0.1:0",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            let mut data = Vec::new();
            encode(&mut data, address, b"\0\x80\xff");
            let start = data.len() - 3;
            for len in 0..start {
                assert!(parse(&data[..len], &mut ip).is_none());
            }
            let (host, port, empty) = parse(&data[..start], &mut ip).unwrap();
            assert!(empty.is_empty());
            assert_eq!(host, address.ip().to_string());
            assert_eq!(port, address.port());
            let (_, _, payload) = parse(&data, &mut ip).unwrap();
            assert_eq!(payload, b"\0\x80\xff");
            assert_eq!(payload.as_ptr(), data[start..].as_ptr());
        }
    }

    #[test]
    fn socks5_datagram_preserves_domain_and_port() {
        let mut ip = IpText::default();
        let data = b"\0\0\0\x03\x08a.X.test\x12\x34abc";
        let (host, port, payload) = parse(data, &mut ip).unwrap();
        assert_eq!(host, "a.X.test");
        assert_eq!(host.as_ptr(), data[5..].as_ptr());
        assert_eq!(port, 0x1234);
        assert_eq!(payload, b"abc");
        assert!(parse(b"\0\0\0\x03\x00\x12\x34", &mut ip).is_none());
        assert!(parse(b"\0\0\0\x03\x03ab", &mut ip).is_none());
        assert!(parse(b"\0\0\0\x03\x01\xff\x12\x34", &mut ip).is_none());
    }

    #[test]
    fn replies_accept_only_numeric_sources_and_normalize_mapped_ipv4() {
        let addr = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
        let mut data = Vec::new();
        for (source, expected) in [
            ("127.0.0.1:53", addr),
            ("[::ffff:127.0.0.1]:53", addr),
            ("[::1]:123", "[::1]:123".parse().unwrap()),
        ] {
            encode(&mut data, source.parse().unwrap(), b"reply");
            let (actual, payload) = parse_reply(&data).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(payload, b"reply");
            assert_eq!(payload.as_ptr(), data[data.len() - 5..].as_ptr());
        }
        assert_eq!(
            parse_reply(b"\0\0\0\x03\x09127.0.0.1\0\x35x"),
            Some((addr, &b"x"[..]))
        );
        assert!(parse_reply(b"\0\0\0\x03\x06a.test\0\x35x").is_none());
    }

    #[test]
    fn target_text_retains_address_family_but_never_port() {
        let mut ip = IpText::default();
        let mut data = vec![0, 0, 0, 4];
        data.extend_from_slice(&"::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap().octets());
        for port in [53_u16, 123, 65535] {
            data.truncate(20);
            data.extend_from_slice(&port.to_be_bytes());
            assert_eq!(
                parse(&data, &mut ip),
                Some(("::ffff:127.0.0.1", port, &[][..]))
            );
        }
        encode(&mut data, "127.0.0.1:53".parse().unwrap(), b"4");
        assert_eq!(parse(&data, &mut ip), Some(("127.0.0.1", 53, &b"4"[..])));
    }

    #[test]
    fn port_forwards_do_not_share_sessions() {
        let forward = |proxy: &str| {
            Source::Tunnel(Arc::new(Tunnel {
                udp: true,
                address: "127.0.0.1:0".into(),
                target: Target {
                    host: "127.0.0.1".into(),
                    port: 53,
                },
                proxy: proxy.into(),
                rule: String::new(),
                name: "".into(),
            }))
        };
        let binding = |protocol| {
            let address = "127.0.0.1:0".parse().unwrap();
            Source::Binding(Binding::default_listener(address, protocol))
        };
        let (direct, reject) = (forward("DIRECT"), forward("REJECT"));
        let socks = sessions_for(&binding(Protocol::Socks5));
        assert!(!Arc::ptr_eq(&sessions_for(&direct), &sessions_for(&reject)));
        assert!(!Arc::ptr_eq(&sessions_for(&direct), &socks));
        assert!(Arc::ptr_eq(
            &sessions_for(&binding(Protocol::Mixed)),
            &socks
        ));
        assert!(!Arc::ptr_eq(
            &sessions_for(&binding(Protocol::Tproxy)),
            &socks
        ));
    }

    #[tokio::test]
    async fn shared_reply_follows_the_inbound_at_send_time() {
        let bind = || UdpSocket::bind("127.0.0.1:0");
        let socks = Arc::new(bind().await.unwrap());
        let tunnel = Arc::new(bind().await.unwrap());
        let client = bind().await.unwrap();
        let source = "192.0.2.1:80".parse().unwrap();
        let target = ReplyTarget::new(socks.clone(), true);
        let mut reply = SharedReply {
            target: target.clone(),
            peer: client.local_addr().unwrap(),
        };
        let mut encoded = Vec::new();
        let mut buffer = [0; 64];
        {
            let pending = reply.send(&mut encoded, source, b"one");
            target.update(&tunnel, false);
            if let Some(send) = pending {
                send.await;
            }
        }
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, socks.local_addr().unwrap());
        assert_eq!(&buffer[..n], b"\0\0\0\x01\xc0\0\x02\x01\0\x50one");

        if let Some(send) = reply.send(&mut encoded, source, b"two") {
            send.await;
        }
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, tunnel.local_addr().unwrap());
        assert_eq!(&buffer[..n], b"two");
    }
}
