use std::{
    collections::{HashMap, VecDeque},
    future, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::Config,
    dns, egress,
    outbound::{
        AnyTlsAssociation, EasyTierAssociation, Entry, GostRelayAssociation, IpAssociation,
        MieruAssociation, MuxAssociation, Policy, ShadowQuicAssociation, ShadowsocksAssociation,
        Socks5Association, Socks5Controls, Socks5Datagrams, SsrAssociation, SudokuAssociation,
        TrojanAssociation, TrustTunnelAssociation, TuicAssociation, VlessAssociation,
        VmessAssociation, WireGuardAssociation,
    },
    runtime::{Runtime, Snapshot},
    tunnel::{
        Network, Route, Target, hysteria, hysteria2, retry_gost_handshake, retry_proxy_handshake,
        route_target,
        sniffer::{Detected, UdpProbe},
        statistics::{Guard, Manager, Metadata},
    },
};

use super::{Binding, Listener, Peer, Protocol, transparent, tunnel::Tunnel};

const MAX_PACKET: usize = u16::MAX as usize;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const QUEUE_SIZE: usize = 128;
const MAX_CLIENTS: usize = 1024;

pub(super) struct Packet {
    pub target: Target,
    pub payload: Vec<u8>,
}

pub(super) trait DatagramReply {
    fn send(
        &mut self,
        buffer: &mut Vec<u8>,
        source: SocketAddr,
        payload: &[u8],
    ) -> impl Future<Output = ()> + Send;
}

struct SocksReply {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
}

impl DatagramReply for SocksReply {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        encode(buffer, source, payload);
        let _ = self.socket.send_to(buffer, self.peer).await;
    }
}

/// Replies to a tunnel client from the listening socket without a header.
struct RawReply {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
}

impl DatagramReply for RawReply {
    async fn send(&mut self, _: &mut Vec<u8>, _: SocketAddr, payload: &[u8]) {
        let _ = self.socket.send_to(payload, self.peer).await;
    }
}

fn parse(packet: &[u8]) -> Option<Packet> {
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut offset = 4;
    let host = match *packet.get(3)? {
        1 => {
            let address: [u8; 4] = packet.get(offset..offset + 4)?.try_into().ok()?;
            offset += 4;
            Ipv4Addr::from(address).to_string()
        }
        4 => {
            let address: [u8; 16] = packet.get(offset..offset + 16)?.try_into().ok()?;
            offset += 16;
            Ipv6Addr::from(address).to_string()
        }
        3 => {
            let length = usize::from(*packet.get(offset)?);
            offset += 1;
            let host = std::str::from_utf8(packet.get(offset..offset + length)?).ok()?;
            offset += length;
            if host.is_empty() {
                return None;
            }
            host.to_owned()
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    offset += 2;
    Some(Packet {
        target: Target { host, port },
        payload: packet[offset..].to_vec(),
    })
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
    TrustTunnel(Box<TrustTunnelAssociation>),
    Vless(VlessAssociation),
    Vmess(Box<VmessAssociation>),
}

impl FramedAssociation {
    async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Mux(association) => association.send(address, payload).await,
            Self::Snell(association) => association.send(address, payload).await,
            Self::Mieru(association) => association.send(address, payload).await,
            Self::Sudoku(association) => association.send(address, payload).await,
            Self::Ssr(association) => association.send(address, payload).await,
            Self::GostRelay(association) => association.send(address, payload).await,
            Self::TrustTunnel(association) => association.send(address, payload).await,
            Self::Vless(association) => association.send(address, payload).await,
            Self::Vmess(association) => association.send(address, payload).await,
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

type Sessions = Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>;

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
    let relay = Relay {
        sessions: Arc::default(),
        slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
        listener: Arc::new(socket),
        source,
        runtime,
        manager,
    };
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; MAX_PACKET];
    loop {
        let (size, peer, destination, dscp) = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                tasks.shutdown().await;
                return Ok(());
            }
            result = async {
                if matches!(&relay.source, Source::Binding(binding) if binding.protocol == Protocol::Tproxy) {
                    transparent::receive(&relay.listener, &mut buffer).await
                } else {
                    relay.listener.recv_from(&mut buffer).await.map(|(size, peer)| (size, peer, None, 0))
                }
            } => result?,
        };
        let packet = match &relay.source {
            Source::Binding(binding) if binding.protocol == Protocol::Tproxy => {
                destination.map(|destination| Packet {
                    target: transparent::target(destination),
                    payload: buffer[..size].to_vec(),
                })
            }
            Source::Binding(_) => parse(&buffer[..size]),
            Source::Tunnel(tunnel) => Some(Packet {
                target: tunnel.target.clone(),
                payload: buffer[..size].to_vec(),
            }),
        };
        let Some(packet) = packet else {
            continue;
        };
        let mut session_map = relay.sessions.lock().await;
        if let Some(sender) = session_map.get(&peer) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    session_map.remove(&peer);
                    relay.start_session(packet, peer, dscp, &mut session_map, &mut tasks);
                }
            }
        } else {
            relay.start_session(packet, peer, dscp, &mut session_map, &mut tasks);
        }
    }
}

impl Relay {
    fn start_session(
        &self,
        packet: Packet,
        peer: SocketAddr,
        dscp: u8,
        session_map: &mut HashMap<SocketAddr, mpsc::Sender<Packet>>,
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
        session_map.insert(peer, sender.clone());
        let sessions = Arc::clone(&self.sessions);
        let socket = Arc::clone(&self.listener);
        let manager = Arc::clone(&self.manager);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _permit = permit;
            if let Ok(address) = socket.local_addr() {
                let inbound = Peer {
                    source: peer,
                    inbound: address,
                    dscp,
                    listener: inbound,
                };
                let context = (inbound_type, "");
                if transparent {
                    let reply = transparent::Reply::new(peer, sender.clone());
                    run_session(receiver, reply, &snapshot, &inbound, &manager, context).await;
                } else if raw {
                    let reply = RawReply { socket, peer };
                    run_session(receiver, reply, &snapshot, &inbound, &manager, context).await;
                } else {
                    let reply = SocksReply { socket, peer };
                    run_session(receiver, reply, &snapshot, &inbound, &manager, context).await;
                }
            }
            let mut sessions = sessions.lock().await;
            if sessions
                .get(&peer)
                .is_some_and(|current| current.same_channel(&sender))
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

async fn receive_socks5(relay: Option<&Socks5Datagrams>, buffer: &mut [u8]) -> io::Result<usize> {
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

async fn send_direct(
    socket: &mut Option<UdpSocket>,
    address: SocketAddr,
    payload: &[u8],
    options: egress::SocketOptions<'_>,
) -> io::Result<usize> {
    let socket = match socket {
        Some(socket) => socket,
        None => socket.insert(egress::udp_dual_stack_with(address, options).await?),
    };
    socket
        .send_to(payload, egress::dual_stack_target(socket, address))
        .await
}

async fn send_reply(
    reply: &mut impl DatagramReply,
    source: SocketAddr,
    payload: &[u8],
    reverse: &HashMap<IpAddr, IpAddr>,
    guard: Option<&Guard>,
    encoded: &mut Vec<u8>,
) {
    if let Some(guard) = guard {
        guard.downloaded(payload.len());
    }
    let source = SocketAddr::new(
        *reverse.get(&source.ip()).unwrap_or(&source.ip()),
        source.port(),
    );
    reply.send(encoded, source, payload).await;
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
    receiver: &mut mpsc::Receiver<Packet>,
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
        let outcome = if packet.target == first.target {
            probe.sniff(&packet.payload, config)
        } else {
            Ok(None)
        };
        buffered += packet.payload.len();
        pending.push_back(packet);
        if let Some(detected) = outcome.ok()? {
            return Some(detected);
        }
    }
    None
}

pub(super) async fn run_session(
    mut receiver: mpsc::Receiver<Packet>,
    mut reply: impl DatagramReply,
    snapshot: &Snapshot,
    inbound: &Peer,
    manager: &Arc<Manager>,
    (inbound_type, user): (&'static str, &str),
) {
    let config = &snapshot.config;
    let resolver = snapshot.resolver.as_deref();
    let source = inbound.listener.route_source(
        inbound.source,
        inbound.inbound.port(),
        Network::Udp,
        inbound_type,
        inbound.dscp,
        user,
    );
    let mut direct = None;
    let mut association: Option<Socks5Association> = None;
    let mut trojan: Option<TrojanAssociation> = None;
    let mut shadowsocks: Option<ShadowsocksAssociation> = None;
    let mut framed = None;
    let mut anytls: Option<AnyTlsAssociation> = None;
    let mut packet_association = None;
    let mut first = true;
    let mut direct_route = false;
    let mut dns_route = false;
    let mut dns_queries = FuturesUnordered::new();
    let mut destinations = HashMap::<String, Destination>::new();
    let mut reverse = HashMap::<IpAddr, IpAddr>::new();
    let mut buffer = vec![0; MAX_PACKET];
    let mut proxy_buffer = Vec::new();
    let mut encoded = Vec::new();
    let mut expires = Instant::now() + IDLE_TIMEOUT;
    let mut guard: Option<Guard> = None;
    let mut pending = VecDeque::new();
    let mut sniffed = None;
    let mut probed = false;
    loop {
        let (relay, control) = match &mut association {
            Some(association) => (Some(&association.datagrams), Some(&mut association.control)),
            None => (None, None),
        };
        tokio::select! {
            _ = cancelled(&mut guard) => break,
            _ = association_closed(control) => break,
            result = timeout_at(expires, async {
                match pending.pop_front() {
                    Some(packet) => Some(packet),
                    None => receiver.recv().await,
                }
            }) => {
                let Ok(Some(packet)) = result else { break };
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
                        target.host.clone_from(&detected.host);
                    }
                    let source = crate::tunnel::RouteSource { sniff_host, ..source };
                    let Ok(Ok(Some(Route {target: routed, selection, host, dns_mode, rule, source_asn, destination_asn, process, rematch_name, special_rules, ..}))) = tokio::time::timeout(
                        Duration::from_secs(10),
                        route_target(target, source, config, resolver, Network::Udp),
                    ).await else { break };
                    if selection.policy.is_reject() {
                        break;
                    }
                    if matches!(&selection.policy, Policy::Proxy(proxy) if
                        matches!(proxy.udp_adapter(), Entry::Http(_))
                            || matches!(proxy.udp_adapter(), Entry::Trojan(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Shadowsocks(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Snell(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::TrustTunnel(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Vless(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::Vmess(proxy) if !proxy.udp)
                            || matches!(proxy.udp_adapter(), Entry::AnyTls(proxy) if !proxy.udp)) {
                        break;
                    }
                    target = routed;
                    direct_route = selection.policy.is_direct();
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
                        Err(_) => continue,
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
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), Box::pin(open)).await else {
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
                    if guard.as_ref().is_some_and(|guard| *guard.cancelled.borrow()) {
                        break;
                    }
                    let address = SocketAddr::new(*ip, target.port);
                    if config.listens_on(address, true) {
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
                    let lookup = tokio::time::timeout(Duration::from_secs(10), async {
                        match ip_tunnel_resolver {
                            Some(IpTunnel::Ip(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            Some(IpTunnel::WireGuard(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            Some(IpTunnel::EasyTier(association)) => association.resolve(&target, config, snapshot.resolver.as_ref()).await,
                            None if direct_route => config.lookup_direct(&target.host, target.port, resolver).await,
                            None => config.lookup(&target.host, target.port, resolver).await,
                        }
                    });
                    let mut addresses = match tokio::select! {
                        biased;
                        _ = cancelled(&mut guard) => break,
                        _ = association_closed(association.as_mut().map(|association| &mut association.control)) => break,
                        result = lookup => result,
                    } {
                        Ok(Ok(addresses)) => addresses,
                        _ => continue,
                    };
                    if target.host.parse::<IpAddr>().is_err()
                        && let Some(node) = route_info.as_ref().and_then(|(selection, ..)| selection.policy.direct_node())
                    {
                        node.dialing.order_addresses(&mut addresses);
                    }
                    let Some(address) = addresses.into_iter().find(|address| !config.listens_on(*address, true))
                    else { continue };
                    address
                };
                if let Some(ip_tunnel) = ip_tunnel {
                    packet_association = Some(ip_tunnel);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let adapter @ Entry::Socks5(proxy) = entry.udp_adapter()
                {
                    let open = retry_proxy_handshake(adapter, || {
                        proxy.associate(config, snapshot.resolver.as_ref())
                    });
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), open).await else {
                        break;
                    };
                    association = Some(opened);
                    proxy_buffer.resize(MAX_PACKET, 0);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::Trojan(proxy) = entry.udp_adapter()
                {
                    let open = proxy.associate(address, config, snapshot.resolver.as_ref());
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), open).await else {
                        break;
                    };
                    trojan = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::Shadowsocks(proxy) = entry.udp_adapter()
                {
                    let open = async {
                        if let Some(version) = proxy.uot {
                            return proxy
                                .associate_uot(version, address, config, snapshot.resolver.as_ref())
                                .await;
                        }
                        let address = proxy.datagram_endpoint(config, resolver).await?;
                        proxy.associate(address, config, snapshot.resolver.as_ref()).await
                    };
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), open).await else {
                        break;
                    };
                    shadowsocks = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::GostRelay(proxy) = entry.udp_adapter()
                {
                    let open = retry_gost_handshake(|deadline| {
                        proxy.associate(address, config, snapshot.resolver.as_ref(), Some(deadline))
                    });
                    let Ok(Ok(opened)) = timeout_at(expires, open).await else {
                        break;
                    };
                    framed = Some(FramedAssociation::GostRelay(Box::new(opened)));
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && matches!(entry.udp_adapter(), Entry::Mieru(_) | Entry::Mux(_) | Entry::Snell(_) | Entry::Ssr(_) | Entry::Sudoku(_) | Entry::TrustTunnel(_) | Entry::Vless(_) | Entry::Vmess(_))
                {
                    let open = async {
                        match entry.udp_adapter() {
                            Entry::Mux(proxy) => proxy.associate(address, config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::Mux),
                            Entry::Snell(proxy) => {
                                Box::pin(proxy.associate(config, snapshot.resolver.as_ref()))
                                    .await.map(Box::new).map(FramedAssociation::Snell)
                            }
                            Entry::Mieru(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::Mieru),
                            Entry::Ssr(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::Ssr),
                            Entry::Sudoku(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::Sudoku),
                            Entry::TrustTunnel(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::TrustTunnel),
                            Entry::Vless(proxy) => proxy.associate(address, config, snapshot.resolver.as_ref()).await.map(FramedAssociation::Vless),
                            Entry::Vmess(proxy) => proxy.associate(address, config, snapshot.resolver.as_ref()).await.map(Box::new).map(FramedAssociation::Vmess),
                            _ => unreachable!(),
                        }
                    };
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), open).await else {
                        break;
                    };
                    framed = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && let Entry::AnyTls(proxy) = entry.udp_adapter()
                {
                    let open = proxy.associate(address, config, snapshot.resolver.as_ref());
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), open).await else {
                        break;
                    };
                    anytls = Some(opened);
                }
                if let Some((selection, ..)) = &route_info
                    && let Policy::Proxy(entry) = &selection.policy
                    && matches!(entry.udp_adapter(), Entry::Hysteria(_) | Entry::Hysteria2(_) | Entry::Tuic(_) | Entry::ShadowQuic(_))
                {
                    let open = async {
                        match entry.udp_adapter() {
                            Entry::Hysteria(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::Hysteria),
                            Entry::Hysteria2(proxy) => crate::tunnel::hysteria2::retry_handshake(|| {
                                proxy.associate(config, snapshot.resolver.as_ref())
                            }).await.map(PacketAssociation::Hysteria2),
                            Entry::Tuic(proxy) => proxy.associate(address, config, snapshot.resolver.as_ref()).await.map(PacketAssociation::Tuic),
                            Entry::ShadowQuic(proxy) => proxy.associate(config, snapshot.resolver.as_ref()).await.map(Box::new).map(PacketAssociation::ShadowQuic),
                            _ => unreachable!(),
                        }
                    };
                    let Ok(Ok(opened)) = tokio::time::timeout(Duration::from_secs(10), Box::pin(open)).await else {
                        break;
                    };
                    packet_association = Some(opened);
                }
                if let Some(association) = &association {
                    encode(&mut encoded, address, &packet.payload);
                    if association.datagrams.send(&encoded).await.is_err() {
                        break;
                    }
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
                    let sent = timeout_at(expires, association.send(address, &packet.payload));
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
                    let options = route_info
                        .as_ref()
                        .and_then(|(selection, ..)| selection.policy.direct_node())
                        .map(|node| node.dialing.socket_options())
                        .unwrap_or_default();
                    if send_direct(&mut direct, address, &packet.payload, options).await.is_err() {
                        continue;
                    }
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
                if let Some(guard) = &guard {
                    guard.uploaded(packet.payload.len());
                }
                if let Some(key) = destination_key {
                    let host = address.ip().to_string();
                    let destination = if config.hosts.find(&host).is_some() {
                        Destination::HostsLookup(host)
                    } else {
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
                        (address, dns::respond_hijacked(&packet.payload, snapshot, true).await)
                    });
                }
                first = false;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            Some((source, response)) = dns_queries.next() => {
                if let Some(response) = response {
                    send_reply(&mut reply, source, &response, &reverse, guard.as_ref(), &mut encoded).await;
                    expires = Instant::now() + IDLE_TIMEOUT;
                }
            }
            result = receive(direct.as_ref(), &mut buffer) => {
                let Ok((size, source)) = result else { break };
                let source = SocketAddr::new(source.ip().to_canonical(), source.port());
                send_reply(&mut reply, source, &buffer[..size], &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_socks5(relay, &mut proxy_buffer) => {
                let Ok(size) = result else { break };
                let Some(packet) = parse(&proxy_buffer[..size]) else { break };
                let Ok(ip) = packet.target.host.parse::<IpAddr>() else { break };
                let source = SocketAddr::new(ip.to_canonical(), packet.target.port);
                send_reply(&mut reply, source, &packet.payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_trojan(trojan.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(&mut reply, source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_shadowsocks(shadowsocks.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(&mut reply, source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_framed(framed.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(&mut reply, source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_anytls(anytls.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(&mut reply, source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive_packet_association(packet_association.as_mut()) => {
                let Ok((source, payload)) = result else { break };
                send_reply(&mut reply, source, &payload, &reverse, guard.as_ref(), &mut encoded).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
        }
    }
}
