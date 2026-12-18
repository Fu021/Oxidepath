//! A single-network ZeroTier leaf node driven by one task.
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinHandle,
};

use super::super::ip_session::{IpPacketSender, deliver};
use super::{
    identity::{Address, Identity},
    link::{self, ETHER_ARP, Frame, Link},
    netconf::{self, Membership, NetworkConfig, controller_of, is_adhoc},
    packet::{self, GmacSiv, Packet, Verb, Wire},
    world::{self, World, append_inet, parse_inet},
};

pub(super) const PROTOCOL_VERSION: u8 = 13;
const PROTOCOL_MIN: u8 = 4;
const VERSION: (u8, u8, u16) = (1, 16, 2);
const ROOT_CONTACT: Duration = Duration::from_secs(5);
const ROOT_PATH_PING: Duration = Duration::from_secs(16 * 14);
const CONFIG_RETRY: Duration = Duration::from_secs(5);
const CONFIG_REFRESH: Duration = Duration::from_secs(60);
const PEER_FULL_HELLO: Duration = Duration::from_secs(60);
const PATH_EXPIRATION: Duration = Duration::from_secs(243);
const PEER_ACTIVE: Duration = Duration::from_secs(500);
const WHOIS_RETRY: Duration = Duration::from_millis(500);
const PENDING_EXPIRATION: Duration = Duration::from_secs(5);
const MULTICAST_LIKE_PERIOD: Duration = Duration::from_secs(60);
const MULTICAST_GATHER_PERIOD: Duration = Duration::from_secs(60);
const MULTICAST_MEMBER_EXPIRATION: Duration = Duration::from_secs(600);
const MULTICAST_TRANSMIT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MULTICAST_MEMBERS: usize = 4096;
const FRAGMENT_EXPIRATION: Duration = Duration::from_millis(500);
const TICK: Duration = Duration::from_millis(250);
const SPECIALIST_BRIDGE: u64 = 0x0000_0200_0000_0000;
const SPECIALIST_REPLICATOR: u64 = 0x0000_0800_0000_0000;
const SPECIALIST_RELAY: u64 = 0x0000_1000_0000_0000;

/// What the outbound sees of the joined network.
#[derive(Clone)]
pub(super) enum Status {
    Requesting,
    Ready(Arc<NetworkConfig>),
    Failed(String),
}

pub(super) struct Settings {
    pub(super) identity: Identity,
    pub(super) planet: World,
    pub(super) orbits: Vec<(u64, Address)>,
    pub(super) network: u64,
    pub(super) physical_mtu: usize,
    pub(super) low_bandwidth: bool,
    pub(super) encrypted_hello: bool,
    pub(super) state: PathBuf,
}

/// Where inbound IP packets go once a stack is attached.
pub(super) type Sink = Arc<Mutex<Option<Vec<IpPacketSender>>>>;

pub(super) enum Command {
    Packet(Vec<u8>),
    Refresh,
}

pub(super) struct Handle {
    pub(super) commands: mpsc::UnboundedSender<Command>,
    pub(super) status: watch::Receiver<(u64, Status)>,
    pub(super) link: Arc<Mutex<LinkView>>,
    pub(super) sink: Sink,
    task: JoinHandle<()>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Snapshot of the link for destination checks outside the engine task.
#[derive(Default)]
pub(super) struct LinkView {
    pub(super) link: Option<Link>,
}

/// Physical transport: shared UDP sockets, or one proxied association per remote.
pub(super) enum Transport {
    Shared(Arc<UdpSocket>),
    Proxied(mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>),
}

impl Transport {
    fn send(&self, endpoint: SocketAddr, data: Vec<u8>) {
        match self {
            Transport::Shared(socket) => {
                let target = crate::egress::dual_stack_target(socket, endpoint);
                let _ = socket.try_send_to(&data, target);
            }
            Transport::Proxied(sender) => {
                let _ = sender.send((endpoint, data));
            }
        }
    }
}

struct Path {
    endpoint: SocketAddr,
    last_receive: Instant,
}

struct Peer {
    identity: Identity,
    key: [u8; 48],
    aes: GmacSiv,
    protocol: u8,
    root: bool,
    paths: Vec<Path>,
    last_full_hello: Option<Instant>,
    last_nontrivial: Option<Instant>,
    credentials_sent: Option<Instant>,
    last_credentials_request: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PendingRequest {
    verb: u8,
    peer: Address,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Group {
    mac: u64,
    adi: u32,
}

struct PendingMulticast {
    frame_dest: u64,
    ether_type: u16,
    payload: Vec<u8>,
    sent: HashSet<Address>,
    gather_limit: u32,
    created: Instant,
}

struct Network {
    id: u64,
    config: Option<NetworkConfig>,
    status: Status,
    last_request: Option<Instant>,
    last_receive: Option<Instant>,
    last_update: u64,
    assemblies: HashMap<u64, Assembly>,
    members: HashMap<Address, Membership>,
    multicast: HashMap<Group, HashMap<Address, Instant>>,
    last_gather: HashMap<Group, Instant>,
    pending_multicast: HashMap<Group, Vec<PendingMulticast>>,
    announcements: HashMap<Address, Instant>,
}

struct Assembly {
    data: Vec<u8>,
    received: Vec<bool>,
    count: usize,
}

struct Fragments {
    head: Option<Vec<u8>>,
    pieces: Vec<Option<Vec<u8>>>,
    total: usize,
    created: Instant,
    remote: SocketAddr,
}

struct Engine {
    settings: Settings,
    transport: Transport,
    roots: Vec<world::Root>,
    peers: HashMap<Address, Peer>,
    pending: HashMap<u64, PendingRequest>,
    whois: HashMap<Address, Instant>,
    queued_incoming: HashMap<Address, Vec<(Instant, SocketAddr, Vec<u8>)>>,
    queued_outgoing: HashMap<Address, Vec<(Instant, Packet, bool)>>,
    fragments: HashMap<u64, Fragments>,
    network: Network,
    link: Link,
    link_view: Arc<Mutex<LinkView>>,
    sink: Sink,
    status: watch::Sender<(u64, Status)>,
    generation: u64,
    last_root_contact: Option<Instant>,
    effective_mtu: Box<dyn Fn(u32) -> u32 + Send>,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Starts the engine; inbound datagrams arrive on `datagrams`.
pub(super) fn start(
    settings: Settings,
    transport: Transport,
    mut datagrams: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
    effective_mtu: Box<dyn Fn(u32) -> u32 + Send>,
) -> Handle {
    let (commands, mut command_rx) = mpsc::unbounded_channel();
    let (status, status_rx) = watch::channel((0, Status::Requesting));
    let link_view = Arc::new(Mutex::new(LinkView::default()));
    let sink: Sink = Arc::default();
    let node = settings.identity.address.0;
    let network = settings.network;
    let mut engine = Engine {
        roots: settings.planet.roots.clone(),
        transport,
        peers: HashMap::new(),
        pending: HashMap::new(),
        whois: HashMap::new(),
        queued_incoming: HashMap::new(),
        queued_outgoing: HashMap::new(),
        fragments: HashMap::new(),
        network: Network {
            id: network,
            config: None,
            status: Status::Requesting,
            last_request: None,
            last_receive: None,
            last_update: 0,
            assemblies: HashMap::new(),
            members: HashMap::new(),
            multicast: HashMap::new(),
            last_gather: HashMap::new(),
            pending_multicast: HashMap::new(),
            announcements: HashMap::new(),
        },
        link: Link::new(network, node),
        link_view: link_view.clone(),
        sink: sink.clone(),
        status,
        generation: 0,
        last_root_contact: None,
        effective_mtu,
        settings,
    };
    let task = tokio::spawn(async move {
        engine.boot();
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                datagram = datagrams.recv() => match datagram {
                    Some((remote, data)) => engine.receive(remote, &data, Instant::now()),
                    None => break,
                },
                command = command_rx.recv() => match command {
                    Some(Command::Packet(packet)) => {
                        let frames = engine.link.write(packet, Instant::now());
                        engine.send_frames(frames);
                    }
                    Some(Command::Refresh) => engine.refresh(),
                    None => break,
                },
                _ = tick.tick() => engine.background(Instant::now()),
            }
        }
    });
    Handle {
        commands,
        status: status_rx,
        link: link_view,
        sink,
        task,
    }
}

impl Engine {
    fn me(&self) -> Address {
        self.settings.identity.address
    }

    fn boot(&mut self) {
        let now = Instant::now();
        for root in self.roots.clone() {
            self.add_peer(root.identity, true);
        }
        if let Some(cached) = self.load_cached() {
            self.install(cached, now);
        }
        self.request_config(now);
    }

    fn state_file(&self) -> PathBuf {
        self.settings
            .state
            .join("networks.d")
            .join(format!("{:016x}.conf", self.network.id))
    }

    fn load_cached(&self) -> Option<NetworkConfig> {
        let data = std::fs::read(self.state_file()).ok()?;
        let config = NetworkConfig::parse(&data)?;
        if config.network != self.network.id || config.issued_to != self.me() {
            return None;
        }
        if config.kind != netconf::TYPE_PUBLIC {
            let membership = config.membership.as_ref()?;
            if membership.network() != self.network.id || membership.issued_to() != self.me() {
                return None;
            }
        }
        Some(config)
    }

    fn add_peer(&mut self, identity: Identity, root: bool) -> bool {
        if identity.address == self.me() || self.peers.contains_key(&identity.address) {
            return true;
        }
        let Some(key) = self.settings.identity.agree(&identity) else {
            return false;
        };
        let address = identity.address;
        self.peers.insert(
            address,
            Peer {
                aes: GmacSiv::new(&key),
                identity,
                key,
                protocol: 0,
                root,
                paths: Vec::new(),
                last_full_hello: None,
                last_nontrivial: None,
                credentials_sent: None,
                last_credentials_request: None,
            },
        );
        self.whois.remove(&address);
        self.flush_queues(address);
        true
    }

    fn flush_queues(&mut self, address: Address) {
        let now = Instant::now();
        if let Some(packets) = self.queued_outgoing.remove(&address) {
            for (created, packet, encrypt) in packets {
                if now.duration_since(created) <= PENDING_EXPIRATION {
                    self.send(address, packet, encrypt);
                }
            }
        }
        if let Some(packets) = self.queued_incoming.remove(&address) {
            for (created, remote, data) in packets {
                if now.duration_since(created) <= PENDING_EXPIRATION {
                    self.process(remote, data, now, false);
                }
            }
        }
    }

    // ---- 发送 ----

    fn best_root(&self) -> Option<(Address, SocketAddr)> {
        let mut best: Option<(Address, SocketAddr, Instant)> = None;
        for root in &self.roots {
            let Some(peer) = self.peers.get(&root.identity.address) else {
                continue;
            };
            for path in &peer.paths {
                if best.is_none_or(|(_, _, t)| path.last_receive > t) {
                    best = Some((peer.identity.address, path.endpoint, path.last_receive));
                }
            }
        }
        if let Some((address, endpoint, _)) = best {
            return Some((address, endpoint));
        }
        self.roots
            .iter()
            .find_map(|r| r.endpoints.first().map(|e| (r.identity.address, *e)))
    }

    fn path_for(&self, address: Address, now: Instant) -> Option<SocketAddr> {
        let peer = self.peers.get(&address)?;
        let direct = peer
            .paths
            .iter()
            .filter(|p| now.duration_since(p.last_receive) < PATH_EXPIRATION)
            .max_by_key(|p| p.last_receive)
            .map(|p| p.endpoint);
        if direct.is_some() {
            return direct;
        }
        if peer.root {
            return self
                .roots
                .iter()
                .find(|r| r.identity.address == address)
                .and_then(|r| r.endpoints.first().copied());
        }
        self.best_root().map(|(_, endpoint)| endpoint)
    }

    fn send(&mut self, destination: Address, packet: Packet, encrypt: bool) {
        let now = Instant::now();
        let Some(endpoint) = self.path_for(destination, now) else {
            self.queued_outgoing
                .entry(destination)
                .or_default()
                .push((now, packet, encrypt));
            return;
        };
        self.send_via(destination, packet, encrypt, endpoint, false);
    }

    fn send_via(
        &mut self,
        destination: Address,
        mut packet: Packet,
        encrypt: bool,
        endpoint: SocketAddr,
        extended: bool,
    ) {
        let Some(peer) = self.peers.get(&destination) else {
            return;
        };
        let mtu = self.settings.physical_mtu;
        let wire = packet.0.len() + if extended { 32 } else { 0 };
        if wire > mtu {
            packet.0[packet::FLAGS] |= packet::FLAG_FRAGMENTED;
        } else {
            packet.0[packet::FLAGS] &= !packet::FLAG_FRAGMENTED;
        }
        let old = packet.id();
        if extended {
            packet.armor_extended(&peer.key, &peer.identity);
        } else if encrypt && peer.protocol >= 12 {
            packet.armor_aes(&peer.aes);
        } else {
            packet.armor(&peer.key, encrypt);
        }
        if packet.id() != old
            && let Some(request) = self.pending.remove(&old)
        {
            self.pending.insert(packet.id(), request);
        }
        if packet.0.len() > packet::MAX_SIZE {
            return;
        }
        for piece in packet.fragments(mtu) {
            self.transport.send(endpoint, piece);
        }
    }

    fn hello(&mut self, address: Address, endpoint: SocketAddr) {
        let Some(peer) = self.peers.get(&address) else {
            return;
        };
        let key = peer.key;
        let mut packet = Packet::new(address, self.me(), Verb::Hello);
        packet.push(&[PROTOCOL_VERSION, VERSION.0, VERSION.1]);
        packet.push_u16(VERSION.2);
        packet.push_u64(now_millis());
        let mut identity = Vec::new();
        self.settings.identity.append_binary(&mut identity);
        packet.push(&identity);
        let mut surface = Vec::new();
        append_inet(&mut surface, Some(endpoint));
        packet.push(&surface);
        packet.push_u64(self.settings.planet.id);
        packet.push_u64(self.settings.planet.timestamp);
        let crypted = packet.0.len();
        let mut moons: Vec<u64> = self.settings.orbits.iter().map(|(id, _)| *id).collect();
        moons.sort_unstable();
        packet.push_u16(moons.len() as u16);
        for id in moons {
            packet.push(&[world::MOON]);
            packet.push_u64(id);
            packet.push_u64(0);
        }
        let length = packet.0.len() - crypted;
        packet.crypt_field(&key, crypted, length);
        self.pending.insert(
            packet.id(),
            PendingRequest {
                verb: Verb::Hello as u8,
                peer: address,
            },
        );
        let extended = self.settings.encrypted_hello;
        self.send_via(address, packet, false, endpoint, extended);
    }

    fn whois(&mut self, address: Address, now: Instant) {
        if self.peers.contains_key(&address)
            || self
                .whois
                .get(&address)
                .is_some_and(|t| now.duration_since(*t) < WHOIS_RETRY)
        {
            return;
        }
        let Some((root, endpoint)) = self.best_root() else {
            return;
        };
        let mut packet = Packet::new(root, self.me(), Verb::Whois);
        packet.push(&address.bytes());
        self.pending.insert(
            packet.id(),
            PendingRequest {
                verb: Verb::Whois as u8,
                peer: root,
            },
        );
        self.whois.insert(address, now);
        self.send_via(root, packet, true, endpoint, false);
    }

    // ---- 接收 ----

    fn receive(&mut self, remote: SocketAddr, data: &[u8], now: Instant) {
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        match packet::classify(data) {
            Some(Wire::Head {
                fragmented: false,
                data,
            }) => self.process(remote, data.to_vec(), now, true),
            Some(Wire::Head {
                fragmented: true,
                data,
            }) => {
                let id = u64::from_be_bytes(data[..8].try_into().unwrap());
                let entry = self.fragments.entry(id).or_insert_with(|| Fragments {
                    head: None,
                    pieces: Vec::new(),
                    total: 0,
                    created: now,
                    remote,
                });
                entry.head = Some(data.to_vec());
                entry.remote = remote;
                self.finish_fragments(id, now);
            }
            Some(Wire::Fragment {
                id,
                destination,
                total,
                number,
                data,
            }) => {
                if destination != self.me() {
                    return;
                }
                let entry = self.fragments.entry(id).or_insert_with(|| Fragments {
                    head: None,
                    pieces: Vec::new(),
                    total,
                    created: now,
                    remote,
                });
                if entry.total == 0 {
                    entry.total = total;
                }
                if entry.total != total {
                    return;
                }
                entry.pieces.resize(total, None);
                entry.pieces[number] = Some(data.to_vec());
                self.finish_fragments(id, now);
            }
            None => {}
        }
    }

    fn finish_fragments(&mut self, id: u64, now: Instant) {
        let Some(entry) = self.fragments.get(&id) else {
            return;
        };
        if entry.head.is_none() || entry.total == 0 || entry.pieces.len() != entry.total {
            return;
        }
        if entry.pieces[1..].iter().any(Option::is_none) {
            return;
        }
        let entry = self.fragments.remove(&id).unwrap();
        let mut data = entry.head.unwrap();
        for piece in entry.pieces.into_iter().skip(1).flatten() {
            data.extend_from_slice(&piece);
        }
        if data.len() <= packet::MAX_SIZE {
            self.process(entry.remote, data, now, true);
        }
    }

    fn process(&mut self, remote: SocketAddr, data: Vec<u8>, now: Instant, queue: bool) {
        if data.len() < packet::MIN_SIZE {
            return;
        }
        let mut packet = Packet(data);
        if packet.destination() != self.me() || packet.source() == self.me() {
            return;
        }
        let raw_cipher = packet.cipher();
        let extended = packet.0[packet::FLAGS] & 0x80 != 0;
        if raw_cipher == packet::CIPHER_POLY1305_NONE
            && !extended
            && packet.verb() == Some(Verb::Hello)
        {
            self.handle_hello(remote, packet, now, false);
            return;
        }
        let source = packet.source();
        let Some(peer) = self.peers.get(&source) else {
            if queue {
                let original = packet.0.clone();
                self.queued_incoming
                    .entry(source)
                    .or_default()
                    .push((now, remote, original));
                self.whois(source, now);
            }
            return;
        };
        if !packet.dearmor(&peer.key, Some(&peer.aes), Some(&self.settings.identity)) {
            return;
        }
        if !packet.uncompress() {
            return;
        }
        let hops = packet.hops();
        let verb = packet.verb();
        let mut record = true;
        match verb {
            Some(Verb::Hello) => {
                self.handle_hello(remote, packet.clone(), now, true);
            }
            Some(Verb::Ok) => record = self.handle_ok(remote, &packet, now),
            Some(Verb::Error) => self.handle_error(&packet, now),
            Some(Verb::Whois) => self.handle_whois(remote, &packet, now),
            Some(Verb::Echo) => {
                let mut reply = Packet::new(source, self.me(), Verb::Ok);
                reply.push(&[Verb::Echo as u8]);
                reply.push_u64(packet.id());
                reply.push(packet.payload());
                self.send_via(source, reply, true, remote, false);
            }
            Some(Verb::Rendezvous) => self.handle_rendezvous(&packet, now),
            Some(Verb::Frame) => self.handle_frame(remote, &packet, now),
            Some(Verb::ExtFrame) => self.handle_ext_frame(remote, &packet, now),
            Some(Verb::NetworkCredentials) => self.handle_credentials(packet.payload()),
            Some(Verb::NetworkConfig) => self.handle_config_push(remote, &packet, now),
            Some(Verb::MulticastLike) => self.handle_multicast_like(&packet, now),
            Some(Verb::MulticastFrame) => self.handle_multicast_frame(&packet, now),
            Some(Verb::NetworkConfigRequest) => {
                let mut reply = Packet::new(source, self.me(), Verb::Error);
                reply.push(&[Verb::NetworkConfigRequest as u8]);
                reply.push_u64(packet.id());
                reply.push(&[0x05]);
                if packet.payload().len() >= 8 {
                    reply.push(&packet.payload()[..8]);
                }
                self.send_via(source, reply, true, remote, false);
            }
            Some(Verb::Ack | Verb::QosMeasurement | Verb::PathNegotiation) => record = false,
            _ => {}
        }
        if record && let Some(peer) = self.peers.get_mut(&source) {
            if hops == 0 && verb != Some(Verb::Ok) {
                learn_path(peer, remote, now);
            }
            if matches!(
                verb,
                Some(Verb::Frame | Verb::ExtFrame | Verb::NetworkConfig | Verb::MulticastFrame)
            ) {
                peer.last_nontrivial = Some(now);
            }
        }
    }

    fn handle_hello(
        &mut self,
        remote: SocketAddr,
        mut packet: Packet,
        now: Instant,
        authenticated: bool,
    ) {
        const IDENTITY: usize = packet::PAYLOAD + 13;
        if packet.0.len() < IDENTITY + 71 || packet.0[packet::PAYLOAD] < PROTOCOL_MIN {
            return;
        }
        let Ok((identity, used)) = Identity::parse_binary(&packet.0[IDENTITY..]) else {
            return;
        };
        if identity.address != packet.source() {
            return;
        }
        match self.peers.get(&identity.address) {
            Some(existing) if existing.identity != identity => {
                if authenticated {
                    return;
                }
                let Some(key) = self.settings.identity.agree(&identity) else {
                    return;
                };
                if !packet.dearmor(&key, None, None) {
                    return;
                }
                // 地址冲突：以对方身份加密回送错误码 0x04。
                let mut reply = Packet::new(identity.address, self.me(), Verb::Error);
                reply.push(&[Verb::Hello as u8]);
                reply.push_u64(packet.id());
                reply.push(&[0x04]);
                reply.armor(&key, true);
                for piece in reply.fragments(self.settings.physical_mtu) {
                    self.transport.send(remote, piece);
                }
                return;
            }
            Some(existing) => {
                if !authenticated && !packet.dearmor(&existing.key, None, None) {
                    return;
                }
            }
            None => {
                if authenticated {
                    return;
                }
                let Some(key) = self.settings.identity.agree(&identity) else {
                    return;
                };
                if !packet.dearmor(&key, None, None) || identity.validate().is_err() {
                    return;
                }
                let root = self
                    .roots
                    .iter()
                    .any(|r| r.identity.address == identity.address);
                self.add_peer(identity.clone(), root);
            }
        }
        let Some(peer) = self.peers.get_mut(&identity.address) else {
            return;
        };
        let payload = &packet.0;
        let protocol = payload[packet::PAYLOAD];
        let timestamp = u64::from_be_bytes(
            payload[packet::PAYLOAD + 5..packet::PAYLOAD + 13]
                .try_into()
                .unwrap(),
        );
        let _ = used;
        peer.protocol = protocol;
        if packet.hops() == 0 && !authenticated {
            learn_path(peer, remote, now);
        }
        let mut reply = Packet::new(identity.address, self.me(), Verb::Ok);
        reply.push(&[Verb::Hello as u8]);
        reply.push_u64(packet.id());
        reply.push_u64(timestamp);
        reply.push(&[PROTOCOL_VERSION, VERSION.0, VERSION.1]);
        reply.push_u16(VERSION.2);
        let mut surface = Vec::new();
        append_inet(&mut surface, Some(remote));
        reply.push(&surface);
        reply.push_u16(0);
        self.send_via(identity.address, reply, true, remote, false);
    }

    /// Returns whether the reply matched a request.
    fn handle_ok(&mut self, remote: SocketAddr, packet: &Packet, now: Instant) -> bool {
        let payload = packet.payload();
        if payload.len() < 9 {
            return false;
        }
        let verb = payload[0];
        let request_id = u64::from_be_bytes(payload[1..9].try_into().unwrap());
        let source = packet.source();
        let Some(request) = self.pending.get(&request_id).copied() else {
            return false;
        };
        if request.verb != verb || request.peer != source {
            return false;
        }
        match Verb::from_byte(verb) {
            Some(Verb::Hello) => {
                if payload.len() < 22 || payload[17] < PROTOCOL_MIN {
                    return false;
                }
                let protocol = payload[17];
                let mut position = 22;
                if position < payload.len()
                    && let Some((_, used)) = parse_inet(&payload[position..])
                {
                    position += used;
                }
                if payload.len() >= position + 2 {
                    let length =
                        u16::from_be_bytes([payload[position], payload[position + 1]]) as usize;
                    position += 2;
                    if let Some(worlds) = payload.get(position..position + length) {
                        self.accept_worlds(source, worlds);
                    }
                }
                if let Some(peer) = self.peers.get_mut(&source) {
                    peer.protocol = protocol;
                    if packet.hops() == 0 {
                        learn_path(peer, remote, now);
                    }
                }
                self.pending.remove(&request_id);
                if self.roots.iter().any(|r| r.identity.address == source) {
                    self.retry_after_root(now);
                }
            }
            Some(Verb::Whois) => {
                self.pending.remove(&request_id);
                if !self.peers.get(&source).is_some_and(|p| p.root) {
                    return true;
                }
                let mut position = 9;
                while position < payload.len() {
                    let Ok((identity, used)) = Identity::parse_binary(&payload[position..]) else {
                        break;
                    };
                    position += used;
                    if identity.validate().is_ok() {
                        let root = self
                            .roots
                            .iter()
                            .any(|r| r.identity.address == identity.address);
                        self.add_peer(identity, root);
                    }
                }
                if self.peers.contains_key(&controller_of(self.network.id))
                    && (matches!(self.network.status, Status::Requesting)
                        || self.network.last_request.is_none())
                {
                    self.send_config_request(now);
                }
            }
            Some(Verb::NetworkConfigRequest) => {
                let before = self.network.last_update;
                self.handle_config_chunk(packet, 9, now);
                if self.network.last_update != before {
                    self.pending.remove(&request_id);
                }
            }
            Some(Verb::MulticastGather) => {
                self.pending.remove(&request_id);
                if payload.len() >= 33
                    && u64::from_be_bytes(payload[9..17].try_into().unwrap()) == self.network.id
                {
                    let group = Group {
                        mac: link::mac_from(&payload[17..23]),
                        adi: u32::from_be_bytes(payload[23..27].try_into().unwrap()),
                    };
                    self.add_gather_results(group, &payload[27..], now);
                }
            }
            Some(Verb::MulticastFrame) => {
                self.pending.remove(&request_id);
                if payload.len() >= 28
                    && u64::from_be_bytes(payload[9..17].try_into().unwrap()) == self.network.id
                {
                    let group = Group {
                        mac: link::mac_from(&payload[17..23]),
                        adi: u32::from_be_bytes(payload[23..27].try_into().unwrap()),
                    };
                    let flags = payload[27];
                    let mut position = 28;
                    if flags & 0x01 != 0 {
                        let Some((membership, used)) = Membership::parse(&payload[position..])
                        else {
                            return true;
                        };
                        position += used;
                        self.add_membership(membership);
                    }
                    if flags & 0x02 != 0 {
                        self.add_gather_results(group, &payload[position..], now);
                    }
                }
            }
            _ => {
                self.pending.remove(&request_id);
            }
        }
        true
    }

    fn accept_worlds(&mut self, source: Address, mut worlds: &[u8]) {
        if !self.roots.iter().any(|r| r.identity.address == source) {
            return;
        }
        while !worlds.is_empty() {
            let Ok((update, used)) = world::parse(worlds) else {
                return;
            };
            worlds = &worlds[used..];
            if update.kind == world::PLANET && self.settings.planet.replaced_by(&update) {
                let _ = std::fs::create_dir_all(&self.settings.state);
                let _ = write_private(
                    &self.settings.state.join("planet"),
                    &update.serialize(false),
                );
                self.roots = update.roots.clone();
                for root in update.roots.clone() {
                    self.add_peer(root.identity, true);
                }
                self.settings.planet = update;
            }
        }
    }

    fn retry_after_root(&mut self, now: Instant) {
        let addresses: Vec<Address> = self.queued_outgoing.keys().copied().collect();
        for address in addresses {
            if self.path_for(address, now).is_some() {
                self.flush_queues(address);
            }
        }
        if self.network.last_request.is_none() || matches!(self.network.status, Status::Requesting)
        {
            self.request_config(now);
        }
    }

    fn handle_error(&mut self, packet: &Packet, now: Instant) {
        let payload = packet.payload();
        if payload.len() < 10 {
            return;
        }
        let in_reply_to = payload[0];
        let code = payload[9];
        let source = packet.source();
        let network = payload
            .get(10..18)
            .map(|n| u64::from_be_bytes(n.try_into().unwrap()));
        if code == 0x04 && self.peers.get(&source).is_some_and(|p| p.root) {
            self.fail(format!(
                "configured ZeroTier identity {}: ZeroTier identity collision",
                self.me()
            ));
            return;
        }
        if network != Some(self.network.id) {
            return;
        }
        match code {
            0x06 => {
                let rate_limited = self.peers.get(&source).is_some_and(|p| {
                    p.last_credentials_request
                        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
                });
                if !rate_limited && let Some(peer) = self.peers.get_mut(&source) {
                    peer.last_credentials_request = Some(now);
                    peer.credentials_sent = None;
                    self.send_credentials(source, now);
                }
            }
            0x07 if source == controller_of(self.network.id) => {
                self.fail("ZeroTier network access denied".into());
            }
            0x03 | 0x05
                if source == controller_of(self.network.id)
                    && in_reply_to == Verb::NetworkConfigRequest as u8 =>
            {
                self.fail(if is_adhoc(self.network.id) {
                    "unsupported ZeroTier ad-hoc network ID".into()
                } else {
                    "ZeroTier network not found or controller unsupported".into()
                });
            }
            0x09 if source == controller_of(self.network.id) => {
                self.fail("ZeroTier network authentication required".into());
            }
            _ => {}
        }
    }

    fn fail(&mut self, reason: String) {
        self.network.status = Status::Failed(reason);
        self.publish();
    }

    fn publish(&mut self) {
        self.generation += 1;
        let _ = self
            .status
            .send((self.generation, self.network.status.clone()));
    }

    fn handle_whois(&mut self, remote: SocketAddr, packet: &Packet, now: Instant) {
        let source = packet.source();
        let mut reply = Packet::new(source, self.me(), Verb::Ok);
        reply.push(&[Verb::Whois as u8]);
        reply.push_u64(packet.id());
        let mut count = 0;
        for chunk in packet.payload().chunks_exact(5) {
            let address = Address::from_bytes(chunk);
            let mut identity = Vec::new();
            if address == self.me() {
                self.settings.identity.append_binary(&mut identity);
            } else if let Some(peer) = self.peers.get(&address) {
                peer.identity.append_binary(&mut identity);
            } else {
                self.whois(address, now);
                continue;
            }
            reply.push(&identity);
            count += 1;
        }
        if count > 0 {
            self.send_via(source, reply, true, remote, false);
        }
    }

    fn handle_rendezvous(&mut self, packet: &Packet, now: Instant) {
        let payload = packet.payload();
        if !self.peers.get(&packet.source()).is_some_and(|p| p.root) || payload.len() < 9 {
            return;
        }
        let address = Address::from_bytes(&payload[1..6]);
        let port = u16::from_be_bytes([payload[6], payload[7]]);
        let length = payload[8] as usize;
        if port == 0 || !(length == 4 || length == 16) || payload.len() < 9 + length {
            return;
        }
        let ip: std::net::IpAddr = if length == 4 {
            <[u8; 4]>::try_from(&payload[9..13]).unwrap().into()
        } else {
            <[u8; 16]>::try_from(&payload[9..25]).unwrap().into()
        };
        if !self.peers.contains_key(&address) {
            self.whois(address, now);
            return;
        }
        let endpoint = SocketAddr::new(ip.to_canonical(), port);
        let mut junk = [0u8; 4];
        rand::fill(&mut junk);
        self.transport.send(endpoint, junk.to_vec());
        self.hello(address, endpoint);
    }

    // ---- 网络配置 ----

    fn request_config(&mut self, now: Instant) {
        if is_adhoc(self.network.id) {
            self.configure_adhoc(now);
            return;
        }
        let controller = controller_of(self.network.id);
        if controller == self.me() {
            self.fail("ZeroTier network not found or controller unsupported".into());
            return;
        }
        if !self.peers.contains_key(&controller) {
            self.network.last_request = Some(now);
            self.whois(controller, now);
            return;
        }
        self.send_config_request(now);
    }

    fn send_config_request(&mut self, now: Instant) {
        let controller = controller_of(self.network.id);
        let mut metadata = Vec::new();
        for (key, value) in [
            ("v", netconf::VERSION),
            ("vend", 1),
            ("pv", PROTOCOL_VERSION as u64),
            ("majv", VERSION.0 as u64),
            ("minv", VERSION.1 as u64),
            ("revv", VERSION.2 as u64),
            ("mr", 1024),
            ("mc", 128),
            ("mcr", 64),
            ("mt", 128),
            ("f", 0),
            ("revr", 1),
        ] {
            netconf::append_uint(&mut metadata, key, value);
        }
        netconf::append_entry(&mut metadata, "o", target_name().as_bytes());
        let mut packet = Packet::new(controller, self.me(), Verb::NetworkConfigRequest);
        packet.push_u64(self.network.id);
        packet.push_u16(metadata.len() as u16);
        packet.push(&metadata);
        match &self.network.config {
            Some(config) => {
                packet.push_u64(config.revision);
                packet.push_u64(config.timestamp);
            }
            None => packet.push(&[0u8; 16]),
        }
        self.pending.insert(
            packet.id(),
            PendingRequest {
                verb: Verb::NetworkConfigRequest as u8,
                peer: controller,
            },
        );
        self.network.last_request = Some(now);
        self.send(controller, packet, true);
    }

    fn configure_adhoc(&mut self, now: Instant) {
        let id = self.network.id;
        let me = self.me().0;
        let mut config = NetworkConfig {
            network: id,
            timestamp: now_millis(),
            revision: 1,
            issued_to: self.me(),
            flags: 0x04,
            kind: netconf::TYPE_PUBLIC,
            mtu: netconf::DEFAULT_MTU,
            ..NetworkConfig::default()
        };
        let six_plane = |network: u64| {
            let mut raw = [0u8; 16];
            raw[0] = 0xfc;
            raw[1..5].copy_from_slice(&((network ^ (network >> 32)) as u32).to_be_bytes());
            raw[5..10].copy_from_slice(&Address(me).bytes());
            raw[15] = 1;
            ipnet::IpNet::new(std::net::Ipv6Addr::from(raw).into(), 40).unwrap()
        };
        if id & 0xff_ffff == 0 {
            let start = (id >> 40) as u16;
            let end = (id >> 24) as u16;
            if end < start {
                self.fail("unsupported ZeroTier ad-hoc network ID".into());
                return;
            }
            config.name = format!("adhoc-{start:04x}-{end:04x}");
            config.assigned = vec![six_plane(id)];
        } else if id & 0xff == 0x01 {
            let ipv4 = std::net::Ipv4Addr::new(
                (id >> 48) as u8,
                (me >> 16) as u8,
                (me >> 8) as u8,
                me as u8,
            );
            config.name = format!("adhoc-{}.0.0.0", (id >> 48) as u8);
            config.multicast_limit = 1024;
            config.assigned = vec![six_plane(id), ipnet::IpNet::new(ipv4.into(), 8).unwrap()];
            let hub = Address::new(id >> 8);
            if !hub.reserved() {
                config.specialists = vec![hub.0];
                self.whois(hub, now);
            }
        } else {
            self.fail("unsupported ZeroTier ad-hoc network ID".into());
            return;
        }
        self.network.last_request = Some(now);
        self.install(config, now);
    }

    fn handle_config_push(&mut self, _remote: SocketAddr, packet: &Packet, now: Instant) {
        self.handle_config_chunk(packet, 0, now);
    }

    fn handle_config_chunk(&mut self, packet: &Packet, offset: usize, now: Instant) {
        let payload = packet.payload();
        if payload.len() < offset + 10 {
            return;
        }
        let start = offset;
        let network = u64::from_be_bytes(payload[offset..offset + 8].try_into().unwrap());
        let length = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
        let mut position = offset + 10;
        let Some(chunk) = payload.get(position..position + length) else {
            return;
        };
        position += length;
        if network != self.network.id {
            return;
        }
        let (update, total, index);
        if position == payload.len() {
            if packet.source() != controller_of(network) {
                return;
            }
            update = packet.id();
            total = length;
            index = 0;
        } else {
            if payload.len() - position < 17 + 3 + 96 {
                return;
            }
            position += 1;
            update = u64::from_be_bytes(payload[position..position + 8].try_into().unwrap());
            total = u32::from_be_bytes(payload[position + 8..position + 12].try_into().unwrap())
                as usize;
            index = u32::from_be_bytes(payload[position + 12..position + 16].try_into().unwrap())
                as usize;
            position += 16;
            if update == 0 || total == 0 || total > netconf::MAX_SIZE || index + length > total {
                return;
            }
            if payload[position] != 1
                || u16::from_be_bytes([payload[position + 1], payload[position + 2]]) != 96
                || payload.len() - position < 99
            {
                return;
            }
            let signature = &payload[position + 3..position + 99];
            let Some(controller) = self.peers.get(&controller_of(network)) else {
                return;
            };
            if !controller
                .identity
                .verify(&payload[start..position], signature)
            {
                return;
            }
        }
        if update == self.network.last_update {
            return;
        }
        if self.network.assemblies.len() >= 3 && !self.network.assemblies.contains_key(&update) {
            self.network.assemblies.clear();
        }
        let assembly = self
            .network
            .assemblies
            .entry(update)
            .or_insert_with(|| Assembly {
                data: vec![0; total],
                received: vec![false; total],
                count: 0,
            });
        if assembly.data.len() != total {
            return;
        }
        for (i, byte) in chunk.iter().enumerate() {
            let at = index + i;
            if assembly.received[at] && assembly.data[at] != *byte {
                return;
            }
            assembly.data[at] = *byte;
            if !assembly.received[at] {
                assembly.received[at] = true;
                assembly.count += 1;
            }
        }
        if assembly.count != total {
            return;
        }
        let assembly = self.network.assemblies.remove(&update).unwrap();
        let Some(config) = NetworkConfig::parse(&assembly.data) else {
            return;
        };
        if config.network != network || config.issued_to != self.me() {
            return;
        }
        if config.kind != netconf::TYPE_PUBLIC {
            let valid = self.peers.get(&controller_of(network)).is_some_and(|c| {
                config.membership.as_ref().is_some_and(|m| {
                    m.issued_to() == self.settings.identity.address
                        && m.network() == network
                        && m.verify(&c.identity)
                })
            });
            if !valid {
                return;
            }
        }
        self.network.last_update = update;
        self.network.last_receive = Some(now);
        if matches!(self.network.status, Status::Ready(_))
            && self
                .network
                .config
                .as_ref()
                .is_some_and(|c| c.same(&config))
        {
            return;
        }
        let _ = std::fs::create_dir_all(self.settings.state.join("networks.d"));
        let _ = write_private(&self.state_file(), &config.raw);
        self.install(config, now);
    }

    fn install(&mut self, config: NetworkConfig, now: Instant) {
        if config.assigned.is_empty() {
            self.network.config = Some(config.clone());
            self.fail("ZeroTier controller assigned no managed addresses".into());
            return;
        }
        let mtu = (self.effective_mtu)(config.mtu);
        self.link.apply(&config, mtu);
        let mut view = Link::new(self.network.id, self.link.node());
        view.apply(&config, mtu);
        self.link_view.lock().unwrap().link = Some(view);
        for peer in self.peers.values_mut() {
            peer.credentials_sent = None;
        }
        self.network.announcements.clear();
        self.network.config = Some(config.clone());
        self.network.status = Status::Ready(Arc::new(config));
        self.publish();
        self.announce(now);
    }

    fn refresh(&mut self) {
        let now = Instant::now();
        if matches!(self.network.status, Status::Failed(_)) {
            self.network.status = Status::Requesting;
            self.publish();
        }
        self.request_config(now);
    }

    // ---- 凭据与成员 ----

    fn add_membership(&mut self, membership: Membership) -> bool {
        let Some(controller) = self.peers.get(&controller_of(self.network.id)) else {
            return false;
        };
        let target = membership.issued_to();
        if membership.network() != self.network.id
            || target.0 == 0
            || !membership.verify(&controller.identity)
        {
            return false;
        }
        let timestamp = |m: &Membership| {
            m.qualifiers
                .iter()
                .find(|q| q.id == 0)
                .map_or(0, |q| q.value)
        };
        if self
            .network
            .members
            .get(&target)
            .is_some_and(|existing| timestamp(&membership) < timestamp(existing))
        {
            return false;
        }
        self.network.members.insert(target, membership);
        true
    }

    fn allows(&self, address: Address) -> bool {
        let Some(config) = &self.network.config else {
            return false;
        };
        if config.kind == netconf::TYPE_PUBLIC {
            return true;
        }
        let (Some(theirs), Some(ours), Some(peer)) = (
            self.network.members.get(&address),
            config.membership.as_ref(),
            self.peers.get(&address),
        ) else {
            return false;
        };
        ours.agrees_with(theirs, &peer.identity)
    }

    fn handle_credentials(&mut self, payload: &[u8]) {
        let mut position = 0;
        while position < payload.len() && payload[position] != 0 {
            let Some((membership, used)) = Membership::parse(&payload[position..]) else {
                return;
            };
            position += used;
            if membership.network() == self.network.id {
                self.add_membership(membership);
            }
        }
    }

    fn send_credentials(&mut self, address: Address, now: Instant) -> bool {
        let Some(config) = &self.network.config else {
            return false;
        };
        if config.kind == netconf::TYPE_PUBLIC {
            return true;
        }
        let Some(membership) = config.membership.clone() else {
            return false;
        };
        let Some(peer) = self.peers.get_mut(&address) else {
            return false;
        };
        if peer
            .credentials_sent
            .is_some_and(|t| now.duration_since(t) < MULTICAST_LIKE_PERIOD)
        {
            return true;
        }
        peer.credentials_sent = Some(now);
        let mut packet = Packet::new(address, self.me(), Verb::NetworkCredentials);
        packet.push(&membership.raw);
        // COM 列表结束，随后依次为能力、标签、吊销与所有权证书的数量。
        packet.push(&[0, 0, 0, 0, 0, 0, 0, 0, 0]);
        self.send(address, packet, true);
        true
    }

    // ---- 帧 ----

    fn send_frames(&mut self, frames: Vec<Frame>) {
        for frame in frames {
            self.send_frame(frame, Instant::now());
        }
    }

    fn send_frame(&mut self, frame: Frame, now: Instant) {
        let Some(config) = self.network.config.clone() else {
            return;
        };
        if !matches!(self.network.status, Status::Ready(_))
            || frame.payload.is_empty()
            || frame.payload.len() > config.mtu as usize
        {
            return;
        }
        let network = self.network.id;
        let local = link::mac_for(self.me().0, network);
        if frame.destination == local {
            self.deliver(frame, now);
            return;
        }
        if link::is_multicast(frame.destination) {
            self.send_multicast(frame, &config, now);
            return;
        }
        if (frame.destination >> 40) as u8 != link::first_octet(network) {
            // 非本网段 MAC 只能经由主动网桥转发。
            let bridges: Vec<Address> = specialists(&config, SPECIALIST_BRIDGE)
                .into_iter()
                .filter(|a| *a != self.me())
                .collect();
            for bridge in bridges {
                self.send_ext_frame(bridge, &frame, now);
            }
            return;
        }
        let destination = Address::new(link::address_for(frame.destination, network));
        if !self.peers.contains_key(&destination) {
            self.whois(destination, now);
        }
        if !self.send_credentials(destination, now) && self.peers.contains_key(&destination) {
            return;
        }
        let mut packet = Packet::new(destination, self.me(), Verb::Frame);
        packet.push_u64(network);
        packet.push_u16(frame.ether_type);
        packet.push(&frame.payload);
        if self.peers.contains_key(&destination) {
            self.send(destination, packet, true);
        } else {
            self.queued_outgoing
                .entry(destination)
                .or_default()
                .push((now, packet, true));
        }
    }

    fn send_ext_frame(&mut self, destination: Address, frame: &Frame, now: Instant) {
        if !self.peers.contains_key(&destination) {
            self.whois(destination, now);
        } else if !self.send_credentials(destination, now) {
            return;
        }
        let mut packet = Packet::new(destination, self.me(), Verb::ExtFrame);
        packet.push_u64(self.network.id);
        packet.push(&[0]);
        packet.push(&frame.destination.to_be_bytes()[2..]);
        packet.push(&frame.source.to_be_bytes()[2..]);
        packet.push_u16(frame.ether_type);
        packet.push(&frame.payload);
        self.send(destination, packet, true);
    }

    fn deliver(&mut self, frame: Frame, now: Instant) {
        let (packet, replies) = self.link.handle(frame, now);
        if let Some(packet) = packet
            && let Some(inputs) = self.sink.lock().unwrap().as_ref()
        {
            deliver(inputs, packet);
        }
        self.send_frames(replies);
    }

    fn handle_frame(&mut self, remote: SocketAddr, packet: &Packet, now: Instant) {
        let payload = packet.payload();
        if payload.len() < 8
            || u64::from_be_bytes(payload[..8].try_into().unwrap()) != self.network.id
        {
            return;
        }
        let source = packet.source();
        if !self.allows(source) {
            self.need_credentials(source, remote, packet);
            return;
        }
        if payload.len() <= 10 {
            return;
        }
        let network = self.network.id;
        let frame = Frame {
            destination: link::mac_for(self.me().0, network),
            source: link::mac_for(source.0, network),
            ether_type: u16::from_be_bytes([payload[8], payload[9]]),
            payload: payload[10..].to_vec(),
        };
        self.deliver(frame, now);
    }

    fn need_credentials(&mut self, source: Address, remote: SocketAddr, request: &Packet) {
        let mut packet = Packet::new(source, self.me(), Verb::Error);
        packet.push(&[request.0[packet::VERB] & 0x1f]);
        packet.push_u64(request.id());
        packet.push(&[0x06]);
        packet.push_u64(self.network.id);
        self.send_via(source, packet, true, remote, false);
    }

    fn handle_ext_frame(&mut self, remote: SocketAddr, packet: &Packet, now: Instant) {
        let payload = packet.payload();
        if payload.len() < 9
            || u64::from_be_bytes(payload[..8].try_into().unwrap()) != self.network.id
        {
            return;
        }
        let source = packet.source();
        let flags = payload[8];
        let mut position = 9;
        if flags & 0x01 != 0 {
            let Some((membership, used)) = Membership::parse(&payload[position..]) else {
                return;
            };
            position += used;
            self.add_membership(membership);
        }
        if !self.allows(source) {
            self.need_credentials(source, remote, packet);
            return;
        }
        if payload.len() - position < 14 {
            return;
        }
        let network = self.network.id;
        let ack = |engine: &mut Self| {
            if flags & 0x10 != 0 {
                let mut reply = Packet::new(source, engine.me(), Verb::Ok);
                reply.push(&[Verb::ExtFrame as u8]);
                reply.push_u64(packet.id());
                reply.push_u64(network);
                engine.send_via(source, reply, true, remote, false);
            }
        };
        if payload.len() - position == 14 {
            ack(self);
            return;
        }
        let destination = link::mac_from(&payload[position..position + 6]);
        let source_mac = link::mac_from(&payload[position + 6..position + 12]);
        let local = link::mac_for(self.me().0, network);
        if source_mac == 0 || link::is_multicast(source_mac) || source_mac == local {
            return;
        }
        let config = self.network.config.clone().unwrap_or_default();
        let bridge = |a: Address| specialists(&config, SPECIALIST_BRIDGE).contains(&a);
        if source_mac != link::mac_for(source.0, network) && !bridge(source) {
            return;
        }
        if destination != local && !link::is_multicast(destination) && !bridge(self.me()) {
            return;
        }
        if link::is_multicast(destination) && config.multicast_limit == 0 {
            return;
        }
        let frame = Frame {
            destination,
            source: source_mac,
            ether_type: u16::from_be_bytes([payload[position + 12], payload[position + 13]]),
            payload: payload[position + 14..].to_vec(),
        };
        self.deliver(frame, now);
        ack(self);
    }

    // ---- 组播 ----

    fn subscribed(&self) -> Vec<Group> {
        let Some(config) = &self.network.config else {
            return Vec::new();
        };
        let mut groups = Vec::new();
        let mut push = |group: Group| {
            if !groups.contains(&group) {
                groups.push(group);
            }
        };
        if config.flags & netconf::FLAG_ENABLE_BROADCAST != 0 {
            push(Group {
                mac: link::BROADCAST,
                adi: 0,
            });
        }
        for net in &config.assigned {
            match net.addr() {
                std::net::IpAddr::V4(v4) => push(Group {
                    mac: link::BROADCAST,
                    adi: u32::from(v4),
                }),
                std::net::IpAddr::V6(v6) => {
                    let o = v6.octets();
                    push(Group {
                        mac: 0x3333_ff00_0000
                            | (o[13] as u64) << 16
                            | (o[14] as u64) << 8
                            | o[15] as u64,
                        adi: 0,
                    });
                }
            }
        }
        for net in &config.assigned {
            let mac = if net.addr().is_ipv4() {
                0x0100_5e00_0001
            } else {
                0x3333_0000_0001
            };
            push(Group { mac, adi: 0 });
        }
        groups
    }

    fn announce(&mut self, now: Instant) {
        let Some(config) = self.network.config.clone() else {
            return;
        };
        let groups = self.subscribed();
        let mut targets = vec![controller_of(self.network.id)];
        targets.extend(self.roots.iter().map(|r| r.identity.address));
        targets.extend(specialists(
            &config,
            SPECIALIST_RELAY | SPECIALIST_REPLICATOR,
        ));
        if !groups.is_empty() {
            targets.extend(
                self.network
                    .members
                    .keys()
                    .copied()
                    .filter(|a| self.allows(*a)),
            );
        }
        let mut seen = HashSet::new();
        for address in targets {
            if address == self.me() || !seen.insert(address) {
                continue;
            }
            if !self.peers.contains_key(&address) {
                self.whois(address, now);
                continue;
            }
            if self
                .network
                .announcements
                .get(&address)
                .is_some_and(|t| now.duration_since(*t) < MULTICAST_LIKE_PERIOD)
            {
                continue;
            }
            if !self.send_credentials(address, now) {
                continue;
            }
            self.network.announcements.insert(address, now);
            if groups.is_empty() {
                continue;
            }
            let mut packet = Packet::new(address, self.me(), Verb::MulticastLike);
            for group in &groups {
                packet.push_u64(self.network.id);
                packet.push(&group.mac.to_be_bytes()[2..]);
                packet.push_u32(group.adi);
            }
            self.send(address, packet, true);
        }
    }

    fn handle_multicast_like(&mut self, packet: &Packet, now: Instant) {
        let source = packet.source();
        for chunk in packet.payload().chunks_exact(18) {
            if u64::from_be_bytes(chunk[..8].try_into().unwrap()) != self.network.id {
                continue;
            }
            let group = Group {
                mac: link::mac_from(&chunk[8..14]),
                adi: u32::from_be_bytes(chunk[14..18].try_into().unwrap()),
            };
            let members = self.network.multicast.entry(group).or_default();
            if members.contains_key(&source) || members.len() < MAX_MULTICAST_MEMBERS {
                members.insert(source, now);
            }
            self.flush_multicast(group, now);
        }
    }

    fn handle_multicast_frame(&mut self, packet: &Packet, now: Instant) {
        let payload = packet.payload();
        if payload.len() < 9
            || u64::from_be_bytes(payload[..8].try_into().unwrap()) != self.network.id
        {
            return;
        }
        let source = packet.source();
        let flags = payload[8];
        let mut position = 9;
        if flags & 0x01 != 0 {
            let Some((membership, used)) = Membership::parse(&payload[position..]) else {
                return;
            };
            position += used;
            self.add_membership(membership);
        }
        if !self.allows(source) {
            return;
        }
        if flags & 0x02 != 0 {
            position += 4;
        }
        let network = self.network.id;
        let mut source_mac = link::mac_for(source.0, network);
        if flags & 0x04 != 0 {
            let Some(mac) = payload.get(position..position + 6) else {
                return;
            };
            source_mac = link::mac_from(mac);
            position += 6;
        }
        let Some(header) = payload.get(position..position + 12) else {
            return;
        };
        let group = Group {
            mac: link::mac_from(&header[..6]),
            adi: u32::from_be_bytes(header[6..10].try_into().unwrap()),
        };
        let ether_type = u16::from_be_bytes([header[10], header[11]]);
        let body = payload[position + 12..].to_vec();
        let config = self.network.config.clone().unwrap_or_default();
        if config.multicast_limit == 0 || source_mac == link::mac_for(self.me().0, network) {
            return;
        }
        if source_mac != link::mac_for(source.0, network)
            && !specialists(&config, SPECIALIST_BRIDGE).contains(&source)
        {
            return;
        }
        if !self.subscribed().contains(&group) {
            return;
        }
        self.deliver(
            Frame {
                destination: group.mac,
                source: source_mac,
                ether_type,
                payload: body,
            },
            now,
        );
    }

    fn send_multicast(&mut self, frame: Frame, config: &NetworkConfig, now: Instant) {
        let mut group = Group {
            mac: frame.destination,
            adi: 0,
        };
        let p = &frame.payload;
        if frame.destination == link::BROADCAST
            && frame.ether_type == ETHER_ARP
            && p.len() >= 28
            && p[2..4] == [0x08, 0]
            && p[4] == 6
            && p[5] == 4
            && p[7] == 1
        {
            group.adi = u32::from_be_bytes(p[24..28].try_into().unwrap());
        }
        if group.mac == link::BROADCAST
            && group.adi == 0
            && config.flags & netconf::FLAG_ENABLE_BROADCAST == 0
        {
            return;
        }
        if config.multicast_limit == 0 {
            return;
        }
        let limit = config.multicast_limit.min(MAX_MULTICAST_MEMBERS as u32) as usize;
        let members: Vec<Address> = self
            .network
            .multicast
            .get(&group)
            .map(|m| {
                m.iter()
                    .filter(|(a, t)| {
                        **a != self.me() && now.duration_since(**t) < MULTICAST_MEMBER_EXPIRATION
                    })
                    .map(|(a, _)| *a)
                    .collect()
            })
            .unwrap_or_default();
        let gather_limit = (limit.saturating_sub(members.len()) + 1) as u32;
        let mut sent = HashSet::new();
        let mut targets = specialists(config, SPECIALIST_BRIDGE);
        targets.extend(members);
        for address in targets {
            if sent.len() >= limit || address == self.me() || sent.contains(&address) {
                continue;
            }
            if !self.peers.contains_key(&address) {
                self.whois(address, now);
                continue;
            }
            self.multicast_to(address, group, &frame, gather_limit);
            sent.insert(address);
        }
        if sent.len() < limit {
            let pending = self.network.pending_multicast.entry(group).or_default();
            if pending.len() < 32 {
                pending.push(PendingMulticast {
                    frame_dest: frame.destination,
                    ether_type: frame.ether_type,
                    payload: frame.payload.clone(),
                    sent,
                    gather_limit,
                    created: now,
                });
            }
        }
        self.gather(group, gather_limit, now);
    }

    fn multicast_to(&mut self, address: Address, group: Group, frame: &Frame, gather_limit: u32) {
        if !self.send_credentials(address, Instant::now()) {
            return;
        }
        let mut packet = Packet::new(address, self.me(), Verb::MulticastFrame);
        packet.push_u64(self.network.id);
        let local = link::mac_for(self.me().0, self.network.id);
        let mut flags = 0u8;
        if gather_limit > 0 {
            flags |= 0x02;
        }
        if frame.source != local {
            flags |= 0x04;
        }
        packet.push(&[flags]);
        if gather_limit > 0 {
            packet.push_u32(gather_limit);
        }
        if flags & 0x04 != 0 {
            packet.push(&frame.source.to_be_bytes()[2..]);
        }
        packet.push(&group.mac.to_be_bytes()[2..]);
        packet.push_u32(group.adi);
        packet.push_u16(frame.ether_type);
        packet.push(&frame.payload);
        if gather_limit > 0 {
            self.pending.insert(
                packet.id(),
                PendingRequest {
                    verb: Verb::MulticastFrame as u8,
                    peer: address,
                },
            );
        }
        self.send(address, packet, true);
    }

    fn gather(&mut self, group: Group, limit: u32, now: Instant) {
        let period = if self.settings.low_bandwidth {
            MULTICAST_GATHER_PERIOD * 3
        } else {
            MULTICAST_GATHER_PERIOD
        };
        if self
            .network
            .multicast
            .get(&group)
            .is_some_and(|m| !m.is_empty())
            && self
                .network
                .last_gather
                .get(&group)
                .is_some_and(|t| now.duration_since(*t) < period)
        {
            return;
        }
        self.network.last_gather.insert(group, now);
        let config = self.network.config.clone().unwrap_or_default();
        let hub = Address::new(self.network.id >> 8);
        let mut targets = vec![if is_adhoc(self.network.id)
            && self.network.id & 0xff == 0x01
            && !hub.reserved()
        {
            hub
        } else {
            controller_of(self.network.id)
        }];
        if let Some((root, _)) = self.best_root() {
            targets.push(root);
        }
        targets.extend(
            specialists(&config, SPECIALIST_RELAY | SPECIALIST_REPLICATOR)
                .into_iter()
                .take(14),
        );
        let mut seen = HashSet::new();
        for address in targets {
            if address == self.me() || !seen.insert(address) {
                continue;
            }
            let mut packet = Packet::new(address, self.me(), Verb::MulticastGather);
            packet.push_u64(self.network.id);
            let membership = config.membership.as_ref();
            packet.push(&[membership.is_some() as u8]);
            packet.push(&group.mac.to_be_bytes()[2..]);
            packet.push_u32(group.adi);
            packet.push_u32(limit);
            if let Some(membership) = membership {
                packet.push(&membership.raw);
            }
            self.pending.insert(
                packet.id(),
                PendingRequest {
                    verb: Verb::MulticastGather as u8,
                    peer: address,
                },
            );
            if self.peers.contains_key(&address) {
                self.send(address, packet, true);
            } else {
                self.queued_outgoing
                    .entry(address)
                    .or_default()
                    .push((now, packet, true));
                self.whois(address, now);
            }
        }
    }

    fn add_gather_results(&mut self, group: Group, results: &[u8], now: Instant) {
        if results.len() < 6 {
            return;
        }
        let count = u16::from_be_bytes([results[4], results[5]]) as usize;
        if results.len() - 6 < count * 5 {
            return;
        }
        let mut unknown = Vec::new();
        {
            let me = self.me();
            let members = self.network.multicast.entry(group).or_default();
            for chunk in results[6..6 + count * 5].chunks_exact(5) {
                let address = Address::from_bytes(chunk);
                if address == me {
                    continue;
                }
                if members.contains_key(&address) || members.len() < MAX_MULTICAST_MEMBERS {
                    members.insert(address, now);
                }
                unknown.push(address);
            }
        }
        for address in unknown {
            if !self.peers.contains_key(&address) {
                self.whois(address, now);
            }
        }
        self.flush_multicast(group, now);
    }

    fn flush_multicast(&mut self, group: Group, now: Instant) {
        let Some(pending) = self.network.pending_multicast.remove(&group) else {
            return;
        };
        let limit = self.network.config.as_ref().map_or(0, |c| {
            c.multicast_limit.min(MAX_MULTICAST_MEMBERS as u32) as usize
        });
        let members: Vec<Address> = self
            .network
            .multicast
            .get(&group)
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        let mut kept = Vec::new();
        for mut item in pending {
            if now.duration_since(item.created) >= MULTICAST_TRANSMIT_TIMEOUT {
                continue;
            }
            let frame = Frame {
                destination: item.frame_dest,
                source: link::mac_for(self.me().0, self.network.id),
                ether_type: item.ether_type,
                payload: item.payload.clone(),
            };
            for address in &members {
                if item.sent.len() >= limit
                    || item.sent.contains(address)
                    || !self.peers.contains_key(address)
                {
                    continue;
                }
                self.multicast_to(*address, group, &frame, item.gather_limit);
                item.sent.insert(*address);
            }
            if item.sent.len() < limit {
                kept.push(item);
            }
        }
        if !kept.is_empty() {
            self.network.pending_multicast.insert(group, kept);
        }
    }

    // ---- 定时任务 ----

    fn background(&mut self, now: Instant) {
        let period = if self.settings.low_bandwidth {
            ROOT_CONTACT * 5
        } else {
            ROOT_CONTACT
        };
        let due = self
            .last_root_contact
            .is_none_or(|t| now.duration_since(t) >= period);
        if due {
            self.last_root_contact = Some(now);
            for root in self.roots.clone() {
                let Some(peer) = self.peers.get_mut(&root.identity.address) else {
                    continue;
                };
                peer.paths
                    .retain(|p| now.duration_since(p.last_receive) < PATH_EXPIRATION);
                if !peer.paths.is_empty()
                    && peer
                        .last_full_hello
                        .is_some_and(|t| now.duration_since(t) <= ROOT_PATH_PING)
                {
                    continue;
                }
                peer.last_full_hello = Some(now);
                let mut sent = (false, false);
                let paths: Vec<SocketAddr> = peer.paths.iter().map(|p| p.endpoint).collect();
                for endpoint in paths {
                    self.hello(root.identity.address, endpoint);
                    if endpoint.is_ipv4() {
                        sent.0 = true;
                    } else {
                        sent.1 = true;
                    }
                }
                for endpoint in root.endpoints {
                    let slot = if endpoint.is_ipv4() {
                        &mut sent.0
                    } else {
                        &mut sent.1
                    };
                    if *slot {
                        continue;
                    }
                    *slot = true;
                    self.hello(root.identity.address, endpoint);
                }
            }
            for (_, seed) in self.settings.orbits.clone() {
                if !self.peers.contains_key(&seed) {
                    self.whois(seed, now);
                } else if let Some(endpoint) = self.path_for(seed, now) {
                    self.hello(seed, endpoint);
                }
            }
            let refresh = if self.settings.low_bandwidth {
                CONFIG_REFRESH * 64
            } else {
                CONFIG_REFRESH
            };
            let awaiting = match (self.network.last_receive, self.network.last_request) {
                (Some(received), Some(requested)) => received < requested,
                (None, Some(_)) => true,
                _ => false,
            };
            let requested = self.network.last_request;
            let ready = matches!(self.network.status, Status::Ready(_));
            if !matches!(self.network.status, Status::Failed(_))
                && (!ready
                    || requested.is_none()
                    || (awaiting
                        && requested.is_some_and(|t| now.duration_since(t) >= CONFIG_RETRY))
                    || (!awaiting && requested.is_some_and(|t| now.duration_since(t) >= refresh)))
            {
                self.request_config(now);
            }
            if ready && !self.settings.low_bandwidth {
                self.announce(now);
            }
        }
        // 未知对端的排队报文与帧过期，重试 WHOIS。
        self.queued_incoming.retain(|_, packets| {
            packets.retain(|(t, _, _)| now.duration_since(*t) <= PENDING_EXPIRATION);
            !packets.is_empty()
        });
        self.queued_outgoing.retain(|_, packets| {
            packets.retain(|(t, _, _)| now.duration_since(*t) <= PENDING_EXPIRATION);
            !packets.is_empty()
        });
        let waiting: Vec<Address> = self
            .queued_incoming
            .keys()
            .chain(self.queued_outgoing.keys())
            .copied()
            .filter(|a| !self.peers.contains_key(a))
            .collect();
        for address in waiting {
            self.whois(address, now);
        }
        let routable: Vec<Address> = self
            .queued_outgoing
            .keys()
            .copied()
            .filter(|a| self.path_for(*a, now).is_some())
            .collect();
        for address in routable {
            self.flush_queues(address);
        }
        self.whois
            .retain(|_, t| now.duration_since(*t) <= Duration::from_secs(30));
        self.fragments
            .retain(|_, f| now.duration_since(f.created) < FRAGMENT_EXPIRATION);
        for members in self.network.multicast.values_mut() {
            members.retain(|_, t| now.duration_since(*t) < MULTICAST_MEMBER_EXPIRATION);
        }
        self.network.multicast.retain(|_, m| !m.is_empty());
        for pending in self.network.pending_multicast.values_mut() {
            pending.retain(|p| now.duration_since(p.created) < MULTICAST_TRANSMIT_TIMEOUT);
        }
        self.network.pending_multicast.retain(|_, p| !p.is_empty());
        // 活跃对端定期发送完整 HELLO 维持直连路径。
        let mut hellos = Vec::new();
        for peer in self.peers.values_mut() {
            peer.paths
                .retain(|p| now.duration_since(p.last_receive) < PATH_EXPIRATION);
            if peer.root {
                continue;
            }
            let active = peer
                .last_nontrivial
                .is_some_and(|t| now.duration_since(t) < PEER_ACTIVE);
            if active
                && peer
                    .last_full_hello
                    .is_none_or(|t| now.duration_since(t) >= PEER_FULL_HELLO)
            {
                peer.last_full_hello = Some(now);
                hellos.extend(
                    peer.paths
                        .iter()
                        .map(|p| (peer.identity.address, p.endpoint)),
                );
            }
        }
        for (address, endpoint) in hellos {
            self.hello(address, endpoint);
        }
        let frames = self.link.tick(now);
        self.send_frames(frames);
    }
}

fn learn_path(peer: &mut Peer, endpoint: SocketAddr, now: Instant) {
    match peer.paths.iter_mut().find(|p| p.endpoint == endpoint) {
        Some(path) => path.last_receive = now,
        None => {
            if peer.paths.len() >= 64 {
                peer.paths
                    .sort_by_key(|p| std::cmp::Reverse(p.last_receive));
                peer.paths.truncate(63);
            }
            peer.paths.push(Path {
                endpoint,
                last_receive: now,
            });
        }
    }
}

fn specialists(config: &NetworkConfig, kind: u64) -> Vec<Address> {
    config
        .specialists
        .iter()
        .filter(|s| *s & kind != 0)
        .map(|s| Address::new(*s))
        .collect()
}

fn target_name() -> String {
    let platform = match std::env::consts::OS {
        "windows" | "android" | "linux" => std::env::consts::OS,
        "macos" => "macos",
        "ios" => "ios_iphone",
        "freebsd" | "netbsd" | "openbsd" | "dragonfly" => "bsd",
        _ => "unknown",
    };
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "x86" => "x86",
        "arm" => "arm",
        "aarch64" => "arm64",
        "mips" | "mips64" => "mips",
        "loongarch64" => "loongarch",
        "riscv64" => "riscv",
        "powerpc64" => "powerpc",
        "s390x" => "s390",
        _ => "unknown",
    };
    format!("{platform}/{architecture}")
}

pub(super) fn write_private(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)?.write_all(data)
}
