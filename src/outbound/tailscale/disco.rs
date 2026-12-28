//! 直连路径发现（`disco`、`wgengine/magicsock/endpoint.go`）：探测报文的编码，以及每个对端的候选
//! 地址、往返时延和当前最佳路径。这里只有状态，收发由 `node` 负责。
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use super::keys::{Boxer, DiscoPublic, NONCE, NodePublic, Public, TAG};

const MAGIC: &[u8] = "TS💬".as_bytes();
const HEADER: usize = 6 + 32;
const PING: u8 = 1;
const PONG: u8 = 2;
const CALL_ME_MAYBE: u8 = 3;
const BIND: u8 = 4;
const CHALLENGE: u8 = 5;
const ANSWER: u8 = 6;
const CALL_ME_MAYBE_VIA: u8 = 7;
const ALLOCATE: u8 = 8;
const ALLOCATED: u8 = 9;

/// 经其他节点中继的报文前面的 Geneve 头（RFC 8926），其中的虚拟网络号对应一对客户端。
pub(super) const GENEVE: usize = 8;
const GENEVE_DISCO: u16 = 0x7a11;
const GENEVE_WIREGUARD: u16 = 0x7a12;
const CONTROL: u8 = 0x80;

/// 空闲超过这段时间后停止探测。
pub(super) const SESSION_ACTIVE: Duration = Duration::from_secs(45);
const UPGRADE: Duration = Duration::from_secs(60);
const HEARTBEAT: Duration = Duration::from_secs(3);
/// 收到应答后只走 UDP 的时间，之后同时经 DERP 发送。
const TRUST: Duration = Duration::from_millis(6500);
const GOOD_ENOUGH: Duration = Duration::from_millis(5);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CANDIDATES: usize = 100;
/// 寻找中继路径的最短间隔，以及已有可信中继路径时重新寻找的间隔。
const RELAY_INTERVAL: Duration = Duration::from_secs(30);
const RELAY_UPGRADE: Duration = Duration::from_secs(60);

pub(super) type TxId = [u8; 12];

#[derive(Debug, PartialEq)]
pub(super) enum Message {
    Ping {
        id: TxId,
        node: Option<NodePublic>,
    },
    Pong {
        id: TxId,
        source: SocketAddr,
    },
    CallMeMaybe(Vec<SocketAddr>),
    /// 向中继登记本机地址的三次握手。
    Bind(Bind),
    Challenge(Bind),
    Answer(Bind),
    CallMeMaybeVia(RelayEndpoint),
    Allocate {
        clients: [DiscoPublic; 2],
        generation: u32,
    },
    Allocated {
        generation: u32,
        endpoint: RelayEndpoint,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Bind {
    pub(super) vni: u32,
    pub(super) generation: u32,
    pub(super) remote: DiscoPublic,
    pub(super) challenge: [u8; 32],
}

/// 中继为一对客户端分配的端点（`udprelay/endpoint.ServerEndpoint`）。
#[derive(Clone, Debug, PartialEq)]
pub(super) struct RelayEndpoint {
    pub(super) server: DiscoPublic,
    pub(super) clients: [DiscoPublic; 2],
    /// 同一中继的端点按此判断新旧。
    pub(super) lamport: u64,
    pub(super) vni: u32,
    pub(super) bind_lifetime: Duration,
    pub(super) steady_lifetime: Duration,
    pub(super) addresses: Vec<SocketAddr>,
}

impl Bind {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.vni.to_be_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.remote.0.0);
        out.extend_from_slice(&self.challenge);
    }

    fn take(body: &[u8]) -> Option<Self> {
        Some(Self {
            vni: number(body.get(..4)?),
            generation: number(body.get(4..8)?),
            remote: take_key(body.get(8..40)?),
            challenge: body.get(40..72)?.try_into().unwrap(),
        })
    }
}

impl RelayEndpoint {
    const FIXED: usize = 32 * 3 + 8 + 4 + 8 + 8;

    fn put(&self, out: &mut Vec<u8>) {
        for key in [self.server, self.clients[0], self.clients[1]] {
            out.extend_from_slice(&key.0.0);
        }
        out.extend_from_slice(&self.lamport.to_be_bytes());
        out.extend_from_slice(&self.vni.to_be_bytes());
        for lifetime in [self.bind_lifetime, self.steady_lifetime] {
            out.extend_from_slice(&(lifetime.as_nanos() as u64).to_be_bytes());
        }
        for address in &self.addresses {
            put_address(out, *address);
        }
    }

    fn take(body: &[u8]) -> Option<Self> {
        let (fixed, addresses) = body.split_at_checked(Self::FIXED)?;
        if addresses.is_empty() || !addresses.len().is_multiple_of(18) {
            return None;
        }
        let long = |at: usize| u64::from_be_bytes(fixed[at..at + 8].try_into().unwrap());
        Some(Self {
            server: take_key(&fixed[..32]),
            clients: [take_key(&fixed[32..64]), take_key(&fixed[64..96])],
            lamport: long(96),
            vni: number(&fixed[104..108]),
            bind_lifetime: Duration::from_nanos(long(108)),
            steady_lifetime: Duration::from_nanos(long(116)),
            addresses: addresses
                .chunks_exact(18)
                .take(MAX_CANDIDATES)
                .map(take_address)
                .collect(),
        })
    }
}

fn number(raw: &[u8]) -> u32 {
    u32::from_be_bytes(raw.try_into().unwrap())
}

fn take_key(raw: &[u8]) -> DiscoPublic {
    DiscoPublic(Public(raw.try_into().unwrap()))
}

/// 直接发往对端的地址，或经中继到达对端的地址和虚拟网络号。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Route {
    pub(super) address: SocketAddr,
    pub(super) vni: Option<u32>,
}

impl Route {
    pub(super) fn direct(address: SocketAddr) -> Self {
        Self { address, vni: None }
    }

    pub(super) fn is_direct(&self) -> bool {
        self.vni.is_none()
    }

    /// 为发往中继的报文加上 Geneve 头。`control` 用于与中继本身的握手。
    pub(super) fn wrap(&self, data: Vec<u8>, control: bool) -> Vec<u8> {
        let Some(vni) = self.vni else {
            return data;
        };
        let protocol = if is_disco(&data) {
            GENEVE_DISCO
        } else {
            GENEVE_WIREGUARD
        };
        let mut out = Vec::with_capacity(GENEVE + data.len());
        out.extend_from_slice(&[0, if control { CONTROL } else { 0 }]);
        out.extend_from_slice(&protocol.to_be_bytes());
        out.extend_from_slice(&(vni << 8).to_be_bytes());
        out.extend_from_slice(&data);
        out
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.vni {
            None => write!(f, "{}", self.address),
            Some(vni) => write!(f, "{}:vni:{vni}", self.address),
        }
    }
}

/// 经中继收到的报文，返回虚拟网络号以及是否为中继本身的握手报文。
pub(super) fn peel(packet: &[u8]) -> Option<(u32, bool)> {
    let (header, inner) = packet.split_at_checked(GENEVE)?;
    if header[0] & 0xc0 != 0 || header[1] & 0x3f != 0 || header[7] != 0 {
        return None;
    }
    match u16::from_be_bytes([header[2], header[3]]) {
        GENEVE_DISCO if is_disco(inner) => {}
        GENEVE_WIREGUARD => {}
        _ => return None,
    }
    Some((number(&header[4..]) >> 8, header[1] & CONTROL != 0))
}

fn put_address(out: &mut Vec<u8>, address: SocketAddr) {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&address.port().to_be_bytes());
}

fn take_address(raw: &[u8]) -> SocketAddr {
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&raw[..16]).unwrap());
    let port = u16::from_be_bytes([raw[16], raw[17]]);
    SocketAddr::new(ip.to_canonical(), port)
}

impl Message {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(46);
        match self {
            Self::Ping { id, node } => {
                out.extend_from_slice(&[PING, 0]);
                out.extend_from_slice(id);
                if let Some(node) = node {
                    out.extend_from_slice(&node.0.0);
                }
            }
            Self::Pong { id, source } => {
                out.extend_from_slice(&[PONG, 0]);
                out.extend_from_slice(id);
                put_address(&mut out, *source);
            }
            Self::CallMeMaybe(endpoints) => {
                out.extend_from_slice(&[CALL_ME_MAYBE, 0]);
                for endpoint in endpoints {
                    put_address(&mut out, *endpoint);
                }
            }
            Self::Bind(bind) => {
                out.extend_from_slice(&[BIND, 0]);
                bind.put(&mut out);
            }
            Self::Challenge(bind) => {
                out.extend_from_slice(&[CHALLENGE, 0]);
                bind.put(&mut out);
            }
            Self::Answer(bind) => {
                out.extend_from_slice(&[ANSWER, 0]);
                bind.put(&mut out);
            }
            Self::CallMeMaybeVia(endpoint) => {
                out.extend_from_slice(&[CALL_ME_MAYBE_VIA, 0]);
                endpoint.put(&mut out);
            }
            Self::Allocate {
                clients,
                generation,
            } => {
                out.extend_from_slice(&[ALLOCATE, 0]);
                for client in clients {
                    out.extend_from_slice(&client.0.0);
                }
                out.extend_from_slice(&generation.to_be_bytes());
            }
            Self::Allocated {
                generation,
                endpoint,
            } => {
                out.extend_from_slice(&[ALLOCATED, 0]);
                out.extend_from_slice(&generation.to_be_bytes());
                endpoint.put(&mut out);
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let (header, body) = raw.split_at_checked(2)?;
        match header[0] {
            PING => {
                let id = body.get(..12)?.try_into().unwrap();
                let node = body
                    .get(12..44)
                    .map(|key| NodePublic(Public(key.try_into().unwrap())))
                    .filter(|key| !key.0.is_zero());
                Some(Self::Ping { id, node })
            }
            PONG => Some(Self::Pong {
                id: body.get(..12)?.try_into().unwrap(),
                source: take_address(body.get(12..30)?),
            }),
            CALL_ME_MAYBE if header[1] == 0 && body.len().is_multiple_of(18) => Some(
                Self::CallMeMaybe(body.chunks_exact(18).map(take_address).collect()),
            ),
            BIND => Bind::take(body).map(Self::Bind),
            CHALLENGE => Bind::take(body).map(Self::Challenge),
            ANSWER => Bind::take(body).map(Self::Answer),
            CALL_ME_MAYBE_VIA if header[1] == 0 => {
                RelayEndpoint::take(body).map(Self::CallMeMaybeVia)
            }
            ALLOCATE if header[1] == 0 => Some(Self::Allocate {
                clients: [take_key(body.get(..32)?), take_key(body.get(32..64)?)],
                generation: number(body.get(64..68)?),
            }),
            ALLOCATED if header[1] == 0 => Some(Self::Allocated {
                generation: number(body.get(..4)?),
                endpoint: RelayEndpoint::take(&body[4..])?,
            }),
            _ => None,
        }
    }

    pub(super) fn seal(&self, own: &DiscoPublic, boxer: &Boxer) -> Vec<u8> {
        let sealed = boxer.seal(&self.encode());
        let mut out = Vec::with_capacity(HEADER + sealed.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&own.0.0);
        out.extend_from_slice(&sealed);
        out
    }

    pub(super) fn open(packet: &[u8], boxer: &Boxer) -> Option<Self> {
        Self::decode(&boxer.open(packet.get(HEADER..)?)?)
    }
}

/// 探测报文发送者的密钥。不是探测报文时为空。
pub(super) fn sender(packet: &[u8]) -> Option<DiscoPublic> {
    if !packet.starts_with(MAGIC) || packet.len() < HEADER + NONCE + TAG {
        return None;
    }
    Some(DiscoPublic(Public(
        packet[MAGIC.len()..HEADER].try_into().unwrap(),
    )))
}

pub(super) fn is_disco(packet: &[u8]) -> bool {
    packet.starts_with(MAGIC)
}

/// 一个候选地址由谁提供。都不再提供时删除。
#[derive(Default)]
struct Candidate {
    in_netmap: bool,
    called: bool,
    last_heard: Option<Instant>,
    last_heard_id: TxId,
    last_ping: Option<Instant>,
}

impl Candidate {
    fn stale(&self, now: Instant) -> bool {
        if self.called {
            return false;
        }
        match self.last_heard {
            None => !self.in_netmap,
            Some(at) => now.duration_since(at) > SESSION_ACTIVE,
        }
    }
}

struct Sent {
    to: Route,
    at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Quality {
    route: Route,
    latency: Duration,
    /// 中继的探测密钥，直连时为空。
    server: Option<DiscoPublic>,
}

/// 需要由调用方发出的探测。
#[derive(Default, Debug, PartialEq)]
pub(super) struct Probes {
    pub(super) pings: Vec<(Route, TxId)>,
    pub(super) call_me_maybe: bool,
    /// 向可用的中继申请端点。
    pub(super) relay: bool,
}

#[derive(Default)]
pub(super) struct Path {
    candidates: HashMap<SocketAddr, Candidate>,
    sent: HashMap<TxId, Sent>,
    best: Option<Quality>,
    trusted_until: Option<Instant>,
    last_full_ping: Option<Instant>,
    last_send: Option<Instant>,
    next_heartbeat: Option<Instant>,
    /// 对端支持经其他节点中继，且网络中有本机可用的中继。
    relayable: bool,
    last_relay: Option<Instant>,
}

impl Path {
    pub(super) fn set_relayable(&mut self, relayable: bool) {
        self.relayable = relayable;
    }

    pub(super) fn set_endpoints(&mut self, endpoints: &[SocketAddr], now: Instant) {
        let wanted: HashSet<SocketAddr> = endpoints.iter().copied().collect();
        for (address, candidate) in &mut self.candidates {
            candidate.in_netmap = wanted.contains(address);
        }
        for address in wanted {
            self.candidates.entry(address).or_default().in_netmap = true;
        }
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        self.candidates.retain(|_, candidate| !candidate.stale(now));
        if let Some(best) = self.best
            && best.route.is_direct()
            && !self.candidates.contains_key(&best.route.address)
        {
            self.clear_best();
        }
    }

    fn clear_best(&mut self) {
        self.best = None;
        self.trusted_until = None;
    }

    /// 本机网络变化后，已有路径和时延都不再可信。
    pub(super) fn reset(&mut self) {
        self.clear_best();
        self.sent.clear();
        self.last_full_ping = None;
        self.last_relay = None;
        for candidate in self.candidates.values_mut() {
            candidate.last_ping = None;
        }
    }

    fn trusted(&self, now: Instant) -> bool {
        self.best.is_some() && self.trusted_until.is_some_and(|until| now <= until)
    }

    /// 当前路径，信任期内只用 UDP。
    pub(super) fn current(&self, now: Instant) -> (Option<Route>, bool) {
        (self.best.map(|best| best.route), !self.trusted(now))
    }

    /// 当前可信的中继路径所属的中继和虚拟网络号。
    pub(super) fn trusted_relay(&self, now: Instant) -> Option<(DiscoPublic, u32)> {
        let best = self.best.filter(|_| self.trusted(now))?;
        Some((best.server?, best.route.vni?))
    }

    fn direct_and_trusted(&self, now: Instant) -> bool {
        self.trusted(now) && self.best.is_some_and(|best| best.route.is_direct())
    }

    fn seek_relay(&mut self, now: Instant, probes: &mut Probes) {
        let since = self.last_relay.map(|at| now.duration_since(at));
        let wanted = self.relayable
            && !self.direct_and_trusted(now)
            && since.is_none_or(|since| since >= RELAY_INTERVAL)
            && (!self.trusted(now) || since.is_some_and(|since| since >= RELAY_UPGRADE));
        if wanted {
            self.last_relay = Some(now);
            probes.relay = true;
        }
    }

    pub(super) fn latency(&self) -> Option<Duration> {
        self.best.map(|best| best.latency)
    }

    /// 发送数据前调用。还没有可信的直连路径时开始探测。
    pub(super) fn sending(&mut self, now: Instant) -> Probes {
        let mut probes = Probes::default();
        if !self.direct_and_trusted(now) {
            self.ping_all(now, true, &mut probes);
            self.seek_relay(now, &mut probes);
        }
        self.last_send = Some(now);
        self.next_heartbeat.get_or_insert(now + HEARTBEAT);
        probes
    }

    /// 定时处理超时的探测和心跳。
    pub(super) fn tick(&mut self, now: Instant) -> Probes {
        let mut probes = Probes::default();
        let expired: Vec<Route> = self
            .sent
            .extract_if(|_, sent| now.duration_since(sent.at) >= PING_TIMEOUT)
            .map(|(_, sent)| sent.to)
            .collect();
        if !self.trusted(now)
            && let Some(best) = self.best
            && expired.contains(&best.route)
        {
            self.clear_best();
        }
        if self.next_heartbeat.is_none_or(|at| now < at) {
            return probes;
        }
        if self
            .last_send
            .is_none_or(|at| now.duration_since(at) > SESSION_ACTIVE)
        {
            self.next_heartbeat = None;
            return probes;
        }
        if let Some(best) = self.best {
            self.ping(best.route, now, &mut probes);
        }
        if self.wants_full_ping(now) {
            self.ping_all(now, true, &mut probes);
        }
        self.seek_relay(now, &mut probes);
        self.next_heartbeat = Some(now + HEARTBEAT);
        probes
    }

    /// 是否还需要定时处理。
    pub(super) fn active(&self) -> bool {
        self.next_heartbeat.is_some() || !self.sent.is_empty()
    }

    fn wants_full_ping(&self, now: Instant) -> bool {
        let (Some(best), Some(last)) = (self.best, self.last_full_ping) else {
            return true;
        };
        !self.direct_and_trusted(now)
            || best.latency > GOOD_ENOUGH && now.duration_since(last) >= UPGRADE
    }

    fn ping(&mut self, to: Route, now: Instant, probes: &mut Probes) {
        if to.is_direct() {
            let Some(candidate) = self.candidates.get_mut(&to.address) else {
                return;
            };
            candidate.last_ping = Some(now);
        }
        let id: TxId = rand::random();
        self.sent.insert(id, Sent { to, at: now });
        probes.pings.push((to, id));
    }

    fn ping_all(&mut self, now: Instant, call_me_maybe: bool, probes: &mut Probes) {
        self.last_full_ping = Some(now);
        self.prune(now);
        let due: Vec<SocketAddr> = self
            .candidates
            .iter()
            .filter(|(_, candidate)| {
                candidate
                    .last_ping
                    .is_none_or(|at| now.duration_since(at) >= PING_INTERVAL)
            })
            .map(|(address, _)| *address)
            .collect();
        probes.call_me_maybe |= call_me_maybe && !due.is_empty();
        for address in due {
            self.ping(Route::direct(address), now, probes);
        }
    }

    /// 从 `from` 收到探测。返回是否为重复的报文，重复时不再应答。
    pub(super) fn heard_ping(&mut self, from: SocketAddr, id: TxId, now: Instant) -> bool {
        if let Some(candidate) = self.candidates.get_mut(&from) {
            let duplicate = candidate.last_heard_id == id;
            candidate.last_heard_id = id;
            // 网络表中已有的地址由网络表决定去留。
            if candidate.last_heard.is_some() {
                candidate.last_heard = Some(now);
            }
            return duplicate;
        }
        self.candidates.insert(
            from,
            Candidate {
                last_heard: Some(now),
                last_heard_id: id,
                ..Candidate::default()
            },
        );
        if self.candidates.len() > MAX_CANDIDATES {
            self.prune(now);
        }
        false
    }

    /// 应答是否对应本机发出的探测。最佳路径变化时返回新地址。
    pub(super) fn heard_pong(&mut self, id: TxId, now: Instant) -> (bool, Option<Route>) {
        let Some(sent) = self.sent.remove(&id) else {
            return (false, None);
        };
        if sent.to.is_direct() && !self.candidates.contains_key(&sent.to.address) {
            return (true, None);
        }
        let same = self.best.filter(|best| best.route == sent.to);
        let pong = Quality {
            route: sent.to,
            latency: now.duration_since(sent.at),
            server: same.and_then(|best| best.server),
        };
        let mut changed = None;
        if !self.trusted(now) || better(pong, self.best) {
            if same.is_none() {
                changed = Some(pong.route);
            }
            self.best = Some(pong);
        }
        if let Some(best) = &mut self.best
            && best.route == pong.route
        {
            best.latency = pong.latency;
            self.trusted_until = Some(now + TRUST);
        }
        (true, changed)
    }

    /// 经中继的路径已经验证可用。返回是否改用这条路径。
    pub(super) fn relayed(
        &mut self,
        route: Route,
        latency: Duration,
        server: DiscoPublic,
        now: Instant,
    ) -> bool {
        let offered = Quality {
            route,
            latency,
            server: Some(server),
        };
        // 同一中继只向最近一次握手的地址转发，旧地址随之失效。
        let same_server = self.best.is_some_and(|best| best.server == Some(server));
        if self.trusted(now) && !same_server && !better(offered, self.best) {
            return false;
        }
        self.best = Some(offered);
        self.trusted_until = Some(now + TRUST);
        true
    }

    /// 对端刚向这些地址开放了防火墙，立即全部重新探测。
    pub(super) fn called(&mut self, endpoints: &[SocketAddr], now: Instant) -> Probes {
        let mut probes = Probes::default();
        for candidate in self.candidates.values_mut() {
            candidate.called = false;
        }
        for endpoint in endpoints {
            if matches!(endpoint.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                continue;
            }
            self.candidates.entry(*endpoint).or_default().called = true;
        }
        for candidate in self.candidates.values_mut() {
            candidate.last_ping = None;
        }
        self.ping_all(now, false, &mut probes);
        self.seek_relay(now, &mut probes);
        probes
    }

    /// 系统报告这个地址不可用。
    pub(super) fn failed(&mut self, route: Route) {
        if self.best.is_some_and(|best| best.route == route) {
            self.clear_best();
        }
    }
}

/// `betterAddr`：直连优先于中继，其余按较慢者的百分比计算时延优势，再加上地址类型的偏好，
/// 1% 以内不切换。
fn better(a: Quality, b: Option<Quality>) -> bool {
    let Some(b) = b else {
        return true;
    };
    if a.route == b.route {
        return false;
    }
    if a.route.is_direct() != b.route.is_direct() {
        return a.route.is_direct();
    }
    let gain = |fast: Duration, slow: Duration| {
        100 - (fast.as_nanos() * 100 / slow.as_nanos().max(1)) as i32
    };
    let preference = |ip: IpAddr| {
        let scope = match ip {
            _ if ip.is_loopback() => 50,
            IpAddr::V4(ip) if ip.is_link_local() => 30,
            IpAddr::V6(ip) if ip.is_unicast_link_local() => 30,
            IpAddr::V4(ip) if ip.is_private() => 20,
            IpAddr::V6(ip) if ip.is_unique_local() => 20,
            _ => 0,
        };
        scope + if ip.is_ipv6() { 10 } else { 0 }
    };
    let (mut ours, mut theirs) = match a.latency.cmp(&b.latency) {
        Ordering::Greater => (0, gain(b.latency, a.latency)),
        _ => (gain(a.latency, b.latency), 0),
    };
    ours += preference(a.route.address.ip());
    theirs += preference(b.route.address.ip());
    (ours > 1 || theirs != 0) && ours > theirs
}

#[cfg(test)]
mod tests {
    use super::{super::keys::Private, *};

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn messages_round_trip_through_the_box() {
        let (a, b) = (Private::generate(), Private::generate());
        let own = DiscoPublic(a.public());
        let bind = Bind {
            vni: 5,
            generation: 6,
            remote: own,
            challenge: [7; 32],
        };
        let endpoint = RelayEndpoint {
            server: own,
            clients: [own, DiscoPublic(b.public())],
            lamport: 1 << 40,
            vni: 0xff_ffff,
            bind_lifetime: Duration::from_secs(30),
            steady_lifetime: Duration::from_secs(300),
            addresses: vec![address("192.0.2.9:40000"), address("[2001:db8::9]:40000")],
        };
        let messages = [
            Message::Ping {
                id: [7; 12],
                node: Some(NodePublic(b.public())),
            },
            Message::Ping {
                id: [8; 12],
                node: None,
            },
            Message::Pong {
                id: [9; 12],
                source: address("192.0.2.1:41641"),
            },
            Message::CallMeMaybe(vec![address("192.0.2.1:1"), address("[2001:db8::1]:2")]),
            Message::Bind(bind),
            Message::Challenge(bind),
            Message::Answer(bind),
            Message::CallMeMaybeVia(endpoint.clone()),
            Message::Allocate {
                clients: [own, own],
                generation: 3,
            },
            Message::Allocated {
                generation: 4,
                endpoint,
            },
        ];
        for message in messages {
            let packet = message.seal(&own, &Boxer::new(&a, &b.public()));
            assert_eq!(sender(&packet), Some(own));
            let boxer = Boxer::new(&b, &a.public());
            assert_eq!(Message::open(&packet, &boxer), Some(message));
            let mut broken = packet.clone();
            *broken.last_mut().unwrap() ^= 1;
            assert_eq!(Message::open(&broken, &boxer), None);
        }
        for size in 0..HEADER + NONCE + TAG {
            assert_eq!(sender(&[MAGIC, &vec![0; size]].concat()[..size]), None);
        }
    }

    #[test]
    fn a_pong_makes_the_path_exclusive_until_trust_expires() {
        let (near, far) = (address("10.0.0.2:1"), address("192.0.2.1:1"));
        let start = Instant::now();
        let mut path = Path::default();
        path.set_endpoints(&[near, far], start);
        let probes = path.sending(start);
        assert!(probes.call_me_maybe);
        assert_eq!(probes.pings.len(), 2);
        assert_eq!(path.current(start), (None, true));
        // 五秒内不重复探测同一地址。
        assert_eq!(
            path.sending(start + Duration::from_secs(1)),
            Probes::default()
        );
        let at = start + Duration::from_millis(20);
        for wanted in [far, near] {
            let wanted = Route::direct(wanted);
            let (_, id) = *probes.pings.iter().find(|(to, _)| *to == wanted).unwrap();
            assert_eq!(path.heard_pong(id, at), (true, Some(wanted)));
            assert_eq!(path.heard_pong(id, at), (false, None));
        }
        let near = Route::direct(near);
        assert_eq!(path.current(at + TRUST), (Some(near), false));
        // 过期后同时走 DERP 并重新探测，探测超时才放弃这个地址。
        let late = at + TRUST + Duration::from_millis(1);
        assert_eq!(path.current(late), (Some(near), true));
        assert_eq!(path.sending(late).pings.len(), 2);
        path.tick(late + PING_TIMEOUT);
        assert_eq!(path.current(late + PING_TIMEOUT), (None, true));
    }

    #[test]
    fn heartbeats_stop_when_idle() {
        let peer = address("192.0.2.1:1");
        let start = Instant::now();
        let mut path = Path::default();
        path.set_endpoints(&[peer], start);
        path.sending(start);
        let mut now = start;
        let mut pings = 0;
        while path.active() {
            now += Duration::from_millis(250);
            for (_, id) in path.tick(now).pings {
                pings += 1;
                path.heard_pong(id, now + Duration::from_millis(1));
            }
        }
        assert!(now - start > SESSION_ACTIVE && now - start < SESSION_ACTIVE + HEARTBEAT * 3);
        assert!((14..=17).contains(&pings), "{pings}");
    }

    #[test]
    fn called_and_heard_addresses_expire_separately() {
        let (listed, called, heard) = (
            address("192.0.2.1:1"),
            address("192.0.2.2:1"),
            address("192.0.2.3:1"),
        );
        let now = Instant::now();
        let mut path = Path::default();
        path.set_endpoints(&[listed], now);
        assert_eq!(
            path.called(&[called, address("[fe80::1]:1")], now)
                .pings
                .len(),
            2
        );
        assert!(!path.heard_ping(heard, [1; 12], now));
        assert!(path.heard_ping(heard, [1; 12], now));
        assert!(!path.heard_ping(heard, [2; 12], now));
        path.set_endpoints(&[], now);
        assert!(!path.candidates.contains_key(&listed));
        assert_eq!(path.candidates.len(), 2);
        path.set_endpoints(&[], now + SESSION_ACTIVE + Duration::from_secs(1));
        assert_eq!(path.candidates.keys().collect::<Vec<_>>(), [&called]);
        path.called(&[], now);
        assert!(path.candidates.is_empty());
    }

    #[test]
    fn encapsulated_packets_are_told_apart() {
        let via = Route {
            address: address("192.0.2.9:40000"),
            vni: Some(0x01_0203),
        };
        let data = [4, 0, 0, 0, 9];
        let packet = via.wrap(data.to_vec(), false);
        assert_eq!(packet[..GENEVE], [0, 0, 0x7a, 0x12, 1, 2, 3, 0]);
        assert_eq!(packet[GENEVE..], data);
        assert_eq!(peel(&packet), Some((0x01_0203, false)));
        let disco = [MAGIC, &[0; 80]].concat();
        let packet = via.wrap(disco.clone(), true);
        assert_eq!(packet[..GENEVE], [0, 0x80, 0x7a, 0x11, 1, 2, 3, 0]);
        assert_eq!(peel(&packet), Some((0x01_0203, true)));
        // 直连报文不加头，也不会被当作中继报文。
        for data in [disco, data.to_vec(), vec![1; 148], vec![]] {
            assert_eq!(Route::direct(via.address).wrap(data.clone(), false), data);
            assert_eq!(peel(&data), None);
        }
    }

    #[test]
    fn a_relay_is_sought_and_yields_to_a_direct_path() {
        let peer = address("192.0.2.1:1");
        let via = Route {
            address: address("192.0.2.9:40000"),
            vni: Some(7),
        };
        let server = DiscoPublic(Private::generate().public());
        let start = Instant::now();
        let mut path = Path::default();
        path.set_endpoints(&[peer], start);
        assert!(!path.sending(start).relay);
        path.set_relayable(true);
        assert!(path.sending(start).relay);
        assert!(!path.sending(start + RELAY_INTERVAL / 2).relay);
        let ready = start + Duration::from_secs(1);
        assert!(path.relayed(via, Duration::from_millis(1), server, ready));
        assert_eq!(path.current(ready), (Some(via), false));
        assert_eq!(path.trusted_relay(ready), Some((server, 7)));
        // 中继可用时继续寻找直连，找到后立即改用。
        let mut now = ready;
        let mut sought = 0;
        while now < ready + RELAY_UPGRADE + HEARTBEAT * 2 {
            now += HEARTBEAT;
            let mut probes = path.sending(now);
            sought += u32::from(probes.relay);
            let ticked = path.tick(now);
            sought += u32::from(ticked.relay);
            probes.pings.extend(ticked.pings);
            for (to, id) in probes.pings {
                if to == via {
                    path.heard_pong(id, now);
                }
            }
            assert_eq!(path.current(now), (Some(via), false));
        }
        assert_eq!(sought, 1);
        now += PING_INTERVAL;
        let (to, id) = path.sending(now).pings[0];
        assert_eq!(to, Route::direct(peer));
        let slow = now + Duration::from_millis(500);
        assert_eq!(path.heard_pong(id, slow), (true, Some(to)));
        assert!(!path.relayed(via, Duration::from_millis(1), server, slow));
        assert_eq!(path.current(slow), (Some(to), false));
    }

    #[test]
    fn preference_follows_the_reference() {
        let quality = |text: &str, latency| Quality {
            route: Route::direct(address(text)),
            latency: Duration::from_micros(latency),
            server: None,
        };
        for (a, b, wanted) in [
            // 时延相差不到 1% 时不切换。
            (("192.0.2.1:1", 995), ("192.0.2.2:1", 1000), false),
            (("192.0.2.1:1", 970), ("192.0.2.2:1", 1000), true),
            (("10.0.0.1:1", 1100), ("192.0.2.2:1", 1000), true),
            (("10.0.0.1:1", 1400), ("192.0.2.2:1", 1000), false),
            (("[2001:db8::1]:1", 1050), ("192.0.2.2:1", 1000), true),
            (("[2001:db8::1]:1", 1200), ("192.0.2.2:1", 1000), false),
            (("127.0.0.1:1", 1900), ("192.0.2.2:1", 1000), true),
            (("169.254.0.1:1", 1000), ("10.0.0.1:1", 1000), true),
        ] {
            let (a, b) = (quality(a.0, a.1), quality(b.0, b.1));
            assert_eq!(better(a, Some(b)), wanted, "{a:?} {b:?}");
        }
    }
}
