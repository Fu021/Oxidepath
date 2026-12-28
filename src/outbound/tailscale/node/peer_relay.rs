//! 两端都无法直连时，经尾网中提供 UDP 中继的节点互通（`wgengine/magicsock/relaymanager.go`）。
//!
//! 有权使用中继的一方经 DERP 向中继申请端点，再把端点告诉对端；两端各自与中继完成三次握手，
//! 登记自己的公网地址，随后互发探测，收到应答的端点才用于传输数据。
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use super::{
    Boxer, DiscoPublic, Engine, LogLevel, NodePublic,
    disco::{Bind, Message, RelayEndpoint, Route, TxId},
};

const ALLOCATION_RETRY: Duration = Duration::from_secs(3);
const ALLOCATION_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// 收到对端的探测会触发本机的探测，限制次数以免互相触发。
const MAX_PINGS: usize = 10;
/// 每个对端同时进行的握手数。
const MAX_HANDSHAKES: usize = 16;

/// 当前可信的中继路径，经它的新端点不必重新握手。
type Trusted = Option<(DiscoPublic, u32)>;

struct Allocation {
    peer: NodePublic,
    server: NodePublic,
    clients: [DiscoPublic; 2],
    generation: u32,
    started: Instant,
    retried: bool,
    trusted: Trusted,
}

struct Handshake {
    peer: NodePublic,
    remote: DiscoPublic,
    boxer: Boxer,
    endpoint: RelayEndpoint,
    generation: u32,
    deadline: Instant,
    /// 首个应答的中继地址，之后只用它。
    answered: Option<SocketAddr>,
    pings: HashMap<TxId, Instant>,
}

#[derive(Default)]
pub(super) struct PeerRelays {
    allocations: Vec<Allocation>,
    handshakes: Vec<Handshake>,
    generation: u32,
}

impl PeerRelays {
    pub(super) fn retain(&mut self, known: impl Fn(&NodePublic, &DiscoPublic) -> bool) {
        self.allocations
            .retain(|work| work.clients.iter().any(|disco| known(&work.peer, disco)));
        self.handshakes
            .retain(|work| known(&work.peer, &work.remote));
    }

    /// 本机网络变化后，进行中的申请和握手都作废。
    pub(super) fn clear(&mut self) {
        self.allocations.clear();
        self.handshakes.clear();
    }

    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.checked_add(1).unwrap_or(1);
        self.generation
    }
}

impl Engine {
    /// 向所有可用的中继申请连接 `peer` 的端点。
    pub(super) fn seek_relay(&mut self, peer: NodePublic, now: Instant) {
        let relays = &self.direct.relays;
        if relays.allocations.iter().any(|work| work.peer == peer)
            || relays.handshakes.iter().any(|work| work.peer == peer)
        {
            return;
        }
        let Some(state) = self.direct.paths.get(&peer) else {
            return;
        };
        let trusted = state.path.trusted_relay(now);
        let mut clients = [DiscoPublic(self.disco.public()), state.disco];
        clients.sort_unstable();
        let servers = self.netmap.as_ref().map(|netmap| netmap.relays.clone());
        for server in servers.unwrap_or_default() {
            let relays = &mut self.direct.relays;
            let busy = relays
                .allocations
                .iter()
                .any(|work| work.server == server && work.clients == clients);
            if busy {
                continue;
            }
            let generation = relays.next_generation();
            relays.allocations.push(Allocation {
                peer,
                server,
                clients,
                generation,
                started: now,
                retried: false,
                trusted,
            });
            self.allocate(server, clients, generation, now);
        }
    }

    fn allocate(
        &mut self,
        server: NodePublic,
        clients: [DiscoPublic; 2],
        generation: u32,
        now: Instant,
    ) {
        let own = DiscoPublic(self.disco.public());
        let message = Message::Allocate {
            clients,
            generation,
        };
        if let Some(state) = self.path(server, now) {
            let packet = message.seal(&own, &state.boxer);
            self.relayed(server, packet);
        }
    }

    /// 中继经 DERP 答复了申请。
    pub(super) fn allocated(
        &mut self,
        server: NodePublic,
        generation: u32,
        endpoint: RelayEndpoint,
        now: Instant,
    ) {
        let mut clients = endpoint.clients;
        clients.sort_unstable();
        let allocations = &mut self.direct.relays.allocations;
        let Some(index) = allocations.iter().position(|work| {
            work.server == server && work.generation == generation && work.clients == clients
        }) else {
            return;
        };
        let work = allocations.swap_remove(index);
        self.relay_endpoint(work.peer, endpoint, true, work.trusted, now);
    }

    /// 对端经 DERP 告知它申请到的端点。
    pub(super) fn called_via(&mut self, peer: NodePublic, endpoint: RelayEndpoint, now: Instant) {
        let Some(netmap) = &self.netmap else {
            return;
        };
        if !netmap.relay_client || !netmap.peers.get(&peer).is_some_and(|peer| peer.relayable) {
            return;
        }
        let trusted = self
            .direct
            .paths
            .get(&peer)
            .and_then(|state| state.path.trusted_relay(now));
        self.relay_endpoint(peer, endpoint, false, trusted, now);
    }

    fn relay_endpoint(
        &mut self,
        peer: NodePublic,
        endpoint: RelayEndpoint,
        allocated: bool,
        trusted: Trusted,
        now: Instant,
    ) {
        let handshakes = &mut self.direct.relays.handshakes;
        // 同一中继的同一端点，或为同一对端分配的端点，只保留较新的。
        let same = |work: &Handshake| {
            work.endpoint.server == endpoint.server
                && (work.endpoint.vni == endpoint.vni || work.peer == peer)
        };
        if handshakes
            .iter()
            .any(|work| same(work) && work.endpoint.lamport >= endpoint.lamport)
        {
            return;
        }
        handshakes.retain(|work| !same(work));
        let ongoing = handshakes.iter().filter(|work| work.peer == peer).count();
        let own = DiscoPublic(self.disco.public());
        let Some(state) = self.direct.paths.get(&peer) else {
            return;
        };
        let remote = state.disco;
        if allocated {
            let packet = Message::CallMeMaybeVia(endpoint.clone()).seal(&own, &state.boxer);
            self.relayed(peer, packet);
        }
        // 重新握手可能换用另一个本机地址，使正在使用的路径丢包。
        if trusted == Some((endpoint.server, endpoint.vni)) || ongoing >= MAX_HANDSHAKES {
            return;
        }
        let boxer = Boxer::new(&self.disco, &endpoint.server.0);
        let generation = self.direct.relays.next_generation();
        let packet = Message::Bind(Bind {
            vni: endpoint.vni,
            generation,
            remote,
            challenge: [0; 32],
        })
        .seal(&own, &boxer);
        for address in &endpoint.addresses {
            let route = Route {
                address: *address,
                vni: Some(endpoint.vni),
            };
            self.push(route, packet.clone(), true, None);
        }
        self.direct.relays.handshakes.push(Handshake {
            peer,
            remote,
            boxer,
            generation,
            deadline: now + endpoint.bind_lifetime.min(HANDSHAKE_TIMEOUT),
            endpoint,
            answered: None,
            pings: HashMap::new(),
        });
    }

    /// 中继对握手的质询。
    pub(super) fn challenged(&mut self, source: SocketAddr, vni: u32, data: &[u8], now: Instant) {
        let Some(sender) = super::disco::sender(data) else {
            return;
        };
        let handshakes = &mut self.direct.relays.handshakes;
        let taken = handshakes
            .iter()
            .any(|work| work.answered == Some(source) && work.endpoint.vni == vni);
        let Some(index) = handshakes
            .iter()
            .position(|work| work.endpoint.server == sender && work.endpoint.vni == vni)
            .filter(|_| !taken)
        else {
            return;
        };
        let work = &mut handshakes[index];
        let Some(Message::Challenge(bind)) = Message::open(data, &work.boxer) else {
            return;
        };
        if work.answered.is_some() || bind.vni != vni || bind.remote != work.remote {
            return;
        }
        work.answered = Some(source);
        let answer = Message::Answer(Bind {
            generation: work.generation,
            ..bind
        });
        let packet = answer.seal(&DiscoPublic(self.disco.public()), &work.boxer);
        let route = Route {
            address: source,
            vni: Some(vni),
        };
        self.push(route, packet, true, None);
        self.ping_via(route, now);
    }

    /// 经已完成握手的中继探测对端。
    pub(super) fn ping_via(&mut self, route: Route, now: Instant) {
        let Some(node) = self.netmap.as_ref().map(|map| map.node_key.public()) else {
            return;
        };
        let Some(work) = self.direct.relays.find(route) else {
            return;
        };
        if work.pings.len() >= MAX_PINGS {
            return;
        }
        let id: TxId = rand::random();
        work.pings.insert(id, now);
        let peer = work.peer;
        let Some(state) = self.direct.paths.get(&peer) else {
            return;
        };
        let ping = Message::Ping {
            id,
            node: Some(NodePublic(node)),
        };
        let packet = ping.seal(&DiscoPublic(self.disco.public()), &state.boxer);
        self.push(route, packet, false, None);
    }

    /// 对端经中继应答，这条路径可用。
    pub(super) fn answered_via(&mut self, route: Route, id: TxId, now: Instant) {
        let relays = &mut self.direct.relays;
        let Some(index) = relays.handshakes.iter().position(|work| work.owns(route)) else {
            return;
        };
        let Some(sent) = relays.handshakes[index].pings.get(&id).copied() else {
            return;
        };
        let work = relays.handshakes.swap_remove(index);
        let latency = now.duration_since(sent);
        if let Some(state) = self.direct.paths.get_mut(&work.peer)
            && state
                .path
                .relayed(route, latency, work.endpoint.server, now)
        {
            self.settings.log(
                LogLevel::Debug,
                format_args!(
                    "node {} now using {route} ({latency:.1?})",
                    work.peer.0.short()
                ),
            );
        }
    }

    pub(super) fn tick_relays(&mut self, now: Instant) {
        let relays = &mut self.direct.relays;
        relays.handshakes.retain(|work| now < work.deadline);
        relays
            .allocations
            .retain(|work| now.duration_since(work.started) < ALLOCATION_TIMEOUT);
        let mut again = Vec::new();
        for work in &mut relays.allocations {
            // DERP 可能丢包，中继也可能尚未就绪。
            if !work.retried && now.duration_since(work.started) >= ALLOCATION_RETRY {
                work.retried = true;
                again.push((work.server, work.clients, work.generation));
            }
        }
        for (server, clients, generation) in again {
            self.allocate(server, clients, generation, now);
        }
    }
}

impl Handshake {
    fn owns(&self, route: Route) -> bool {
        self.answered == Some(route.address) && Some(self.endpoint.vni) == route.vni
    }
}

impl PeerRelays {
    fn find(&mut self, route: Route) -> Option<&mut Handshake> {
        self.handshakes.iter_mut().find(|work| work.owns(route))
    }
}
