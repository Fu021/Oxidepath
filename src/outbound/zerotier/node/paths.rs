//! 物理路径的发现、择优和保活，规则与 zerotier-go 的 `node.go` 一致。

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use super::{Address, Engine, Packet, Peer, PendingRequest, Route, Verb, now_millis, packet};
use crate::outbound::zerotier::transport::{ANY_SOCKET, path_scope};

const PATH_EXPIRATION: Duration = Duration::from_secs(243);
const PATH_PING: Duration = Duration::from_secs(14);
const PATH_ACTIVE: Duration = Duration::from_secs(19);
const PROBE_WINDOW: Duration = Duration::from_secs(1);
const TRUST: Duration = Duration::from_secs(600);
const SURFACE_LIFETIME: Duration = Duration::from_secs(600);
const PUSH_INTERVAL: Duration = Duration::from_secs(15);
const PUSH_INTERVAL_CONNECTED: Duration = Duration::from_secs(120);
const PUSH_WINDOW: Duration = Duration::from_secs(30);
const PUSH_LIMIT: u32 = 8;
const PUSH_PER_SCOPE: u8 = 8;
const MAX_PATHS: usize = 64;
const MAX_SURFACES: usize = 128;
const UNKNOWN_LATENCY: u64 = 0xffff;

pub(super) struct Path {
    pub(super) route: Route,
    pub(super) last_receive: Instant,
    last_send: Option<Instant>,
    /// 毫秒，未测得时为空。
    latency: Option<u64>,
    priority: u32,
    /// 外部地址变化后不再视为可用，直到重新收到报文。
    stale: bool,
}

impl Path {
    pub(super) fn expired(&self, now: Instant) -> bool {
        self.stale || now.duration_since(self.last_receive) >= PATH_EXPIRATION
    }

    /// 根节点按时延择优，久未回应的按漏掉的心跳数加权。
    pub(super) fn root_quality(&self, silent: Duration) -> u64 {
        if silent >= super::PEER_ACTIVE {
            return u64::MAX;
        }
        let missed = silent.as_secs() / (super::PEER_FULL_HELLO.as_secs() + 1) + 1;
        self.latency.unwrap_or(UNKNOWN_LATENCY) * missed
    }

    /// 官方 `Path::quality`：时延按地址范围加权，久未收到报文的路径排在后面。
    fn quality(&self, now: Instant) -> u64 {
        let age = now.duration_since(self.last_receive);
        let mut quality = self.latency.unwrap_or(UNKNOWN_LATENCY);
        if age >= PATH_ACTIVE {
            quality += UNKNOWN_LATENCY + age.min(PATH_PING * 10).as_millis() as u64;
        }
        let scope = u64::from(path_scope(self.route.endpoint.ip()));
        quality * (8 - scope) / u64::from(self.priority)
    }
}

/// 对端报告的本机外部地址。
pub(super) struct Surface {
    reporter: Address,
    route: Route,
    scope: u8,
    endpoint: SocketAddr,
    updated: Instant,
}

impl Peer {
    pub(super) fn best_path(&self, now: Instant) -> Option<&Path> {
        self.paths
            .iter()
            .filter(|path| !path.expired(now))
            .min_by_key(|path| (path.quality(now), path.route))
    }

    fn trusted(&self, now: Instant) -> bool {
        self.root
            || self
                .last_trust
                .is_some_and(|trusted| now.duration_since(trusted) < TRUST)
    }

    fn path(&mut self, route: Route) -> Option<&mut Path> {
        self.paths.iter_mut().find(|path| path.route == route)
    }
}

impl Engine {
    pub(super) fn path_allowed(&self, address: Address, endpoint: SocketAddr) -> bool {
        if endpoint.port() == 0 || path_scope(endpoint.ip()) == 0 {
            return false;
        }
        let stable = |ip: IpAddr| endpoint.ip().to_canonical() == ip.to_canonical();
        if let Some(root) = self.roots.iter().find(|r| r.identity.address == address)
            && !root.endpoints.is_empty()
            && !root.endpoints.iter().any(|e| stable(e.ip()))
        {
            return false;
        }
        // 覆盖网络内的地址不能再当作承载它的物理路径。
        !self
            .network
            .config
            .as_ref()
            .is_some_and(|config| config.assigned.iter().any(|p| p.contains(&endpoint.ip())))
    }

    /// 从 `route` 直接收到 `address` 的合法报文。只有应答能确认新路径，其他报文只触发探测。
    pub(super) fn observe_path(
        &mut self,
        address: Address,
        route: Route,
        verb: Verb,
        packet_id: u64,
        network: bool,
        now: Instant,
    ) {
        let allowed = self.path_allowed(address, route.endpoint);
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        if let Some(path) = peer.path(route) {
            path.last_receive = now;
            path.stale = false;
            peer.probes.remove(&route);
            self.push_direct_paths(address, route, true, now);
            return;
        }
        let known = peer.paths.iter().any(|path| {
            path.route.local == route.local
                && path.route.endpoint.ip() == route.endpoint.ip()
                && !path.stale
                && now.duration_since(path.last_receive) < PATH_ACTIVE
        });
        if known || !allowed {
            return;
        }
        if verb == Verb::Ok {
            if peer.paths.len() >= MAX_PATHS {
                let oldest = (0..peer.paths.len()).min_by_key(|i| peer.paths[*i].last_receive);
                peer.paths.swap_remove(oldest.unwrap());
            }
            peer.paths.push(Path {
                route,
                last_receive: now,
                last_send: None,
                latency: None,
                priority: 1,
                stale: false,
            });
            peer.probes.remove(&route);
            self.push_direct_paths(address, route, true, now);
            self.trace_learned_path(address, route, packet_id, network);
            return;
        }
        if self.probe(address, route, true, 1, now) {
            self.trace_confirming_path(address, route, packet_id, verb, network);
        }
        self.push_direct_paths(address, route, false, now);
    }

    /// 探测一条路径，返回是否实际发出。同一路径一秒内只探测一次。
    pub(super) fn probe(
        &mut self,
        address: Address,
        route: Route,
        full: bool,
        priority: u32,
        now: Instant,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(&address) else {
            return false;
        };
        peer.probes
            .retain(|_, probed| now.duration_since(*probed) <= PROBE_WINDOW);
        if peer.probes.contains_key(&route) || peer.probes.len() >= MAX_PATHS {
            return false;
        }
        peer.probes.insert(route, now);
        if full || peer.protocol < 5 {
            self.hello(address, route, priority);
            return true;
        }
        let packet = Packet::new(address, self.me(), Verb::Echo);
        self.expect(&packet, Verb::Echo, address, priority);
        self.send_via(address, packet, true, route, false);
        true
    }

    pub(super) fn expect(&mut self, packet: &Packet, verb: Verb, peer: Address, priority: u32) {
        let request = PendingRequest {
            verb: verb as u8,
            peer,
            priority,
            created: Instant::now(),
        };
        self.pending.insert(packet.id(), request);
    }

    /// 应答确认的路径采用探测时的优先级，集群重定向由此取代原路径。
    pub(super) fn confirm_path(
        &mut self,
        address: Address,
        route: Route,
        priority: u32,
        hello_sent: Option<u64>,
    ) {
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        let Some(path) = peer.path(route) else {
            return;
        };
        if let Some(sent) = hello_sent
            && let Some(latency) = now_millis().checked_sub(sent)
        {
            path.latency = Some(match path.latency {
                Some(previous) if previous < UNKNOWN_LATENCY => (previous + latency) / 2,
                _ => latency,
            });
        }
        if priority > path.priority {
            path.priority = priority;
            peer.paths.retain(|path| path.priority >= priority);
        }
    }

    pub(super) fn observe_surface(
        &mut self,
        reporter: Address,
        route: Route,
        external: SocketAddr,
        now: Instant,
    ) {
        let external = SocketAddr::new(external.ip().to_canonical(), external.port());
        let scope = path_scope(external.ip());
        if scope == 0
            || scope != path_scope(route.endpoint.ip())
            || external.is_ipv6() != route.endpoint.is_ipv6()
        {
            return;
        }
        let matches = |s: &Surface| s.reporter == reporter && s.route == route && s.scope == scope;
        let Some(surface) = self.surfaces.iter_mut().find(|s| matches(s)) else {
            if self.surfaces.len() >= MAX_SURFACES {
                let oldest = (0..self.surfaces.len()).min_by_key(|i| self.surfaces[*i].updated);
                self.surfaces.swap_remove(oldest.unwrap());
            }
            self.surfaces.push(Surface {
                reporter,
                route,
                scope,
                endpoint: external,
                updated: now,
            });
            return;
        };
        let previous = (surface.endpoint, surface.updated);
        (surface.endpoint, surface.updated) = (external, now);
        if !self.peers.get(&reporter).is_some_and(|peer| peer.root)
            || now.duration_since(previous.1) >= SURFACE_LIFETIME
            || previous.0.ip() == external.ip()
        {
            return;
        }
        // 根节点看到的外部地址变了，说明本机换了网络，原有路径需重新确认。
        self.trace_surface_reset(reporter, route.endpoint, external, scope);
        self.surfaces
            .retain(|s| matches(s) || s.scope != scope || s.route.endpoint == route.endpoint);
        let mut reset = Vec::new();
        for peer in self.peers.values_mut() {
            for path in &mut peer.paths {
                let endpoint = path.route.endpoint;
                if endpoint.is_ipv6() == external.is_ipv6() && path_scope(endpoint.ip()) == scope {
                    path.stale = true;
                    reset.push((peer.identity.address, path.route));
                }
            }
        }
        for (address, route) in reset {
            self.probe(address, route, false, 1, now);
        }
    }

    pub(super) fn trust(&mut self, address: Address, now: Instant) {
        if let Some(peer) = self.peers.get_mut(&address) {
            peer.last_trust = Some(now);
        }
    }

    // ---- 直连地址通告 ----

    fn push_direct_paths(&mut self, address: Address, route: Route, connected: bool, now: Instant) {
        let interval = match (connected, self.settings.low_bandwidth) {
            (false, _) => PUSH_INTERVAL,
            (true, false) => PUSH_INTERVAL_CONNECTED,
            (true, true) => PUSH_INTERVAL_CONNECTED * 16,
        };
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        if !peer.trusted(now)
            || peer
                .last_push
                .is_some_and(|pushed| now.duration_since(pushed) < interval)
        {
            return;
        }
        peer.last_push = Some(now);
        let mut candidates = Vec::new();
        let surfaces = self.surfaces.iter().map(|surface| surface.endpoint);
        for endpoint in self.transport.direct_paths().into_iter().chain(surfaces) {
            if endpoint.port() != 0
                && path_scope(endpoint.ip()) != 0
                && !candidates.contains(&endpoint)
            {
                candidates.push(endpoint);
            }
        }
        let mut items = Vec::new();
        let mut count = 0_u16;
        for (index, endpoint) in candidates.iter().enumerate() {
            append_direct_path(&mut items, *endpoint);
            count += 1;
            // 每个报文不超过 1200 字节，一项最多 23 字节。
            if packet::PAYLOAD + 2 + items.len() + 23 >= 1200 || index + 1 == candidates.len() {
                let mut packet = Packet::new(address, self.me(), Verb::PushDirectPaths);
                packet.push_u16(count);
                packet.push(&items);
                self.send_via(address, packet, true, route, false);
                items.clear();
                count = 0;
            }
        }
    }

    pub(super) fn handle_push_direct_paths(&mut self, route: Route, packet: &Packet, now: Instant) {
        let source = packet.source();
        let Some(peer) = self.peers.get_mut(&source) else {
            return;
        };
        let recent = peer
            .pushed_at
            .is_some_and(|pushed| now.duration_since(pushed) <= PUSH_WINDOW);
        peer.pushed = if recent { peer.pushed + 1 } else { 0 };
        peer.pushed_at = Some(now);
        if peer.pushed >= PUSH_LIMIT {
            return;
        }
        let origin = peer.path(route).map_or(1, |path| path.priority);
        let Some(paths) = parse_direct_paths(packet.payload()) else {
            return;
        };
        let mut counts = [[0_u8; 2]; 8];
        for (flags, endpoint) in paths {
            // 第一位表示不要联系该地址。
            if flags & 0x01 != 0 || !self.path_allowed(source, endpoint) {
                continue;
            }
            let target = Route {
                local: route.local,
                endpoint,
            };
            if flags & 0x02 != 0 {
                self.trace_redirected(source, target);
                self.probe(source, target, true, origin + 2, now);
                continue;
            }
            let active = self.peers[&source].paths.iter().any(|path| {
                path.route.endpoint == endpoint
                    && now.duration_since(path.last_receive) < PATH_ACTIVE
            });
            let count = &mut counts[usize::from(path_scope(endpoint.ip()))]
                [usize::from(endpoint.is_ipv6())];
            if active || *count >= PUSH_PER_SCOPE {
                continue;
            }
            *count += 1;
            self.probe(source, target, false, 1, now);
        }
    }

    // ---- 保活 ----

    /// 活跃对端每 14 秒探测一次路径，每分钟发一次完整 HELLO，维持 NAT 映射。
    pub(super) fn maintain_paths(&mut self, contact: bool, now: Instant) {
        self.surfaces
            .retain(|surface| now.duration_since(surface.updated) < SURFACE_LIFETIME);
        let low_bandwidth = self.settings.low_bandwidth;
        let mut due = Vec::new();
        for peer in self.peers.values_mut() {
            peer.paths
                .retain(|path| now.duration_since(path.last_receive) < PATH_EXPIRATION);
            if peer.root {
                continue;
            }
            let highest = peer.paths.iter().map(|path| path.priority).max();
            peer.paths.retain(|path| Some(path.priority) == highest);
            let active = peer
                .last_nontrivial
                .is_some_and(|t| now.duration_since(t) < super::PEER_ACTIVE);
            if !active || (low_bandwidth && !contact) {
                continue;
            }
            let full = peer
                .last_full_hello
                .is_none_or(|t| now.duration_since(t) >= super::PEER_FULL_HELLO);
            if full {
                peer.last_full_hello = Some(now);
            }
            for path in &mut peer.paths {
                let idle = path
                    .last_send
                    .is_none_or(|t| now.duration_since(t) >= PATH_PING);
                if full || idle {
                    due.push((peer.identity.address, path.route, full));
                }
            }
        }
        for (address, route, full) in due {
            if full {
                self.hello(address, route, 0);
            } else {
                self.probe(address, route, false, 1, now);
            }
        }
    }

    pub(super) fn note_send(&mut self, address: Address, route: Route, now: Instant) {
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        for path in &mut peer.paths {
            if path.route == route
                || (route.local == ANY_SOCKET && path.route.endpoint == route.endpoint)
            {
                path.last_send = Some(now);
            }
        }
    }
}

fn append_direct_path(items: &mut Vec<u8>, endpoint: SocketAddr) {
    items.extend_from_slice(&[0; 3]);
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            items.extend_from_slice(&[4, 6]);
            items.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            items.extend_from_slice(&[6, 18]);
            items.extend_from_slice(&ip.octets());
        }
    }
    items.extend_from_slice(&endpoint.port().to_be_bytes());
}

fn parse_direct_paths(payload: &[u8]) -> Option<Vec<(u8, SocketAddr)>> {
    let (count, mut rest) = payload.split_first_chunk::<2>()?;
    let mut paths = Vec::new();
    for _ in 0..u16::from_be_bytes(*count) {
        let ([flags, high, low], next) = rest.split_first_chunk::<3>()?;
        let next = next.get(usize::from(u16::from_be_bytes([*high, *low]))..)?;
        let ([kind, length], next) = next.split_first_chunk::<2>()?;
        let (address, next) = next.split_at_checked(usize::from(*length))?;
        rest = next;
        let (ip, port): (IpAddr, _) = match (kind, address) {
            (4, [ip @ .., high, low]) if ip.len() == 4 => (
                <[u8; 4]>::try_from(ip).unwrap().into(),
                u16::from_be_bytes([*high, *low]),
            ),
            (6, [ip @ .., high, low]) if ip.len() == 16 => (
                <[u8; 16]>::try_from(ip).unwrap().into(),
                u16::from_be_bytes([*high, *low]),
            ),
            _ => continue,
        };
        let endpoint = SocketAddr::new(ip.to_canonical(), port);
        if port != 0 && path_scope(endpoint.ip()) != 0 {
            paths.push((*flags, endpoint));
        }
    }
    Some(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_paths_survive_a_round_trip() {
        let endpoints: [SocketAddr; 2] = [
            "203.0.114.9:9993".parse().unwrap(),
            "[2606:4700::1]:443".parse().unwrap(),
        ];
        let mut payload = vec![0, 3];
        for endpoint in endpoints {
            append_direct_path(&mut payload, endpoint);
        }
        // 未知地址类型连同扩展一起跳过。
        payload.extend_from_slice(&[2, 0, 1, 0xff, 9, 1, 0]);
        assert_eq!(
            parse_direct_paths(&payload).unwrap(),
            endpoints.map(|endpoint| (0, endpoint))
        );
        for end in 0..payload.len() {
            assert!(parse_direct_paths(&payload[..end]).is_none());
        }
    }

    #[test]
    fn a_measured_public_path_beats_a_silent_private_one() {
        let now = Instant::now() + Duration::from_secs(60);
        let path = |endpoint: &str, age, latency| Path {
            route: Route::any(endpoint.parse().unwrap()),
            last_receive: now - Duration::from_secs(age),
            last_send: None,
            latency,
            priority: 1,
            stale: false,
        };
        let public = path("8.8.8.8:1", 1, Some(20));
        assert!(public.quality(now) < path("10.0.0.1:1", 30, Some(1)).quality(now));
        assert!(path("10.0.0.1:1", 1, Some(20)).quality(now) < public.quality(now));
        assert!(public.quality(now) < path("8.8.4.4:1", 1, None).quality(now));
    }
}
