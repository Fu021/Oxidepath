//! Ethernet emulation between the userspace IP stack and the ZeroTier network.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use ipnet::IpNet;

use super::netconf::{FLAG_ENABLE_BROADCAST, NetworkConfig, Route};

pub(super) const ETHER_IPV4: u16 = 0x0800;
pub(super) const ETHER_ARP: u16 = 0x0806;
pub(super) const ETHER_IPV6: u16 = 0x86dd;
pub(super) const BROADCAST: u64 = 0xffff_ffff_ffff;
const FLAG_NDP_EMULATION: u64 = 0x04;
const REQUEST_PERIOD: Duration = Duration::from_secs(1);
const REFRESH_AFTER: Duration = Duration::from_secs(600);
const DELAY_PROBE: Duration = Duration::from_secs(5);
const MAX_PROBES: u32 = 3;
const PENDING_EXPIRATION: Duration = Duration::from_secs(10);
const MAX_PENDING_DESTINATIONS: usize = 256;
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// An Ethernet frame on the virtual network.
pub(super) struct Frame {
    pub(super) destination: u64,
    pub(super) source: u64,
    pub(super) ether_type: u16,
    pub(super) payload: Vec<u8>,
}

pub(super) fn mac_for(address: u64, network: u64) -> u64 {
    let mut mac = (first_octet(network) as u64) << 40 | (address & 0xff_ffff_ffff);
    mac ^= ((network >> 8) & 0xff) << 32;
    mac ^= ((network >> 16) & 0xff) << 24;
    mac ^= ((network >> 24) & 0xff) << 16;
    mac ^= ((network >> 32) & 0xff) << 8;
    mac ^= (network >> 40) & 0xff;
    mac & BROADCAST
}

pub(super) fn address_for(mac: u64, network: u64) -> u64 {
    let mut address = mac & 0xff_ffff_ffff;
    address ^= ((network >> 8) & 0xff) << 32;
    address ^= ((network >> 16) & 0xff) << 24;
    address ^= ((network >> 24) & 0xff) << 16;
    address ^= ((network >> 32) & 0xff) << 8;
    address ^= (network >> 40) & 0xff;
    address & 0xff_ffff_ffff
}

pub(super) fn first_octet(network: u64) -> u8 {
    match (network as u8 & 0xfe) | 0x02 {
        0x52 => 0x32,
        octet => octet,
    }
}

pub(super) fn is_multicast(mac: u64) -> bool {
    mac & 0x0100_0000_0000 != 0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Reachable,
    Delay,
    Probe,
}

struct Neighbor {
    mac: u64,
    state: State,
    deadline: Instant,
    probes: u32,
}

struct Pending {
    created: Instant,
    requested: Option<Instant>,
    source: Option<IpAddr>,
    ether_type: u16,
    packets: Vec<Vec<u8>>,
    bytes: usize,
}

pub(super) struct Link {
    network: u64,
    mac: u64,
    node: u64,
    assigned: Vec<IpNet>,
    routes: Vec<Route>,
    mtu: u32,
    flags: u64,
    multicast_limit: u32,
    neighbors: HashMap<IpAddr, Neighbor>,
    pending: HashMap<IpAddr, Pending>,
    pending_bytes: usize,
}

impl Link {
    pub(super) fn new(network: u64, node: u64) -> Self {
        Self {
            network,
            node,
            mac: mac_for(node, network),
            assigned: Vec::new(),
            routes: Vec::new(),
            mtu: 0,
            flags: 0,
            multicast_limit: 0,
            neighbors: HashMap::new(),
            pending: HashMap::new(),
            pending_bytes: 0,
        }
    }

    pub(super) fn configured(&self) -> bool {
        !self.assigned.is_empty()
    }

    pub(super) fn apply(&mut self, config: &NetworkConfig, mtu: u32) {
        let mut assigned: Vec<IpNet> = Vec::new();
        for net in &config.assigned {
            if !assigned.contains(net) {
                assigned.push(*net);
            }
        }
        self.routes = config
            .routes
            .iter()
            .filter(|route| {
                !assigned.iter().any(|local| {
                    local.addr().is_ipv4() == route.target.addr().is_ipv4()
                        && local.prefix_len() == route.target.prefix_len()
                        && route.target.contains(&local.addr())
                })
            })
            .filter_map(|route| {
                let mut route = route.clone();
                if let Some(via) = route.via {
                    if via.is_unspecified() {
                        route.via = None;
                    } else if via.is_ipv4() != route.target.addr().is_ipv4()
                        || via.is_multicast()
                        || via.is_loopback()
                        || assigned.iter().any(|local| local.addr() == via)
                    {
                        return None;
                    }
                }
                Some(route)
            })
            .collect();
        self.assigned = assigned;
        self.mtu = mtu;
        self.flags = config.flags;
        self.multicast_limit = config.multicast_limit;
    }

    fn route_for(&self, destination: IpAddr) -> Option<IpAddr> {
        let mut best: Option<(u8, u16, IpAddr)> = None;
        for route in &self.routes {
            if route.target.addr().is_ipv4() != destination.is_ipv4()
                || !route.target.contains(&destination)
            {
                continue;
            }
            let bits = route.target.prefix_len();
            if best.is_none_or(|(b, m, _)| bits > b || (bits == b && route.metric < m)) {
                best = Some((bits, route.metric, route.via.unwrap_or(destination)));
            }
        }
        for net in &self.assigned {
            if net.addr().is_ipv4() == destination.is_ipv4()
                && net.contains(&destination)
                && best.is_none_or(|(b, _, _)| net.prefix_len() > b)
            {
                best = Some((net.prefix_len(), u16::MAX, destination));
            }
        }
        best.map(|(_, _, hop)| hop)
    }

    fn local_for(&self, target: IpAddr) -> Option<IpAddr> {
        let family: Vec<_> = self
            .assigned
            .iter()
            .filter(|n| n.addr().is_ipv4() == target.is_ipv4())
            .collect();
        family
            .iter()
            .find(|n| n.contains(&target))
            .or(family.first())
            .map(|n| n.addr())
    }

    fn is_broadcast(&self, address: IpAddr) -> bool {
        let IpAddr::V4(v4) = address else {
            return false;
        };
        v4.is_broadcast()
            || self.assigned.iter().any(|net| match net {
                IpNet::V4(net) => net.prefix_len() < 31 && net.broadcast() == v4,
                _ => false,
            })
    }

    /// Mirrors the reference destination check used before each dial.
    pub(super) fn validate(&self, destination: IpAddr) -> Result<IpAddr, String> {
        if !self.configured() {
            return Err("ZeroTier IP link is not configured".into());
        }
        let destination = match destination {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(destination, IpAddr::V4),
            other => other,
        };
        let mut hop = destination;
        if destination.is_multicast() {
            if let IpAddr::V6(v6) = destination
                && v6.octets()[1] & 0x0f == 1
            {
                return Err("IPv6 interface-local multicast cannot leave the host".into());
            }
            if self.multicast_limit == 0 {
                return Err("ZeroTier network has multicast disabled".into());
            }
        } else if self.is_broadcast(destination) {
            if self.flags & FLAG_ENABLE_BROADCAST == 0 {
                return Err("ZeroTier network has broadcast disabled".into());
            }
            if self.multicast_limit == 0 {
                return Err("ZeroTier network has multicast disabled".into());
            }
        } else {
            hop = self.route_for(destination).ok_or_else(|| {
                format!("destination {destination} is outside ZeroTier managed routes")
            })?;
        }
        self.local_for(hop).ok_or_else(|| {
            format!(
                "ZeroTier network has no managed {} address",
                if hop.is_ipv4() { "IPv4" } else { "IPv6" }
            )
        })
    }

    fn frame(&self, destination: u64, ether_type: u16, payload: Vec<u8>) -> Frame {
        Frame {
            destination,
            source: self.mac,
            ether_type,
            payload,
        }
    }

    /// An IP packet from the stack becomes zero or more frames.
    pub(super) fn write(&mut self, packet: Vec<u8>, now: Instant) -> Vec<Frame> {
        if !self.configured()
            || packet.len() < 20
            || (self.mtu != 0 && packet.len() > self.mtu as usize)
        {
            return Vec::new();
        }
        let (source, destination, ether_type) = match packet[0] >> 4 {
            4 => (
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                ETHER_IPV4,
            ),
            6 if packet.len() >= 40 => (
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24]).unwrap(),
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).unwrap(),
                )),
                ETHER_IPV6,
            ),
            _ => return Vec::new(),
        };
        if destination.is_multicast() {
            if self.validate(destination).is_err() {
                return Vec::new();
            }
            let mac = match destination {
                IpAddr::V4(v4) => 0x0100_5e00_0000 | (u32::from(v4) & 0x7f_ffff) as u64,
                IpAddr::V6(v6) => {
                    0x3333_0000_0000
                        | u32::from_be_bytes(v6.octets()[12..].try_into().unwrap()) as u64
                }
            };
            return vec![self.frame(mac, ether_type, packet)];
        }
        if self.is_broadcast(destination) {
            if self.validate(destination).is_err() {
                return Vec::new();
            }
            return vec![self.frame(BROADCAST, ether_type, packet)];
        }
        let Some(hop) = self.route_for(destination) else {
            return Vec::new();
        };
        if let Some(mac) = self.managed_ipv6_mac(hop) {
            return vec![self.frame(mac, ether_type, packet)];
        }
        self.clean(now);
        if let Some((mac, probe)) = self.neighbor_for_send(hop, now) {
            let mut frames = vec![self.frame(mac, ether_type, packet)];
            if probe {
                frames.extend(self.probe(Some(source), hop, mac));
            }
            return frames;
        }
        if self.pending.len() >= MAX_PENDING_DESTINATIONS && !self.pending.contains_key(&hop) {
            return Vec::new();
        }
        if self.pending_bytes + packet.len() > MAX_PENDING_BYTES {
            return Vec::new();
        }
        self.pending_bytes += packet.len();
        let pending = self.pending.entry(hop).or_insert_with(|| Pending {
            created: now,
            requested: None,
            source: Some(source),
            ether_type,
            packets: Vec::new(),
            bytes: 0,
        });
        pending.bytes += packet.len();
        pending.packets.push(packet);
        let request = pending
            .requested
            .is_none_or(|at| now.duration_since(at) >= REQUEST_PERIOD);
        if request {
            pending.requested = Some(now);
            return self.probe(Some(source), hop, 0).into_iter().collect();
        }
        Vec::new()
    }

    fn managed_ipv6_mac(&self, address: IpAddr) -> Option<u64> {
        let IpAddr::V6(v6) = address else {
            return None;
        };
        if self.flags & FLAG_NDP_EMULATION == 0 {
            return None;
        }
        let octets = v6.octets();
        for net in &self.assigned {
            if !net.addr().is_ipv6() || !net.contains(&address) {
                continue;
            }
            let node = match net.prefix_len() {
                // RFC4193：fd + 网络 ID + 9993 + 节点地址。
                88 if octets[0] == 0xfd
                    && octets[1..9] == self.network.to_be_bytes()
                    && octets[9..11] == [0x99, 0x93] =>
                {
                    Some(octets[11..16].iter().fold(0u64, |v, b| v << 8 | *b as u64))
                }
                // 6PLANE：fc + 网络 ID 折叠的 32 位 + 节点地址。
                40 => {
                    let hashed = (self.network >> 32) as u32 ^ self.network as u32;
                    (octets[0] == 0xfc && octets[1..5] == hashed.to_be_bytes())
                        .then(|| octets[5..10].iter().fold(0u64, |v, b| v << 8 | *b as u64))
                }
                _ => None,
            };
            if let Some(node) = node.filter(|n| *n != 0 && *n >> 32 != 0xff) {
                return Some(mac_for(node, self.network));
            }
        }
        None
    }

    fn neighbor_for_send(&mut self, address: IpAddr, now: Instant) -> Option<(u64, bool)> {
        let entry = self.neighbors.get_mut(&address)?;
        if entry.state == State::Reachable {
            if now >= entry.deadline {
                entry.state = State::Delay;
                entry.deadline = now + DELAY_PROBE;
            }
            return Some((entry.mac, false));
        }
        if now < entry.deadline {
            return Some((entry.mac, false));
        }
        if entry.state == State::Probe && entry.probes >= MAX_PROBES {
            self.neighbors.remove(&address);
            return None;
        }
        entry.state = State::Probe;
        entry.probes += 1;
        entry.deadline = now + REQUEST_PERIOD;
        Some((entry.mac, true))
    }

    fn probe(&self, source: Option<IpAddr>, target: IpAddr, destination: u64) -> Option<Frame> {
        let local = source
            .filter(|s| self.assigned.iter().any(|n| n.addr() == *s))
            .or_else(|| self.local_for(target))?;
        match (local, target) {
            (IpAddr::V4(local), IpAddr::V4(target)) => {
                let mut arp = vec![0u8; 28];
                arp[..8].copy_from_slice(&[0, 1, 0x08, 0, 6, 4, 0, 1]);
                arp[8..14].copy_from_slice(&self.mac.to_be_bytes()[2..]);
                arp[14..18].copy_from_slice(&local.octets());
                arp[24..28].copy_from_slice(&target.octets());
                let destination = if destination == 0 {
                    BROADCAST
                } else {
                    destination
                };
                Some(self.frame(destination, ETHER_ARP, arp))
            }
            (IpAddr::V6(local), IpAddr::V6(target)) => {
                let (to, mac) = if destination == 0 {
                    let solicited = solicited_node(target);
                    (
                        solicited,
                        0x3333_0000_0000
                            | u32::from_be_bytes(solicited.octets()[12..].try_into().unwrap())
                                as u64,
                    )
                } else {
                    (target, destination)
                };
                let mut icmp = vec![0u8; 32];
                icmp[0] = 135;
                icmp[8..24].copy_from_slice(&target.octets());
                icmp[24] = 1;
                icmp[25] = 1;
                icmp[26..32].copy_from_slice(&self.mac.to_be_bytes()[2..]);
                Some(self.frame(mac, ETHER_IPV6, icmpv6_packet(local, to, icmp)))
            }
            _ => None,
        }
    }

    fn learn(&mut self, address: IpAddr, mac: u64, now: Instant) -> Vec<Frame> {
        if address.is_unspecified() || address.is_multicast() || mac == 0 || is_multicast(mac) {
            return Vec::new();
        }
        self.neighbors.insert(
            address,
            Neighbor {
                mac,
                state: State::Reachable,
                deadline: now + REFRESH_AFTER,
                probes: 0,
            },
        );
        let Some(pending) = self.pending.remove(&address) else {
            return Vec::new();
        };
        self.pending_bytes -= pending.bytes;
        pending
            .packets
            .into_iter()
            .map(|p| self.frame(mac, pending.ether_type, p))
            .collect()
    }

    /// A frame for this node: an IP packet for the stack plus any replies.
    pub(super) fn handle(&mut self, frame: Frame, now: Instant) -> (Option<Vec<u8>>, Vec<Frame>) {
        match frame.ether_type {
            ETHER_ARP => (None, self.handle_arp(&frame, now)),
            ETHER_IPV6 => match self.handle_ndp(&frame, now) {
                Some(replies) => (None, replies),
                None => (Some(frame.payload), Vec::new()),
            },
            ETHER_IPV4 => (Some(frame.payload), Vec::new()),
            _ => (None, Vec::new()),
        }
    }

    fn handle_arp(&mut self, frame: &Frame, now: Instant) -> Vec<Frame> {
        let p = &frame.payload;
        if p.len() < 28 || p[..6] != [0, 1, 0x08, 0, 6, 4] {
            return Vec::new();
        }
        let operation = u16::from_be_bytes([p[6], p[7]]);
        let sender_mac = mac_from(&p[8..14]);
        if !(1..=2).contains(&operation) || sender_mac != frame.source {
            return Vec::new();
        }
        let sender = IpAddr::V4(Ipv4Addr::new(p[14], p[15], p[16], p[17]));
        let target = IpAddr::V4(Ipv4Addr::new(p[24], p[25], p[26], p[27]));
        let mut out = self.learn(sender, sender_mac, now);
        if operation == 1 && self.assigned.iter().any(|n| n.addr() == target) {
            let mut reply = p[..8].to_vec();
            reply[7] = 2;
            reply.extend_from_slice(&self.mac.to_be_bytes()[2..]);
            reply.extend_from_slice(&p[24..28]);
            reply.extend_from_slice(&p[8..14]);
            reply.extend_from_slice(&p[14..18]);
            out.push(self.frame(sender_mac, ETHER_ARP, reply));
        }
        out
    }

    /// Neighbor discovery; `None` when the packet is ordinary IPv6 traffic.
    fn handle_ndp(&mut self, frame: &Frame, now: Instant) -> Option<Vec<Frame>> {
        let packet = &frame.payload;
        if packet.len() < 48
            || packet[0] >> 4 != 6
            || packet[6] != 58
            || !matches!(packet[40], 135 | 136)
        {
            return None;
        }
        let icmp = &packet[40..];
        let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
        let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
        if packet[7] != 255
            || icmp[1] != 0
            || icmp.len() < 24
            || icmpv6_checksum(source, destination, icmp) != 0
        {
            return Some(Vec::new());
        }
        let target = Ipv6Addr::from(<[u8; 16]>::try_from(&icmp[8..24]).unwrap());
        let option = |wanted: u8| -> Option<Option<u64>> {
            let mut options = &icmp[24..];
            let mut found = None;
            while !options.is_empty() {
                let length = *options.get(1)? as usize * 8;
                if length == 0 || length > options.len() {
                    return None;
                }
                if options[0] == wanted {
                    if length != 8 || found.is_some() {
                        return None;
                    }
                    let mac = mac_from(&options[2..8]);
                    if mac == 0 || is_multicast(mac) {
                        return None;
                    }
                    found = Some(mac);
                }
                options = &options[length..];
            }
            Some(found)
        };
        if target.is_unspecified() || target.is_multicast() {
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        if icmp[0] == 135 {
            let Some(mac) = option(1) else {
                return Some(out);
            };
            if source.is_unspecified() {
                if mac.is_some() || destination != solicited_node(target) {
                    return Some(out);
                }
            } else {
                if source.is_multicast()
                    || source.is_loopback()
                    || (destination != target && destination != solicited_node(target))
                {
                    return Some(out);
                }
                if mac.is_some_and(|m| m != frame.source) {
                    return Some(out);
                }
                out = self.learn(IpAddr::V6(source), frame.source, now);
            }
            if self.assigned.iter().any(|n| n.addr() == IpAddr::V6(target)) {
                let (to, to_mac, flags) = if source.is_unspecified() {
                    let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
                    (all, 0x3333_0000_0001, 0x2000_0000u32)
                } else {
                    (source, frame.source, 0x6000_0000u32)
                };
                let mut reply = vec![0u8; 32];
                reply[0] = 136;
                reply[4..8].copy_from_slice(&flags.to_be_bytes());
                reply[8..24].copy_from_slice(&target.octets());
                reply[24] = 2;
                reply[25] = 1;
                reply[26..32].copy_from_slice(&self.mac.to_be_bytes()[2..]);
                out.push(self.frame(to_mac, ETHER_IPV6, icmpv6_packet(target, to, reply)));
            }
            return Some(out);
        }
        if source.is_unspecified() || source.is_multicast() || source.is_loopback() {
            return Some(out);
        }
        let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        if destination.is_unspecified() || (destination.is_multicast() && destination != all_nodes)
        {
            return Some(out);
        }
        let flags = u32::from_be_bytes(icmp[4..8].try_into().unwrap());
        if flags & 0x4000_0000 != 0 && destination.is_multicast() {
            return Some(out);
        }
        match option(2) {
            Some(Some(mac)) if mac != frame.source => Some(out),
            Some(_) => {
                let known = self.neighbors.get(&IpAddr::V6(target)).map(|n| n.mac);
                if flags & 0x2000_0000 == 0 && known.is_some_and(|m| m != frame.source) {
                    return Some(out);
                }
                Some(self.learn(IpAddr::V6(target), frame.source, now))
            }
            None => Some(out),
        }
    }

    fn clean(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| now.duration_since(p.created) >= PENDING_EXPIRATION)
            .map(|(a, _)| *a)
            .collect();
        for address in expired {
            if let Some(p) = self.pending.remove(&address) {
                self.pending_bytes -= p.bytes;
            }
        }
    }

    /// Periodic neighbor requests for queued packets and stale entries.
    pub(super) fn tick(&mut self, now: Instant) -> Vec<Frame> {
        if !self.configured() {
            return Vec::new();
        }
        self.clean(now);
        let mut requests = Vec::new();
        for (address, pending) in &mut self.pending {
            if pending
                .requested
                .is_none_or(|at| now.duration_since(at) >= REQUEST_PERIOD)
            {
                pending.requested = Some(now);
                requests.push((pending.source, *address, 0));
            }
        }
        let stale: Vec<_> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state != State::Reachable)
            .map(|(a, _)| *a)
            .collect();
        for address in stale {
            if let Some((mac, true)) = self.neighbor_for_send(address, now) {
                requests.push((None, address, mac));
            }
        }
        requests
            .into_iter()
            .filter_map(|(source, target, mac)| self.probe(source, target, mac))
            .collect()
    }

    pub(super) fn node(&self) -> u64 {
        self.node
    }
}

pub(super) fn mac_from(bytes: &[u8]) -> u64 {
    bytes.iter().take(6).fold(0, |v, b| v << 8 | *b as u64)
}

fn solicited_node(address: Ipv6Addr) -> Ipv6Addr {
    let o = address.octets();
    let mut m = [0u8; 16];
    m[0] = 0xff;
    m[1] = 0x02;
    m[11] = 0x01;
    m[12] = 0xff;
    m[13..].copy_from_slice(&o[13..]);
    Ipv6Addr::from(m)
}

fn icmpv6_checksum(source: Ipv6Addr, destination: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut add = |data: &[u8]| {
        for chunk in data.chunks(2) {
            sum += u32::from(chunk[0]) << 8 | chunk.get(1).copied().map_or(0, u32::from);
        }
    };
    add(&source.octets());
    add(&destination.octets());
    let length = payload.len() as u32;
    add(&length.to_be_bytes());
    add(&[0, 58]);
    add(payload);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmpv6_packet(source: Ipv6Addr, destination: Ipv6Addr, icmp: Vec<u8>) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 255;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet.extend_from_slice(&icmp);
    let checksum = icmpv6_checksum(source, destination, &packet[40..]);
    packet[42..44].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_round_trips_address() {
        let network = 0x8056_c2e2_1c00_0001;
        let mac = mac_for(0x00ce_995e_c362, network);
        assert_eq!(mac >> 40, first_octet(network) as u64);
        assert_eq!(address_for(mac, network), 0x00ce_995e_c362);
    }
}
