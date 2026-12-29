//! JLS fallback uses an Inner UDP session so that both rules and a named
//! upstream proxy apply before the first datagram leaves the listener.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

use quinn_jls::{EndpointConfig, crypto::JlsDatagram};
use tokio::{net::UdpSocket, sync::mpsc};

use super::{Manager, Peer, Snapshot, Target, Upstream, socks5_udp};
use crate::inbound::{Listener, tunnel::parse_target};

const PROBES: usize = 64;
const FORWARDS: usize = 256;
const PER_IP: usize = 16;

#[derive(Clone, Hash, PartialEq, Eq)]
enum Probe {
    Path(SocketAddr),
    Version(SocketAddr, u32, Vec<u8>),
}

impl Probe {
    fn parse(remote: SocketAddr, data: &[u8], version: u32) -> Option<Self> {
        let destination_len = usize::from(*data.get(5)?);
        let source_len = usize::from(*data.get(6 + destination_len)?);
        let start = 7 + destination_len;
        Some(Self::Version(
            remote,
            version,
            data.get(start..start + source_len)?.to_vec(),
        ))
    }
}

fn long_version(data: &[u8]) -> Option<u32> {
    if data.first()? & 0x80 == 0 {
        return None;
    }
    Some(u32::from_be_bytes(data.get(1..5)?.try_into().ok()?))
}

struct Bucket {
    rate: f64,
    burst: f64,
    available: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst,
            available: burst,
            last: Instant::now(),
        }
    }

    fn bandwidth(bits: u64) -> Self {
        let rate = bits as f64 / 8.0;
        Self::new(rate, (rate * 0.01).max(1452.0))
    }

    fn allow(&mut self, size: usize) -> bool {
        if self.rate == 0.0 {
            return true;
        }
        let now = Instant::now();
        self.available = (self.available + now.duration_since(self.last).as_secs_f64() * self.rate)
            .min(self.burst);
        self.last = now;
        if self.available < size as f64 {
            return false;
        }
        self.available -= size as f64;
        true
    }
}

#[derive(Default)]
enum PathState {
    #[default]
    Initial,
    Replied,
    FollowUp,
}

struct Route {
    path: PathState,
    sender: mpsc::Sender<socks5_udp::Packet>,
    limit: Bucket,
    created: Instant,
}

impl Route {
    fn send(&mut self, target: &Target, packet: &[u8], captured: bool) {
        // The initial batch captured before opening the upstream is replayed in full.
        if !captured && !self.limit.allow(packet.len()) {
            return;
        }
        let Ok(slot) = self.sender.try_reserve() else {
            return;
        };
        slot.send(socks5_udp::Packet {
            target: target.clone(),
            payload: packet.to_vec(),
        });
        if matches!(self.path, PathState::Replied) {
            self.path = PathState::FollowUp;
        }
    }
}

struct Routes {
    probes: HashMap<Probe, Route>,
    active: HashMap<SocketAddr, Route>,
    probe_rate: Bucket,
    forward_rate: Bucket,
}

impl Routes {
    fn reserve_forward(&mut self, remote: SocketAddr) -> bool {
        self.active.retain(|_, route| !route.sender.is_closed());
        self.active.len() < FORWARDS
            && !self.active.contains_key(&remote)
            && self
                .active
                .keys()
                .filter(|addr| addr.ip() == remote.ip())
                .count()
                < PER_IP
            && self.forward_rate.allow(1)
    }

    fn reserve_probe(&mut self, key: &Probe) -> bool {
        if !self.probe_rate.allow(1) {
            return false;
        }
        self.probes.retain(|_, route| !route.sender.is_closed());
        let same_ip = |candidate: &Probe| {
            matches!((key, candidate),
            (Probe::Path(a), Probe::Path(b)) if a.ip() == b.ip())
        };
        let at_ip_limit = matches!(key, Probe::Path(_))
            && self.probes.keys().filter(|k| same_ip(k)).count() >= PER_IP;
        if (at_ip_limit || self.probes.len() >= PROBES)
            && let Some((oldest, _)) = self
                .probes
                .iter()
                .filter(|(k, _)| !at_ip_limit || same_ip(k))
                .min_by_key(|(_, route)| route.created)
        {
            self.probes.remove(&oldest.clone());
        }
        true
    }
}

pub(super) fn install(
    config: &mut EndpointConfig,
    versions: Vec<u32>,
    upstream: &Upstream,
    socket: Arc<UdpSocket>,
) -> mpsc::Receiver<Forward> {
    let target = parse_target(upstream.addr.trim());
    let proxy: Arc<str> = upstream.proxy.as_str().into();
    let rate = upstream.rate_limit;
    let (open, receiver) = mpsc::channel(PROBES + FORWARDS);
    let table = Arc::new(Mutex::new(Routes {
        probes: HashMap::new(),
        active: HashMap::new(),
        probe_rate: Bucket::new(64.0, 64.0),
        forward_rate: Bucket::new(64.0, 64.0),
    }));
    config.jls_forward(move |remote, data, stage| {
        let rejected = stage == JlsDatagram::Rejected;
        let mut routes = table.lock().unwrap();
        if let Some(route) = routes.active.get_mut(&remote)
            && !route.sender.is_closed()
            && let Some(target) = &target
        {
            route.send(target, data, rejected);
            return true;
        }
        let probe = if rejected {
            None
        } else if let Some(version) = long_version(data) {
            if version == 0 {
                return true;
            }
            let supported = versions.contains(&version) && data[0] & 0x40 != 0;
            if supported && routes.probes.is_empty() {
                return false;
            }
            let Some(key) = Probe::parse(remote, data, version) else {
                return !supported;
            };
            if supported && routes.probes.get(&key).is_none_or(|r| r.sender.is_closed()) {
                return false;
            }
            Some(key)
        } else {
            let Some(first) = data.first() else {
                return false;
            };
            let path = Probe::Path(remote);
            if first & 0x80 != 0
                || (stage == JlsDatagram::Received
                    && first & 0x40 != 0
                    && routes
                        .probes
                        .get(&path)
                        .is_none_or(|r| r.sender.is_closed()))
            {
                return false;
            }
            Some(path)
        };
        let Some(target) = &target else { return true };
        if let Some(key) = &probe {
            if let Some(route) = routes.probes.get_mut(key)
                && !route.sender.is_closed()
            {
                route.send(target, data, false);
                return true;
            }
            if !routes.reserve_probe(key) {
                return true;
            }
        } else if !routes.reserve_forward(remote) {
            return true;
        }
        let (sender, packets) = mpsc::channel(32);
        let mut route = Route {
            path: PathState::Initial,
            sender,
            limit: Bucket::bandwidth(rate),
            created: Instant::now(),
        };
        route.send(target, data, true);
        let forward = Forward {
            packets,
            proxy: proxy.clone(),
            reply: Reply {
                owner: route.sender.downgrade(),
                remote,
                expected: target
                    .host
                    .parse()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, target.port)),
                probe: probe.clone(),
                socket: socket.clone(),
                table: table.clone(),
                limit: Bucket::bandwidth(rate),
            },
        };
        if open.try_send(forward).is_ok() {
            if let Some(key) = probe {
                routes.probes.insert(key, route);
            } else {
                routes.active.insert(remote, route);
            }
        }
        true
    });
    receiver
}

pub(super) struct Forward {
    packets: mpsc::Receiver<socks5_udp::Packet>,
    proxy: Arc<str>,
    reply: Reply,
}

impl Forward {
    pub(super) async fn run(self, snapshot: Arc<Snapshot>, manager: Arc<Manager>) {
        let unspecified = ([0, 0, 0, 0], 0).into();
        let peer = Peer {
            accepted_tcp: false,
            source: unspecified,
            inbound: unspecified,
            dscp: 0,
            listener: Listener::Inner(self.proxy),
        };
        socks5_udp::run_session(
            self.packets,
            self.reply,
            &snapshot,
            &peer,
            &manager,
            ("Inner", ""),
        )
        .await;
    }
}

struct Reply {
    owner: mpsc::WeakSender<socks5_udp::Packet>,
    remote: SocketAddr,
    expected: Option<SocketAddr>,
    probe: Option<Probe>,
    socket: Arc<UdpSocket>,
    table: Arc<Mutex<Routes>>,
    limit: Bucket,
}

impl socks5_udp::DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        if self.expected.is_some_and(|expected| expected != source) {
            return;
        }
        // An evicted probe may still have a pending read. Never let that
        // response promote a newer mapping with the same key.
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let allowed = self.limit.allow(payload.len());
        let Some(key) = &self.probe else {
            if allowed {
                let _ = self.socket.send_to(payload, self.remote).await;
            }
            return;
        };
        // Wait outside the table lock. Record successful path responses and
        // promotions before accepting a follow-up datagram on another worker.
        if allowed && self.socket.writable().await.is_err() {
            return;
        }
        let mut routes = self.table.lock().unwrap();
        let Some(route) = routes.probes.get_mut(key) else {
            return;
        };
        if !owner.same_channel(&route.sender) {
            return;
        }
        let relayed = allowed && self.socket.try_send_to(payload, self.remote).is_ok();
        match key {
            // A version list must leave a new authenticated Initial free
            // to use the same remote address.
            Probe::Version(..) if long_version(payload) == Some(0) => {}
            // Path validation needs a full response-driven round trip.
            Probe::Path(_) if !relayed => {}
            Probe::Path(_) if !matches!(route.path, PathState::FollowUp) => {
                route.path = PathState::Replied;
            }
            _ => {
                if let Some(route) = routes.probes.remove(key)
                    && routes.reserve_forward(self.remote)
                {
                    routes.active.insert(self.remote, route);
                }
                self.probe = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_uses_source_id_only_and_rejects_truncated_ids() {
        let remote = ([127, 0, 0, 1], 12345).into();
        let packet = b"\xc0\0\0\0\x02\x03abc\x02de";
        for len in 0..packet.len() {
            assert!(Probe::parse(remote, &packet[..len], 2).is_none());
        }
        let key = Probe::parse(remote, packet, 2).unwrap();
        let new_dest = b"\xc0\0\0\0\x02\x01z\x02de";
        assert!(Some(&key) == Probe::parse(remote, new_dest, 2).as_ref());
        assert!(Some(&key) != Probe::parse(remote, packet, 1).as_ref());
    }

    #[test]
    fn captured_packets_do_not_consume_the_upstream_burst() {
        let (sender, mut packets) = mpsc::channel(4);
        let mut route = Route {
            sender,
            path: PathState::Initial,
            limit: Bucket::bandwidth(8),
            created: Instant::now(),
        };
        let target = parse_target("127.0.0.1:443").unwrap();
        route.send(&target, &[0; 1200], true);
        route.send(&target, &[1; 1452], false);
        route.send(&target, &[2; 512], false);
        assert_eq!(packets.try_recv().unwrap().payload, [0; 1200]);
        assert_eq!(packets.try_recv().unwrap().payload, [1; 1452]);
        assert!(packets.try_recv().is_err());
    }

    #[test]
    fn full_queue_does_not_validate_a_path() {
        let (sender, mut packets) = mpsc::channel(1);
        let mut route = Route {
            sender,
            path: PathState::Initial,
            limit: Bucket::bandwidth(0),
            created: Instant::now(),
        };
        let target = parse_target("127.0.0.1:443").unwrap();
        route.send(&target, b"initial", true);
        route.path = PathState::Replied;
        route.send(&target, b"full", false);
        assert!(matches!(route.path, PathState::Replied));
        assert_eq!(packets.try_recv().unwrap().payload, b"initial");
        route.send(&target, b"follow-up", false);
        assert!(matches!(route.path, PathState::FollowUp));
    }
}
