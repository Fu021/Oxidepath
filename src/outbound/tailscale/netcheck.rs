//! 网络探测（`net/netcheck`）：向各 DERP 区域做 STUN，得到时延和本机的公网地址，并据此选择归属区域。
//! UDP 不通时改测 TLS 握手时延。
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};

use super::{
    control::Dial,
    derp,
    tailcfg::{DerpNode, DerpRegion},
    udp::Udp,
};
use crate::tunnel::hysteria2::realm::StunReply;

const STUN_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
/// 同时测试的 TLS 连接数。
const TLS_CONCURRENCY: usize = 8;
const FULL_INTERVAL: Duration = Duration::from_secs(300);
/// 归属区域时延差在此范围内时不切换。
const STICKY: Duration = Duration::from_millis(10);
const ENOUGH_REGIONS: usize = 3;
const DEFAULT_STUN_PORT: u16 = 3478;

type Latencies = BTreeMap<i32, Duration>;

/// Tailscale 的 STUN 服务端要求带有 SOFTWARE 和 FINGERPRINT。
fn stun_request(id: &[u8; 12]) -> [u8; 40] {
    let mut out = [0; 40];
    out[..8].copy_from_slice(&[0, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42]);
    out[8..20].copy_from_slice(id);
    out[20..24].copy_from_slice(&[0x80, 0x22, 0, 8]);
    out[24..32].copy_from_slice(b"tailnode");
    let fingerprint = crc32fast::hash(&out[..32]) ^ 0x5354_554e;
    out[32..36].copy_from_slice(&[0x80, 0x28, 0, 4]);
    out[36..].copy_from_slice(&fingerprint.to_be_bytes());
    out
}

pub(super) fn is_stun_reply(packet: &[u8]) -> bool {
    packet.starts_with(&[1, 1]) && packet.get(4..8) == Some(&[0x21, 0x12, 0xa4, 0x42])
}

struct Probe {
    delay: Duration,
    region: i32,
    ipv6: bool,
    node: DerpNode,
}

#[derive(Default)]
pub(super) struct Report {
    v4: Latencies,
    v6: Latencies,
    tls: Latencies,
    /// 各 STUN 服务端看到的本机地址，按收到的顺序。
    pub(super) global: Vec<SocketAddr>,
    /// 至少两个区域答复了 IPv4 后才有结论。
    pub(super) mapping_varies: Option<bool>,
    full: bool,
}

impl Report {
    fn latencies(&self) -> Latencies {
        let mut lowest = Latencies::new();
        for (region, latency) in self.v4.iter().chain(&self.v6).chain(&self.tls) {
            lowest
                .entry(*region)
                .and_modify(|value| *value = (*value).min(*latency))
                .or_insert(*latency);
        }
        lowest
    }

    pub(super) fn udp(&self) -> bool {
        !self.v4.is_empty() || !self.v6.is_empty()
    }

    pub(super) fn ipv6(&self) -> bool {
        !self.v6.is_empty()
    }

    /// `NetInfo.DERPLatency`，单位为秒。
    pub(super) fn derp_latency(&self) -> BTreeMap<String, f64> {
        let family = |latencies: &Latencies, suffix: &str| {
            latencies
                .iter()
                .map(|(region, latency)| (format!("{region}-{suffix}"), latency.as_secs_f64()))
                .collect::<Vec<_>>()
        };
        family(&self.v4, "v4")
            .into_iter()
            .chain(family(&self.v6, "v6"))
            .collect()
    }
}

/// 最近五分钟的结果。
#[derive(Default)]
pub(super) struct History {
    reports: Vec<(Instant, Latencies)>,
    last_full: Option<Instant>,
}

impl History {
    fn incremental(&self, now: Instant) -> bool {
        self.last_full
            .is_some_and(|at| now.duration_since(at) < FULL_INTERVAL)
            && self
                .reports
                .last()
                .is_some_and(|(_, last)| !last.is_empty())
    }

    /// 每个区域最近五分钟内的最低时延。
    pub(super) fn recent(&self) -> Latencies {
        let mut lowest = Latencies::new();
        for (region, latency) in self.reports.iter().flat_map(|(_, report)| report) {
            lowest
                .entry(*region)
                .and_modify(|value| *value = (*value).min(*latency))
                .or_insert(*latency);
        }
        lowest
    }

    /// 首次及每五分钟测试全部区域，其余时候只测最快的几个和归属区域。
    pub(super) fn plan(
        &self,
        regions: &BTreeMap<i32, DerpRegion>,
        home: i32,
        families: [bool; 2],
        now: Instant,
    ) -> Plan {
        let incremental = self.incremental(now);
        let mut wanted: Vec<&DerpRegion> = regions
            .values()
            .filter(|region| !region.no_measure_no_home && !region.nodes.is_empty())
            .collect();
        let last = match self.reports.last() {
            Some((_, last)) if incremental => last.clone(),
            _ => Latencies::new(),
        };
        let latency = |region: &DerpRegion| last.get(&region.region_id).copied();
        if incremental {
            wanted.retain(|region| !region.avoid || region.region_id == home);
            wanted.sort_by_key(|region| (latency(region).is_none(), latency(region)));
            let mut rank = 0;
            wanted.retain(|region| {
                rank += 1;
                rank <= ENOUGH_REGIONS || region.region_id == home
            });
        }
        let mut probes = Vec::new();
        for (rank, region) in wanted.into_iter().enumerate() {
            let tries = match () {
                () if !incremental => 3,
                () if region.region_id == home => 4,
                () if rank < 2 => 2,
                () => 1,
            };
            let spacing = match latency(region) {
                _ if !incremental => Duration::from_millis(100),
                Some(latency) => latency * 6 / 5,
                None => Duration::from_millis(200),
            };
            for attempt in 0..tries {
                let node = &region.nodes[attempt as usize % region.nodes.len()];
                for ipv6 in [false, true] {
                    let address = if ipv6 { &node.ipv6 } else { &node.ipv4 };
                    if families[usize::from(ipv6)] && node.stun_port >= 0 && address != "none" {
                        probes.push(Probe {
                            delay: spacing * attempt,
                            region: region.region_id,
                            ipv6,
                            node: node.clone(),
                        });
                    }
                }
            }
        }
        Plan {
            probes,
            full: !incremental,
            regions: if incremental {
                Vec::new()
            } else {
                regions
                    .values()
                    .filter(|region| !region.no_measure_no_home)
                    .cloned()
                    .collect()
            },
        }
    }

    /// 记录一次结果并选出归属区域。`connected` 表示原归属区域的 DERP 连接仍然可用。
    pub(super) fn choose(
        &mut self,
        report: &Report,
        regions: &BTreeMap<i32, DerpRegion>,
        scores: &BTreeMap<i32, f64>,
        home: i32,
        connected: bool,
        now: Instant,
    ) -> i32 {
        let current = report.latencies();
        if report.full {
            self.last_full = Some(now);
        }
        self.reports
            .retain(|(at, _)| now.duration_since(*at) < FULL_INTERVAL);
        self.reports.push((now, current.clone()));
        let score = |region: i32, latency: Duration| match scores.get(&region) {
            Some(score) if *score > 0.0 && score.is_finite() => latency.mul_f64(*score),
            _ => latency,
        };
        let recent = self.recent();
        let eligible = |region: &DerpRegion| {
            !region.no_measure_no_home && region.nodes.iter().any(|node| !node.stun_only)
        };
        let best = current
            .keys()
            .filter_map(|id| Some((regions.get(id).filter(|region| eligible(region))?, *id)))
            .map(|(region, id)| (region.avoid, score(id, recent[&id]), id))
            .min();
        let known = regions.contains_key(&home);
        let Some((_, fastest, best)) = best else {
            // 全部没有答复时保留原区域，否则取编号最小的，避免每次结果不同。
            if known {
                return home;
            }
            return regions
                .values()
                .filter(|region| eligible(region))
                .map(|region| (region.avoid, region.region_id))
                .min()
                .map_or(0, |(_, id)| id);
        };
        if !known || best == home {
            return best;
        }
        let previous = current.get(&home).map(|latency| score(home, *latency));
        let keep = match previous {
            Some(previous) => {
                previous.saturating_sub(fastest) < STICKY || fastest > previous * 2 / 3
            }
            None => connected,
        };
        if keep { home } else { best }
    }
}

pub(super) struct Plan {
    probes: Vec<Probe>,
    full: bool,
    regions: Vec<DerpRegion>,
}

async fn resolve(dial: &Dial, node: &DerpNode, ipv6: bool) -> Option<SocketAddr> {
    let port = match u16::try_from(node.stun_port).ok()? {
        0 => DEFAULT_STUN_PORT,
        port => port,
    };
    let literal = if ipv6 { &node.ipv6 } else { &node.ipv4 };
    let host = if literal.is_empty() {
        &node.host_name
    } else {
        literal
    };
    let addresses = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => dial
            .config
            .lookup_proxy(host, port, dial.resolver.as_deref())
            .await
            .ok()?,
    };
    addresses
        .into_iter()
        .find(|address| address.is_ipv6() == ipv6)
}

/// 执行一轮探测。收到的 STUN 应答由调用方转交，时刻以套接字收到时为准。
pub(super) async fn run(
    dial: Dial,
    udp: Option<Arc<Udp>>,
    plan: Plan,
    mut replies: mpsc::Receiver<(StunReply, Instant)>,
) -> Report {
    let mut report = Report {
        full: plan.full,
        ..Report::default()
    };
    if let Some(udp) = udp {
        let _ = timeout(
            STUN_TIMEOUT,
            stun(&dial, &udp, plan.probes, &mut replies, &mut report),
        )
        .await;
    }
    if !report.udp() {
        tls(&dial, plan.regions, &mut report).await;
    }
    report
}

async fn stun(
    dial: &Dial,
    udp: &Udp,
    probes: Vec<Probe>,
    replies: &mut mpsc::Receiver<(StunReply, Instant)>,
    report: &mut Report,
) {
    let mut waiting: HashMap<(i32, bool), usize> = HashMap::new();
    for probe in &probes {
        *waiting.entry((probe.region, probe.ipv6)).or_default() += 1;
    }
    let total = probes.len();
    let mut ready = stream::iter(probes)
        .map(|probe| async move {
            sleep(probe.delay).await;
            let address = resolve(dial, &probe.node, probe.ipv6).await;
            (probe.region, probe.ipv6, address)
        })
        .buffer_unordered(total.max(1));
    let regions: std::collections::BTreeSet<i32> = waiting.keys().map(|(id, _)| *id).collect();
    let mut sent: HashMap<[u8; 12], (i32, bool, Instant)> = HashMap::new();
    let deadline = sleep(STUN_TIMEOUT);
    tokio::pin!(deadline);
    let mut shortened = false;
    let mut first_v4 = None;
    while !waiting.is_empty() {
        tokio::select! {
            () = &mut deadline => return,
            Some((region, ipv6, address)) = ready.next() => {
                let key = (region, ipv6);
                if !waiting.contains_key(&key) {
                    continue;
                }
                let id: [u8; 12] = rand::random();
                let delivered = match address {
                    Some(address) => udp.send(address, &stun_request(&id)).await.is_ok(),
                    None => false,
                };
                if delivered {
                    sent.insert(id, (region, ipv6, Instant::now()));
                } else if let Some(left) = waiting.get_mut(&key) {
                    *left -= 1;
                    if *left == 0 {
                        waiting.remove(&key);
                    }
                }
            }
            reply = replies.recv() => {
                let Some((reply, at)) = reply else {
                    return;
                };
                let Some((region, ipv6, started)) = sent.remove(&reply.id) else {
                    continue;
                };
                let latency = at.saturating_duration_since(started);
                let family = if ipv6 { &mut report.v6 } else { &mut report.v4 };
                family
                    .entry(region)
                    .and_modify(|value| *value = (*value).min(latency))
                    .or_insert(latency);
                waiting.remove(&(region, ipv6));
                if let Some(address) = reply.address {
                    if !ipv6 {
                        match first_v4 {
                            None => first_v4 = Some((region, address)),
                            Some((_, seen)) if seen != address => {
                                report.mapping_varies = Some(true);
                            }
                            Some((seen, _)) if seen != region => {
                                report.mapping_varies.get_or_insert(false);
                            }
                            Some(_) => {}
                        }
                    }
                    if !report.global.contains(&address) {
                        report.global.push(address);
                    }
                }
                // 已有足够结果，或每个区域都至少有一个地址族答复时，不再久等其余的。
                let heard = report.latencies();
                if !shortened
                    && (heard.len() >= ENOUGH_REGIONS || regions.iter().all(|id| heard.contains_key(id)))
                {
                    shortened = true;
                    let slowest = heard.values().max().copied().unwrap_or_default();
                    let wait = (slowest * 2).max(Duration::from_millis(100));
                    let earlier = deadline.deadline().min(tokio::time::Instant::now() + wait);
                    deadline.as_mut().reset(earlier);
                }
            }
        }
    }
}

async fn tls(dial: &Dial, regions: Vec<DerpRegion>, report: &mut Report) {
    let mut queue = regions.into_iter().filter_map(|region| {
        let node = region.nodes.into_iter().find(|node| !node.stun_only)?;
        Some((region.region_id, node))
    });
    let mut running = JoinSet::new();
    let deadline = tokio::time::Instant::now() + TLS_TIMEOUT;
    loop {
        while running.len() < TLS_CONCURRENCY
            && let Some((region, node)) = queue.next()
        {
            let dial = dial.clone();
            running.spawn(async move { (region, derp::latency(&dial, &node).await) });
        }
        match tokio::time::timeout_at(deadline, running.join_next()).await {
            Ok(Some(Ok((region, Ok(latency))))) => {
                report.tls.insert(region, latency);
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return,
        }
    }
}

/// `LocalAddresses`：可以告知对端的本机地址。`only` 是节点绑定的网卡。
pub(super) fn local_addresses(only: Option<&str>) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for (name, network) in crate::egress::interface_networks() {
        if only.is_some_and(|only| only != name) || name.starts_with("zt") {
            continue;
        }
        found.push(network);
    }
    usable(&found)
}

fn usable(found: &[IpNet]) -> Vec<IpAddr> {
    let (mut regular, mut loopback) = (Vec::new(), Vec::new());
    // 云函数等环境可能只有这两类地址，由 NAT 提供外网。
    let (mut link_local, mut unique_local) = (Vec::new(), Vec::new());
    let mut subnets: HashMap<IpAddr, u8> = HashMap::new();
    for network in found {
        let ip = network.addr();
        match ip {
            _ if super::node::is_tailscale_ip(ip) => {}
            _ if ip.is_loopback() => loopback.push(ip),
            // TUN 入站默认使用的保留网段，外部无法到达。
            IpAddr::V4(ip) if ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18 => {}
            IpAddr::V4(v4) if v4.is_link_local() => link_local.push(ip),
            IpAddr::V4(_) => regular.push(ip),
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {}
            IpAddr::V6(v6) if v6.is_unique_local() => unique_local.push(ip),
            IpAddr::V6(_) => {
                let count = subnets.entry(network.network()).or_default();
                if *count < 2 {
                    regular.push(ip);
                }
                *count = count.saturating_add(1);
            }
        }
    }
    if regular.is_empty() {
        regular = link_local;
        regular.append(&mut unique_local);
    }
    if regular.is_empty() {
        regular = loopback;
    }
    regular.sort_by(|a, b| match (a, b) {
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
        _ => a.cmp(b),
    });
    regular.dedup();
    regular
}

/// 是否有可用于访问外网的地址，没有时不必探测对应的地址族。
pub(super) fn families(addresses: &[IpAddr]) -> [bool; 2] {
    let any = |ipv6: bool| addresses.iter().any(|ip| ip.is_ipv6() == ipv6);
    if addresses.is_empty() {
        return [true, false];
    }
    [any(false), any(true)]
}

/// DERP 的伪地址，应答经中继收到的探测时使用。
pub(super) fn relay_address(region: i32) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(127, 3, 3, 40), region as u16))
}
