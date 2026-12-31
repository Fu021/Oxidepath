//! The tsnet node: login and map polling against the coordination server, and a
//! WireGuard data plane to every peer, over UDP when a direct path is found and
//! relayed through DERP otherwise.
//!
//! Peers reach this node through its home DERP region, which it reports as
//! `NetInfo.PreferredDERP`, or through the UDP endpoints it advertises.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use boringtun::{
    noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use ipnet::IpNet;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{MissedTickBehavior, interval, sleep},
};
use tokio_util::task::AbortOnDropHandle;

use super::{
    super::ip_session::{IpPacketSender, deliver},
    control::{Client, ControlUrl, Dial, server_key},
    derp::{self, Event, Outgoing},
    disco::{self, Probes, Route},
    dns::{self, Snapshot},
    exit,
    keys::{Boxer, DiscoPublic, NodePublic, Private, Public},
    netcheck::{self, History, Report},
    portmap::{self, Mapping},
    state::{self, Store},
    tailcfg::{self, CAPABILITY_VERSION, DerpRegion, Hostinfo, MapRequest, NetInfo, Node},
    udp::{self, Datagram, Pending, Udp},
};
use crate::{config::LogLevel, egress, tunnel::hysteria2::realm::StunReply};

mod peer_relay;

/// `version.Long` of the pinned tailscale module.
const TAILSCALE_VERSION: &str = "1.102.3";
const TICK: Duration = Duration::from_millis(250);
/// 授予本机后，本机可以请该节点中继 UDP。
const RELAY_TARGET: &str = "tailscale.com/cap/relay-target";
/// 从这个协议版本起，节点能经其他节点中继 UDP。
const RELAY_VERSION: i64 = 121;
const BUFFER: usize = 65536;
/// 仅取已经排队的报文，控制面和定时器每批都有机会运行。
const PACKET_BATCH: usize = 32;
/// 本机公网地址的有效期，略短于常见的 30 秒 UDP 映射。
const ENDPOINTS_FRESH: Duration = Duration::from_secs(27);
/// 停止出现的公网地址继续通告的时间。
const ENDPOINT_LIFETIME: Duration = Duration::from_secs(300);
/// 非归属区域的 DERP 连接空闲多久后关闭。
const RELAY_IDLE: Duration = Duration::from_secs(60);
/// 每秒最多处理的未知来源握手。
const HANDSHAKE_RATE: u64 = 100;
const ENDPOINT_LOCAL: u8 = 1;
const ENDPOINT_STUN: u8 = 2;
const ENDPOINT_PORT_MAPPED: u8 = 3;
/// 网关没有提供映射时，隔多久再问一次。
const MAPPING_RETRY: Duration = Duration::from_secs(60);

pub(super) struct Settings {
    pub name: String,
    pub dial: Dial,
    pub control_url: String,
    pub state_dir: PathBuf,
    pub hostname: String,
    pub auth_key: String,
    pub advertise_tags: Arc<[String]>,
    pub ephemeral: bool,
    pub route_all: bool,
    pub exit_node: String,
    pub allow_lan: bool,
    pub log_level: LogLevel,
}

impl Settings {
    fn log(&self, level: LogLevel, message: std::fmt::Arguments<'_>) {
        if self.log_level >= level {
            crate::logging::print(level, &format!("[Tailscale]({}) {message}", self.name));
        }
    }

    /// `ipn.ParseAutoExitNodeString`。
    fn automatic_exit(&self) -> bool {
        self.exit_node
            .strip_prefix("auto:")
            .is_some_and(|expression| !expression.is_empty())
    }

    fn hostinfo(&self, backend_log_id: &str, local: &Local) -> Hostinfo {
        Hostinfo {
            ipn_version: format!(
                "{TAILSCALE_VERSION}-oxidepath-{}",
                env!("CARGO_PKG_VERSION")
            ),
            backend_log_id: backend_log_id.to_owned(),
            os: std::env::consts::OS.to_owned(),
            os_version: String::new(),
            package: "tsnet".into(),
            hostname: self.hostname.clone(),
            request_tags: self.advertise_tags.to_vec(),
            no_logs_no_support: true,
            machine: std::env::consts::ARCH.to_owned(),
            userspace: true,
            userspace_router: true,
            net_info: local.net.clone(),
        }
    }
}

/// 本机的网络状况，由数据面探测得到，经控制面告知其他节点。
#[derive(Clone, Default)]
struct Local {
    net: Option<NetInfo>,
    /// 可供对端直连的地址及其类型。
    endpoints: Vec<(SocketAddr, u8)>,
    latencies: BTreeMap<i32, Duration>,
}

impl Local {
    fn home(&self) -> i32 {
        self.net.as_ref().map_or(0, |net| net.preferred_derp)
    }

    /// 变化后需要上报的部分，时延的波动不单独上报。
    fn summary(&self) -> (Option<NetInfo>, Vec<(SocketAddr, u8)>) {
        let net = self.net.clone().map(|net| NetInfo {
            derp_latency: BTreeMap::new(),
            ..net
        });
        let mut endpoints = self.endpoints.clone();
        endpoints.sort_unstable();
        (net, endpoints)
    }
}

#[derive(Clone, PartialEq)]
struct Peer {
    region: i32,
    disco: DiscoPublic,
    endpoints: Vec<SocketAddr>,
    /// 能否经其他节点中继 UDP。
    relayable: bool,
}

/// The data-plane view of one netmap.
pub(super) struct Netmap {
    pub node_key: Private,
    pub addresses: Vec<IpNet>,
    pub dns: Snapshot,
    derp: BTreeMap<i32, DerpRegion>,
    /// `DERPHomeParams.RegionScore`.
    scores: BTreeMap<i32, f64>,
    /// Communicable peers.
    peers: HashMap<NodePublic, Peer>,
    /// 共享节点等情况下，多个节点可能使用同一个探测密钥。
    discos: HashMap<DiscoPublic, Vec<NodePublic>>,
    /// Eligible routes, longest prefix first and lowest node ID among equals.
    routes: Vec<(IpNet, NodePublic)>,
    /// 允许本机申请 UDP 中继的节点。
    relays: Vec<NodePublic>,
    relay_client: bool,
}

impl Netmap {
    pub(super) fn route(&self, address: IpAddr) -> Option<NodePublic> {
        self.routes
            .iter()
            .find(|(prefix, _)| prefix.contains(&address))
            .map(|(_, key)| *key)
    }
}

pub(super) type Sink = Arc<Mutex<Option<Vec<IpPacketSender>>>>;

pub(super) struct Handle {
    pub netmap: watch::Receiver<Option<Arc<Netmap>>>,
    pub error: Arc<Mutex<String>>,
    pub packets: mpsc::Sender<Vec<u8>>,
    pub sink: Sink,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(super) fn start(settings: Arc<Settings>) -> Handle {
    let (netmaps, netmap) = watch::channel(None);
    let (locals, local) = watch::channel(Local::default());
    let disco = Private::generate();
    let (packets, outgoing) = mpsc::channel(1024);
    let error = Arc::new(Mutex::new(String::from("Tailscale is starting")));
    let sink: Sink = Arc::default();
    let control = tokio::spawn(control(
        settings.clone(),
        netmaps,
        local,
        disco.clone(),
        error.clone(),
    ));
    let engine = tokio::spawn(
        Engine {
            settings,
            sink: sink.clone(),
            netmap: None,
            key: None,
            disco,
            tunnels: HashMap::new(),
            indexes: HashMap::new(),
            next_index: 1,
            handshakes: None,
            relays: HashMap::new(),
            routes: HashMap::new(),
            home: 0,
            locals,
            events: None,
            direct: Direct::default(),
        }
        .run(netmap.clone(), outgoing),
    );
    Handle {
        netmap,
        error,
        packets,
        sink,
        tasks: vec![control, engine],
    }
}

// ---------------------------------------------------------------------------
// Control plane
// ---------------------------------------------------------------------------

async fn control(
    settings: Arc<Settings>,
    netmaps: watch::Sender<Option<Arc<Netmap>>>,
    mut local: watch::Receiver<Local>,
    disco: Private,
    error: Arc<Mutex<String>>,
) {
    let fail = |message: String| {
        settings.log(LogLevel::Warning, format_args!("{message}"));
        *error.lock().unwrap() = message;
    };
    let url = match ControlUrl::parse(&settings.control_url) {
        Ok(url) => url,
        Err(e) => return fail(e.to_string()),
    };
    let mut store = match Store::open(&settings.state_dir) {
        Ok(store) => store,
        Err(e) => return fail(format!("tsnet: {e}")),
    };
    let mut persisted = match store.load() {
        Ok(persisted) => persisted,
        Err(e) => return fail(format!("tsnet: {e}")),
    };
    let log_id = store.backend_log_id();
    let mut pending = None;
    let mut backoff = Duration::from_secs(1);
    loop {
        let mut session = Session {
            settings: &settings,
            url: &url,
            store: &mut store,
            persisted: &mut persisted,
            disco: &disco,
            log_id: &log_id,
            netmaps: &netmaps,
            local: &mut local,
            pending: &mut pending,
            mapped: false,
        };
        let result = Box::pin(session.run()).await;
        if session.mapped {
            backoff = Duration::from_secs(1);
        }
        match result {
            Ok(()) => settings.log(LogLevel::Debug, format_args!("map stream ended")),
            Err(e) => {
                let message = e.to_string();
                settings.log(LogLevel::Warning, format_args!("control: {message}"));
                *error.lock().unwrap() = message;
            }
        }
        if netmaps.is_closed() {
            return;
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

struct Session<'a> {
    settings: &'a Settings,
    url: &'a ControlUrl,
    store: &'a mut Store,
    persisted: &'a mut state::Persisted,
    disco: &'a Private,
    log_id: &'a str,
    netmaps: &'a watch::Sender<Option<Arc<Netmap>>>,
    local: &'a mut watch::Receiver<Local>,
    mapped: bool,
    /// 等待用户在网页上认证的节点密钥和链接。连接中断后继续等待同一个链接。
    pending: &'a mut Option<(Private, String)>,
}

fn prefs<'a>(settings: &'a Settings, url: &'a ControlUrl) -> state::Prefs<'a> {
    state::Prefs {
        control_url: &url.text,
        hostname: &settings.hostname,
        advertise_tags: &settings.advertise_tags,
        route_all: settings.route_all,
        exit_node_ip: "",
        exit_node_id: "",
        allow_lan: settings.allow_lan,
    }
}

impl Session<'_> {
    fn publish(&self, mut netmap: Netmap) {
        // Drop the watch read lock before replacing the value.
        let previous = self.netmaps.borrow().clone();
        if let Some(previous) = previous
            && previous.node_key.0 == netmap.node_key.0
            && previous.addresses == netmap.addresses
            && previous.routes == netmap.routes
        {
            netmap.dns.reuse_resolvers(&previous.dns);
        }
        self.netmaps.send_replace(Some(Arc::new(netmap)));
    }

    async fn login(&mut self, client: &Client, node_key: &Private) -> io::Result<state::Login> {
        let settings = self.settings;
        let followup = self.pending.take().map(|(_, url)| url).unwrap_or_default();
        let fresh = self.persisted.node.is_none();
        let auth = |key: &str| {
            (!key.is_empty()).then(|| tailcfg::Auth {
                auth_key: key.to_owned(),
            })
        };
        let mut request = tailcfg::RegisterRequest {
            version: CAPABILITY_VERSION,
            node_key: NodePublic(node_key.public()),
            old_node_key: NodePublic::default(),
            nl_key: self.persisted.network_lock.public_text(),
            auth: if fresh {
                auth(&settings.auth_key)
            } else {
                None
            },
            expiry: "0001-01-01T00:00:00Z".into(),
            followup,
            hostinfo: settings.hostinfo(self.log_id, &self.local.borrow()),
            ephemeral: settings.ephemeral,
            node_key_signature: None,
        };
        loop {
            if !request.followup.is_empty() {
                *self.pending = Some((node_key.clone(), request.followup.clone()));
            }
            let response = client.register(&request).await?;
            if !response.error.is_empty() {
                return Err(io::Error::other(format!(
                    "register request: {}",
                    response.error
                )));
            }
            if !response.auth_url.is_empty() {
                if request.auth.is_none()
                    && request.followup.is_empty()
                    && !settings.auth_key.is_empty()
                {
                    request.auth = auth(&settings.auth_key);
                    continue;
                }
                if request.followup != response.auth_url {
                    settings.log(
                        LogLevel::Info,
                        format_args!("To authenticate, visit: {}", response.auth_url),
                    );
                } else {
                    sleep(Duration::from_secs(1)).await;
                }
                request.auth = None;
                request.followup = response.auth_url;
                continue;
            }
            if !response.machine_authorized {
                settings.log(
                    LogLevel::Info,
                    format_args!("machine is not authorized yet"),
                );
                sleep(Duration::from_secs(10)).await;
                continue;
            }
            *self.pending = None;
            return Ok(state::Login {
                user_id: response.user.id,
                login_name: response.login.login_name,
                display_name: response.login.display_name,
                magic_dns: String::new(),
                domain: String::new(),
            });
        }
    }

    async fn run(&mut self) -> io::Result<()> {
        let settings = self.settings;
        let dial = &settings.dial;
        let server = server_key(dial, self.url).await?;
        let client = Box::pin(Client::connect(
            dial,
            self.url,
            &self.persisted.machine,
            &server,
        ))
        .await?;
        let node_key = self
            .persisted
            .node
            .clone()
            .or_else(|| self.pending.as_ref().map(|(key, _)| key.clone()))
            .unwrap_or_else(Private::generate);
        let mut login = self.login(&client, &node_key).await?;
        self.persisted.node = Some(node_key.clone());
        let url = self.url;
        if let Err(e) = self
            .store
            .save_login(self.persisted, &prefs(settings, url), &login)
        {
            settings.log(LogLevel::Warning, format_args!("save state: {e}"));
        }
        let mut local = self.local.borrow_and_update().clone();
        let mut reported = local.summary();
        let mut _update = None;
        let request = |local: &Local, stream: bool| MapRequest {
            version: CAPABILITY_VERSION,
            compress: "zstd",
            keep_alive: stream,
            node_key: NodePublic(node_key.public()),
            disco_key: DiscoPublic(self.disco.public()),
            stream,
            hostinfo: settings.hostinfo(self.log_id, local),
            endpoints: local
                .endpoints
                .iter()
                .map(|(address, _)| *address)
                .collect(),
            endpoint_types: local.endpoints.iter().map(|(_, kind)| *kind).collect(),
            omit_peers: !stream,
        };
        let mut stream = client.map(&request(&local, true)).await?;
        let mut state = MapState::default();
        let mut saved = false;
        loop {
            tokio::select! {
                response = stream.next() => {
                    let Some(response) = response? else {
                        return Ok(());
                    };
                    if !state.apply(response) {
                        continue;
                    }
                    let Some(netmap) = state.build(settings, &node_key, &local) else {
                        continue;
                    };
                    self.mapped = true;
                    if !saved {
                        saved = true;
                        let self_node = state.self_node.as_ref().unwrap();
                        login.magic_dns = dns::magic_suffix(&self_node.name);
                        login.domain = state.domain.clone();
                        if let Some(profile) = state.profiles.get(&self_node.user) {
                            if login.login_name.is_empty() {
                                login.login_name = profile.login_name.clone();
                            }
                            if login.display_name.is_empty() {
                                login.display_name = profile.display_name.clone();
                            }
                        }
                        if login.user_id == 0 {
                            login.user_id = self_node.user;
                        }
                        self.persisted.node_id = self_node.stable_id.clone();
                        if let Err(e) = self.store.save_login(self.persisted, &prefs(settings, url), &login) {
                            settings.log(LogLevel::Warning, format_args!("save state: {e}"));
                        }
                    }
                    self.publish(netmap);
                }
                changed = self.local.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    local = self.local.borrow_and_update().clone();
                    let summary = local.summary();
                    if summary != reported {
                        reported = summary;
                        let lite = request(&local, false);
                        let client = client.clone();
                        // 只有最新的一次有意义，未完成的旧请求随之取消。
                        _update = Some(AbortOnDropHandle::new(tokio::spawn(async move {
                            if let Ok(mut response) = client.map(&lite).await {
                                while let Ok(Some(_)) = response.next().await {}
                            }
                        })));
                    }
                    if settings.automatic_exit() {
                        let previous = state.suggested.clone();
                        if let Some(netmap) = state.build(settings, &node_key, &local)
                            && state.suggested != previous
                        {
                            self.publish(netmap);
                        }
                    }
                }
            }
        }
    }
}

/// The netmap as the map stream builds it up.
#[derive(Default)]
struct MapState {
    self_node: Option<Node>,
    peers: BTreeMap<i64, Node>,
    derp: BTreeMap<i32, DerpRegion>,
    scores: BTreeMap<i32, f64>,
    dns: tailcfg::DnsConfig,
    domain: String,
    profiles: HashMap<i64, tailcfg::UserProfile>,
    /// `auto:` 当前选中的出口节点。
    suggested: Option<String>,
    /// 访问规则中与 UDP 中继有关的部分，按名称分组。
    filters: BTreeMap<String, Vec<tailcfg::FilterRule>>,
}

impl MapState {
    /// Applies one response; false for a bare keep-alive.
    fn apply(&mut self, response: tailcfg::MapResponse) -> bool {
        let mut changed = false;
        if let Some(node) = response.node {
            self.self_node = Some(node);
            changed = true;
        }
        if let Some(map) = response.derp_map {
            // 空字段表示沿用原来的值。
            if !map.regions.is_empty() {
                self.derp = map.regions;
            }
            if let Some(scores) = map.home_params.and_then(|params| params.region_score) {
                self.scores = scores;
            }
            changed = true;
        }
        if let Some(peers) = response.peers {
            self.peers = peers.into_iter().map(|node| (node.id, node)).collect();
            changed = true;
        }
        for node in response.peers_changed {
            self.peers.insert(node.id, node);
            changed = true;
        }
        for id in response.peers_removed {
            self.peers.remove(&id);
            changed = true;
        }
        for patch in response.peers_changed_patch {
            changed = true;
            let Some(node) = self.peers.get_mut(&patch.node_id) else {
                continue;
            };
            if patch.derp_region != 0 {
                node.home_derp = patch.derp_region;
                node.legacy_derp.clear();
            }
            if let Some(endpoints) = patch.endpoints {
                node.endpoints = endpoints;
            }
            if let Some(key) = patch.key {
                node.key = key;
            }
            if let Some(key) = patch.disco_key {
                node.disco_key = key;
            }
            if let Some(online) = patch.online {
                node.online = Some(online);
            }
            if let Some(caps) = patch.cap_map {
                node.cap_map = caps;
            }
            if patch.cap != 0 {
                node.cap = patch.cap;
            }
        }
        for (id, online) in response.online_change {
            if let Some(node) = id.parse().ok().and_then(|id: i64| self.peers.get_mut(&id)) {
                node.online = Some(online);
                changed = true;
            }
        }
        if let Some(dns) = response.dns_config {
            self.dns = dns;
            changed = true;
        }
        let relaying = |rules: Vec<tailcfg::FilterRule>| -> Vec<tailcfg::FilterRule> {
            let rules = rules.into_iter();
            rules
                .filter_map(|rule| rule.granting(RELAY_TARGET))
                .collect()
        };
        if let Some(rules) = response.packet_filter {
            self.filters.insert("base".into(), relaying(rules));
            changed = true;
        }
        if let Some(None) = response.packet_filters.get("*") {
            self.filters.clear();
        }
        for (name, rules) in response.packet_filters {
            changed = true;
            match rules {
                Some(rules) if name != "*" => self.filters.insert(name, relaying(rules)),
                _ => self.filters.remove(&name),
            };
        }
        if !response.domain.is_empty() {
            self.domain = response.domain;
        }
        for profile in response.user_profiles {
            self.profiles.insert(profile.id, profile);
        }
        changed
    }

    /// `magicsock.nodeHasCap`：每个地址族只看本机的首个地址。
    fn relays_for(&self, node: &Node, own: &Node) -> bool {
        let pair = node.hosts().find_map(|source| {
            let same_family = |address: &IpAddr| address.is_ipv4() == source.is_ipv4();
            Some((source, own.hosts().find(same_family)?))
        });
        let Some((source, destination)) = pair else {
            return false;
        };
        node.cap >= RELAY_VERSION
            && !node.unsigned
            && self
                .filters
                .values()
                .flatten()
                .any(|rule| rule.matches(source, destination))
    }

    fn build(&mut self, settings: &Settings, node_key: &Private, local: &Local) -> Option<Netmap> {
        let self_node = self.self_node.as_ref()?;
        if self.derp.is_empty() {
            return None;
        }
        // routemanager.peerViewOf: expired or unreachable peers contribute nothing.
        let peers: Vec<&Node> = self
            .peers
            .values()
            .filter(|node| {
                !node.expired && (!node.disco_key.0.is_zero() || node.derp_region() != 0)
            })
            .collect();
        let exit = if settings.automatic_exit() {
            let suggested = exit::suggest(
                self_node,
                &peers,
                &self.derp,
                local.home(),
                &local.latencies,
                self.suggested.as_deref(),
            );
            if let Some(suggested) = suggested {
                self.suggested = suggested;
            }
            let wanted = self.suggested.as_deref();
            peers
                .iter()
                .find(|node| wanted == Some(node.stable_id.as_str()))
                .map(|node| node.id)
        } else {
            exit_node(settings, self_node, &peers)
        };
        let mut discos: HashMap<DiscoPublic, Vec<NodePublic>> = HashMap::new();
        for node in peers.iter().filter(|node| !node.disco_key.0.is_zero()) {
            discos.entry(node.disco_key).or_default().push(node.key);
        }
        let mut routes: Vec<(IpNet, i64, NodePublic)> = Vec::new();
        for node in &peers {
            for prefix in &node.allowed_ips {
                let prefix = prefix.trunc();
                let single = prefix.prefix_len() == prefix.max_prefix_len();
                let own =
                    (single && is_tailscale_ip(prefix.addr())) || node.addresses.contains(&prefix);
                let eligible = if own {
                    true
                } else if prefix.prefix_len() == 0 {
                    exit == Some(node.id)
                } else {
                    settings.route_all
                };
                if eligible {
                    routes.push((prefix, node.id, node.key));
                }
            }
        }
        routes.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()).then(a.1.cmp(&b.1)));
        let addresses = self_node
            .addresses
            .iter()
            .filter(|a| a.prefix_len() == a.max_prefix_len())
            .copied()
            .collect();
        let relay_client =
            !self_node.has_cap("disable-relay-client") && !self_node.has_cap("only-tcp-443");
        let relays = peers
            .iter()
            .filter(|node| {
                relay_client && !node.disco_key.0.is_zero() && self.relays_for(node, self_node)
            })
            .map(|node| node.key)
            .collect();
        Some(Netmap {
            node_key: node_key.clone(),
            addresses,
            dns: Snapshot::build(self_node, &peers, &self.dns, exit.is_some()),
            derp: self.derp.clone(),
            scores: self.scores.clone(),
            peers: peers
                .iter()
                .map(|node| {
                    let peer = Peer {
                        region: node.derp_region(),
                        disco: node.disco_key,
                        endpoints: node.endpoints.clone(),
                        relayable: node.cap >= RELAY_VERSION,
                    };
                    (node.key, peer)
                })
                .collect(),
            discos,
            routes: routes
                .into_iter()
                .map(|(prefix, _, key)| (prefix, key))
                .collect(),
            relays,
            relay_client,
        })
    }
}

/// `tsaddr.IsTailscaleIP`: the CGNAT range and the Tailscale ULA.
pub(super) fn is_tailscale_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            a == 100 && (b & 0xc0) == 64 && ip != std::net::Ipv4Addr::new(100, 100, 100, 100)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            segments[0] == 0xfd7a && segments[1] == 0x115c && segments[2] == 0xa1e0
        }
    }
}

/// `tsaddr.ContainsExitRoutes`.
pub(super) fn offers_exit(node: &Node) -> bool {
    let has = |v4: bool| {
        node.allowed_ips
            .iter()
            .any(|p| p.prefix_len() == 0 && p.addr().is_ipv4() == v4)
    };
    has(true) && has(false)
}

/// Resolves the `exit-node` option against the netmap like `SetExitNodeIP`
/// (an IP or a unique node name).
fn exit_node(settings: &Settings, self_node: &Node, peers: &[&Node]) -> Option<i64> {
    let wanted = settings.exit_node.as_str();
    if wanted.is_empty() {
        return None;
    }
    if let Ok(address) = wanted.parse::<IpAddr>() {
        return peers
            .iter()
            .find(|node| node.addresses.iter().any(|a| a.addr() == address))
            .filter(|node| offers_exit(node))
            .map(|node| node.id);
    }
    let suffix = dns::magic_suffix(&self_node.name);
    let mut found = peers.iter().filter(|node| {
        let full = node.name.trim_end_matches('.');
        let base = full
            .strip_suffix(&format!(".{suffix}"))
            .filter(|_| !suffix.is_empty())
            .unwrap_or(full);
        wanted.eq_ignore_ascii_case(base) || wanted.trim_end_matches('.').eq_ignore_ascii_case(full)
    });
    let node = found.next()?;
    if found.next().is_some() || !offers_exit(node) {
        return None;
    }
    Some(node.id)
}

// ---------------------------------------------------------------------------
// Data plane
// ---------------------------------------------------------------------------

struct Tunnel {
    tunn: Box<Tunn>,
}

struct Relay {
    queue: mpsc::Sender<Outgoing>,
    connected: bool,
    last_used: Instant,
}

/// 一个对端的直连路径。探测密钥变化时重建。
struct PeerPath {
    disco: DiscoPublic,
    boxer: Boxer,
    path: disco::Path,
}

/// 直连所需的全部状态。
#[derive(Default)]
struct Direct {
    udp: Option<Arc<Udp>>,
    interface: Option<Arc<str>>,
    inbound: Option<mpsc::Sender<Datagram>>,
    paths: HashMap<NodePublic, PeerPath>,
    relays: peer_relay::PeerRelays,
    outbox: Vec<Pending>,
    history: History,
    probe: Option<AbortOnDropHandle<Report>>,
    stun: Option<mpsc::Sender<(StunReply, Instant)>>,
    next_probe: Option<Instant>,
    /// 本机网卡地址，变化时已有路径全部作废。
    addresses: Vec<IpAddr>,
    observed: HashMap<SocketAddr, Instant>,
    endpoints: Vec<SocketAddr>,
    endpoints_at: Option<Instant>,
    /// 网关为本机打开的外部端口。
    mapping: Option<Mapping>,
    mapper: Option<AbortOnDropHandle<Option<Mapping>>>,
    next_mapping: Option<Instant>,
    /// 等公网地址更新后再通知的对端。
    calls: HashSet<NodePublic>,
    last_active: Option<Instant>,
}

struct Engine {
    settings: Arc<Settings>,
    sink: Sink,
    netmap: Option<Arc<Netmap>>,
    key: Option<[u8; 32]>,
    disco: Private,
    tunnels: HashMap<NodePublic, Tunnel>,
    /// WireGuard 报文只带接收方编号，据此找到对端。
    indexes: HashMap<u32, NodePublic>,
    next_index: u32,
    handshakes: Option<RateLimiter>,
    relays: HashMap<i32, Relay>,
    /// 最近经哪个区域收到对端的报文。
    routes: HashMap<NodePublic, i32>,
    home: i32,
    locals: watch::Sender<Local>,
    events: Option<mpsc::Sender<Event>>,
    direct: Direct,
}

impl Drop for Direct {
    fn drop(&mut self) {
        if let Some(mapping) = self.mapping.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let interface = self.interface.take();
            runtime.spawn(async move { mapping.release(interface.as_deref()).await });
        }
    }
}

impl Engine {
    async fn run(
        mut self,
        mut netmaps: watch::Receiver<Option<Arc<Netmap>>>,
        mut outgoing: mpsc::Receiver<Vec<u8>>,
    ) {
        let (events, mut incoming) = mpsc::channel::<Event>(1024);
        self.events = Some(events);
        let (inbound, mut datagrams) = mpsc::channel::<Datagram>(1024);
        self.direct.inbound = Some(inbound);
        let mut ticks = interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut buffer = vec![0u8; BUFFER];
        let mut packets = Vec::new();
        let mut received = Vec::new();
        loop {
            tokio::select! {
                changed = netmaps.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let netmap = netmaps.borrow_and_update().clone();
                    if let Some(netmap) = netmap {
                        self.update(netmap);
                    }
                }
                count = outgoing.recv_many(&mut packets, PACKET_BATCH) => {
                    if count == 0 {
                        return;
                    }
                    for packet in packets.drain(..) {
                        self.send(&packet, &mut buffer);
                    }
                }
                Some(event) = incoming.recv() => self.receive(event, &mut buffer),
                count = datagrams.recv_many(&mut received, PACKET_BATCH) => {
                    if count == 0 {
                        return;
                    }
                    for datagram in received.drain(..) {
                        self.receive_direct(datagram, &mut buffer);
                    }
                }
                Some(report) = finished(&mut self.direct.probe) => self.probed(report),
                Some(mapping) = finished(&mut self.direct.mapper) => self.mapped(mapping),
                _ = ticks.tick() => self.timers(&mut buffer),
            }
            self.flush(&mut buffer).await;
        }
    }

    fn update(&mut self, netmap: Arc<Netmap>) {
        if self.key != Some(netmap.node_key.0) {
            // DERP 连接以节点密钥认证，换钥后全部重建。
            self.key = Some(netmap.node_key.0);
            self.relays.clear();
            self.tunnels.clear();
            self.indexes.clear();
            let public = PublicKey::from(netmap.node_key.public().0);
            self.handshakes = Some(RateLimiter::new(&public, HANDSHAKE_RATE));
        }
        let now = Instant::now();
        self.tunnels.retain(|key, _| netmap.peers.contains_key(key));
        self.indexes.retain(|_, key| netmap.peers.contains_key(key));
        self.routes.retain(|key, _| netmap.peers.contains_key(key));
        self.direct.paths.retain(|key, state| {
            let Some(peer) = netmap
                .peers
                .get(key)
                .filter(|peer| peer.disco == state.disco)
            else {
                return false;
            };
            state.path.set_endpoints(&peer.endpoints, now);
            state
                .path
                .set_relayable(peer.relayable && !netmap.relays.is_empty());
            true
        });
        self.direct.relays.retain(|peer, disco| {
            let known = netmap.peers.get(peer);
            known.is_some_and(|known| known.disco == *disco)
        });
        if let Some(previous) = &self.netmap {
            self.relays
                .retain(|id, _| previous.derp.get(id) == netmap.derp.get(id));
        }
        let home = self.home;
        let known = netmap.derp.contains_key(&home);
        self.netmap = Some(netmap);
        if known {
            if !self.relays.contains_key(&home) {
                self.set_home(home);
            }
        } else {
            self.home = 0;
            self.start_probe(now);
        }
    }

    /// 切换归属区域，并告知有关的 DERP 服务端。
    fn set_home(&mut self, home: i32) {
        if self.home != home
            && let Some(previous) = self.relays.get(&self.home)
        {
            let _ = previous.queue.try_send(Outgoing::Preferred(false));
        }
        self.home = home;
        if home != 0
            && let Some(relay) = self.relay(home)
        {
            let _ = relay.queue.try_send(Outgoing::Preferred(true));
        }
    }

    fn relay(&mut self, region: i32) -> Option<&mut Relay> {
        if !self.relays.contains_key(&region) {
            let netmap = self.netmap.as_ref()?;
            let definition = netmap.derp.get(&region)?.clone();
            let (sender, receiver) = mpsc::channel(256);
            tokio::spawn(derp::run(
                self.settings.dial.clone(),
                definition,
                netmap.node_key.clone(),
                receiver,
                self.events.clone()?,
            ));
            self.relays.insert(
                region,
                Relay {
                    queue: sender,
                    connected: false,
                    last_used: Instant::now(),
                },
            );
        }
        self.relays.get_mut(&region)
    }

    /// 对端归属区域的连接尚未建立、而对端正经另一个已连接的区域与本机通信时，沿用后者。
    fn relayed(&mut self, peer: NodePublic, data: Vec<u8>) {
        let Some(netmap) = &self.netmap else {
            return;
        };
        let home = netmap.peers.get(&peer).map_or(0, |peer| peer.region);
        let heard = self.routes.get(&peer).copied().filter(|region| {
            home == 0
                || !self.relays.contains_key(&home)
                    && self.relays.get(region).is_some_and(|relay| relay.connected)
        });
        let region = heard.unwrap_or(home);
        if region != 0
            && let Some(relay) = self.relay(region)
        {
            relay.last_used = Instant::now();
            let _ = relay.queue.try_send(Outgoing::Send(peer, data));
        }
    }

    /// 对端的直连路径，首次使用时建立。对端或本机不支持直连时为空。
    fn path(&mut self, peer: NodePublic, now: Instant) -> Option<&mut PeerPath> {
        self.direct.udp.as_ref()?;
        let netmap = self.netmap.as_ref()?;
        let known = netmap.peers.get(&peer)?;
        let can_relay = !netmap.relays.is_empty();
        if known.disco.0.is_zero() {
            return None;
        }
        Some(self.direct.paths.entry(peer).or_insert_with(|| {
            let mut path = disco::Path::default();
            path.set_endpoints(&known.endpoints, now);
            path.set_relayable(known.relayable && can_relay);
            PeerPath {
                disco: known.disco,
                boxer: Boxer::new(&self.disco, &known.disco.0),
                path,
            }
        }))
    }

    /// 排队发出一个 UDP 报文，经中继时加上封装。
    fn push(&mut self, target: Route, data: Vec<u8>, control: bool, peer: Option<NodePublic>) {
        self.direct.outbox.push(Pending {
            data: target.wrap(data, control),
            target,
            peer,
        });
    }

    fn transmit(&mut self, peer: NodePublic, mut data: Vec<u8>) {
        let now = Instant::now();
        let (target, relay) = match self.path(peer, now) {
            Some(state) => {
                let route = state.path.current(now);
                let probes = state.path.sending(now);
                self.probe_path(peer, probes, now);
                route
            }
            None => (None, true),
        };
        if let Some(target) = target {
            let copy = if relay {
                data.clone()
            } else {
                std::mem::take(&mut data)
            };
            self.push(target, copy, false, Some(peer));
            if !relay {
                return;
            }
        }
        self.relayed(peer, data);
    }

    fn probe_path(&mut self, peer: NodePublic, probes: Probes, now: Instant) {
        // 每个数据报文都会经过这里，没有探测要发时不必计算公钥。
        if probes == Probes::default() {
            return;
        }
        let own = DiscoPublic(self.disco.public());
        let node = self.netmap.as_ref().map(|map| map.node_key.public());
        for (target, id) in probes.pings {
            let Some(state) = self.direct.paths.get(&peer) else {
                return;
            };
            let message = disco::Message::Ping {
                id,
                node: node.map(NodePublic),
            };
            let packet = message.seal(&own, &state.boxer);
            self.push(target, packet, false, None);
        }
        if probes.call_me_maybe {
            self.call(peer, now);
        }
        if probes.relay {
            self.seek_relay(peer, now);
        }
    }

    /// 请对端也向本机发送探测，使两侧的防火墙都放行。
    fn call(&mut self, peer: NodePublic, now: Instant) {
        if self
            .direct
            .endpoints_at
            .is_none_or(|at| now.duration_since(at) > ENDPOINTS_FRESH)
        {
            self.direct.calls.insert(peer);
            self.start_probe(now);
            return;
        }
        if self.direct.endpoints.is_empty() {
            return;
        }
        let Some(state) = self.direct.paths.get(&peer) else {
            return;
        };
        let message = disco::Message::CallMeMaybe(self.direct.endpoints.clone());
        let packet = message.seal(&DiscoPublic(self.disco.public()), &state.boxer);
        self.relayed(peer, packet);
    }

    async fn flush(&mut self, buffer: &mut [u8]) {
        if let Some(udp) = &self.direct.udp {
            let mut outbox = self.direct.outbox.as_slice();
            while let Some(first) = outbox.first() {
                match udp.send_batch(outbox, buffer).await {
                    Ok(sent) => outbox = &outbox[sent..],
                    Err(error) => {
                        if udp::unusable(&error)
                            && let Some(peer) = first.peer
                            && let Some(state) = self.direct.paths.get_mut(&peer)
                        {
                            state.path.failed(first.target);
                        }
                        outbox = &outbox[1..];
                    }
                }
            }
        }
        self.direct.outbox.clear();
    }

    /// 探测本机的公网地址和各区域的时延。
    fn start_probe(&mut self, now: Instant) {
        if self.direct.probe.is_some() {
            return;
        }
        let (Some(_), Some(inbound)) = (&self.netmap, &self.direct.inbound) else {
            return;
        };
        let dial = &self.settings.dial;
        let options = dial.dialing.socket_options();
        let interface = egress::udp_interface(options);
        let addresses = netcheck::local_addresses(interface.as_deref());
        if self.direct.udp.is_none() || self.direct.interface != interface {
            self.direct.udp = Udp::open(dial, inbound).map(Arc::new);
            self.direct.interface = interface;
            self.direct.addresses.clear();
        }
        if self.direct.addresses != addresses {
            // 网络变化后，原来的路径和公网地址都不再可信。
            self.direct.addresses = addresses;
            self.direct.observed.clear();
            self.direct.endpoints_at = None;
            for state in self.direct.paths.values_mut() {
                state.path.reset();
            }
            self.direct.relays.clear();
        }
        self.start_mapping(now);
        let Some(netmap) = &self.netmap else { return };
        let dial = &self.settings.dial;
        let families = netcheck::families(&self.direct.addresses);
        let plan = self
            .direct
            .history
            .plan(&netmap.derp, self.home, families, now);
        let (replies, inbox) = mpsc::channel(64);
        self.direct.stun = Some(replies);
        self.direct.probe = Some(AbortOnDropHandle::new(tokio::spawn(netcheck::run(
            dial.clone(),
            self.direct.udp.clone(),
            plan,
            inbox,
        ))));
    }

    /// 请求或续期网关上的端口映射。
    fn start_mapping(&mut self, now: Instant) {
        if self.direct.mapper.is_some() {
            return;
        }
        let interface = self.direct.interface.clone();
        let port = self.direct.udp.as_ref().and_then(|udp| udp.ports()[0]);
        let network = port.zip(portmap::gateway(interface.as_deref()));
        let Some((port, (gateway, own))) = network else {
            self.direct.mapping = None;
            return;
        };
        let local = SocketAddrV4::new(own, port);
        let due = match &self.direct.mapping {
            Some(mapping) if mapping.serves(gateway, local) => mapping.renew_at <= now,
            Some(_) => {
                self.direct.mapping = None;
                true
            }
            None => self.direct.next_mapping.is_none_or(|at| at <= now),
        };
        if !due {
            return;
        }
        self.direct.next_mapping = Some(now + MAPPING_RETRY);
        let previous = self.direct.mapping.clone();
        self.direct.mapper = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            portmap::map(gateway, local, previous, interface.as_deref()).await
        })));
    }

    fn mapped(&mut self, mapping: Option<Mapping>) {
        let external = |mapping: &Option<Mapping>| mapping.as_ref().map(|m| m.external);
        let changed = external(&self.direct.mapping) != external(&mapping);
        if changed && let Some(mapping) = &mapping {
            self.settings.log(
                LogLevel::Debug,
                format_args!("gateway maps {} to this node", mapping.external),
            );
        }
        self.direct.mapping = mapping;
        // 首次探测尚未完成时，由它一并上报。
        if !changed || self.direct.endpoints_at.is_none() {
            return;
        }
        let endpoints = self.endpoints(&[], Instant::now());
        self.direct.endpoints = endpoints.iter().map(|(address, _)| *address).collect();
        self.locals.send_modify(|local| {
            local.endpoints = endpoints;
            if let Some(net) = &mut local.net {
                net.have_port_map = self.direct.mapping.is_some();
            }
        });
    }

    fn probed(&mut self, report: Report) {
        self.direct.stun = None;
        let now = Instant::now();
        let Some(netmap) = self.netmap.clone() else {
            return;
        };
        let connected = self
            .relays
            .get(&self.home)
            .is_some_and(|relay| relay.connected);
        let home = self.direct.history.choose(
            &report,
            &netmap.derp,
            &netmap.scores,
            self.home,
            connected,
            now,
        );
        if home != self.home {
            self.settings.log(
                LogLevel::Debug,
                format_args!("home DERP region is now {home}"),
            );
            self.set_home(home);
        }
        let endpoints = self.endpoints(&report.global, now);
        self.direct.endpoints = endpoints.iter().map(|(address, _)| *address).collect();
        self.direct.endpoints_at = Some(now);
        self.direct.next_probe =
            Some(now + Duration::from_millis(rand::random_range(20_000..26_000)));
        let os_has_ipv6 = self.direct.addresses.iter().any(IpAddr::is_ipv6);
        self.locals.send_replace(Local {
            net: (home != 0).then(|| NetInfo {
                mapping_varies: report.mapping_varies,
                working_ipv6: Some(report.ipv6()),
                os_has_ipv6: Some(os_has_ipv6),
                working_udp: Some(report.udp()),
                have_port_map: self.direct.mapping.is_some(),
                preferred_derp: home,
                derp_latency: report.derp_latency(),
            }),
            endpoints,
            latencies: self.direct.history.recent(),
        });
        for peer in std::mem::take(&mut self.direct.calls) {
            self.call(peer, now);
        }
    }

    /// 告知对端的地址，公网地址在前。
    fn endpoints(&mut self, global: &[SocketAddr], now: Instant) -> Vec<(SocketAddr, u8)> {
        let Some(udp) = &self.direct.udp else {
            return Vec::new();
        };
        for address in global {
            self.direct.observed.insert(*address, now);
        }
        self.direct
            .observed
            .retain(|_, at| now.duration_since(*at) < ENDPOINT_LIFETIME);
        let mut observed: Vec<_> = self.direct.observed.iter().collect();
        observed.sort_by_key(|(address, at)| (std::cmp::Reverse(**at), **address));
        let mut endpoints: Vec<(SocketAddr, u8)> = observed
            .into_iter()
            .map(|(address, _)| (*address, ENDPOINT_STUN))
            .collect();
        if let Some(mapping) = &self.direct.mapping {
            let address = SocketAddr::V4(mapping.external);
            endpoints.retain(|(known, _)| *known != address);
            endpoints.insert(0, (address, ENDPOINT_PORT_MAPPED));
        }
        let ports = udp.ports();
        for ip in &self.direct.addresses {
            if let Some(port) = ports[usize::from(ip.is_ipv6())] {
                let address = SocketAddr::new(*ip, port);
                if endpoints.iter().all(|(known, _)| *known != address) {
                    endpoints.push((address, ENDPOINT_LOCAL));
                }
            }
        }
        endpoints
    }

    fn tunnel(&mut self, peer: NodePublic) -> Option<&mut Tunnel> {
        let netmap = self.netmap.as_ref()?;
        if !netmap.peers.contains_key(&peer) {
            return None;
        }
        if !self.tunnels.contains_key(&peer) {
            let index = self.next_index;
            self.next_index = self.next_index.wrapping_add(1) & 0x00ff_ffff;
            let tunn = Tunn::new(
                StaticSecret::from(netmap.node_key.0),
                PublicKey::from(peer.0.0),
                None,
                None,
                index,
                None,
            );
            self.indexes.insert(index, peer);
            self.tunnels.insert(
                peer,
                Tunnel {
                    tunn: Box::new(tunn),
                },
            );
        }
        self.tunnels.get_mut(&peer)
    }

    fn send(&mut self, packet: &[u8], buffer: &mut [u8]) {
        let Some(destination) = destination(packet) else {
            return;
        };
        let Some(peer) = self
            .netmap
            .as_ref()
            .and_then(|netmap| netmap.route(destination))
        else {
            return;
        };
        self.direct.last_active = Some(Instant::now());
        let Some(tunnel) = self.tunnel(peer) else {
            return;
        };
        if let TunnResult::WriteToNetwork(data) = tunnel.tunn.encapsulate(packet, buffer) {
            let data = data.to_vec();
            self.transmit(peer, data);
        }
    }

    fn receive(&mut self, event: Event, buffer: &mut [u8]) {
        match event {
            Event::Packet {
                region,
                source,
                data,
            } => {
                let known = self
                    .netmap
                    .as_ref()
                    .is_some_and(|netmap| netmap.peers.contains_key(&source));
                if !known {
                    return;
                }
                self.routes.insert(source, region);
                if let Some(relay) = self.relays.get_mut(&region) {
                    relay.last_used = Instant::now();
                }
                if disco::is_disco(&data) {
                    self.receive_relayed_disco(region, source, &data);
                } else {
                    self.decapsulate(source, &data, buffer);
                }
            }
            Event::Gone { region, peer } => {
                if self.routes.get(&peer) == Some(&region) {
                    self.routes.remove(&peer);
                }
            }
            Event::Connected(region) => {
                if let Some(relay) = self.relays.get_mut(&region) {
                    relay.connected = true;
                }
                self.settings.log(
                    LogLevel::Debug,
                    format_args!("DERP region {region} connected"),
                );
            }
            Event::Closed(region, reason) => {
                if let Some(relay) = self.relays.get_mut(&region) {
                    relay.connected = false;
                }
                self.settings.log(
                    LogLevel::Debug,
                    format_args!("DERP region {region} disconnected: {reason}"),
                );
            }
        }
    }

    fn receive_direct(&mut self, datagram: Datagram, buffer: &mut [u8]) {
        let Datagram { source, data, at } = datagram;
        if disco::is_disco(&data) {
            self.receive_disco(Route::direct(source), &data);
        } else if let Some((vni, control)) = disco::peel(&data) {
            let route = Route {
                address: source,
                vni: Some(vni),
            };
            let data = &data[disco::GENEVE..];
            if control {
                self.challenged(source, vni, data, at);
            } else if disco::is_disco(data) {
                self.receive_disco(route, data);
            } else if let Some(peer) = self.identify(route, data, buffer) {
                self.decapsulate(peer, data, buffer);
            }
        } else if netcheck::is_stun_reply(&data) {
            if let Some(probe) = &self.direct.stun
                && let Some(reply) = StunReply::parse(&data)
            {
                let _ = probe.try_send((reply, at));
            }
        } else if let Some(peer) = self.identify(Route::direct(source), &data, buffer) {
            self.decapsulate(peer, &data, buffer);
        }
    }

    /// 经 UDP 收到的 WireGuard 报文属于哪个对端。
    fn identify(&mut self, source: Route, data: &[u8], buffer: &mut [u8]) -> Option<NodePublic> {
        let index = match Tunn::parse_incoming_packet(data).ok()? {
            Packet::HandshakeInit(_) => {
                let limiter = self.handshakes.as_ref()?;
                let init = match limiter.verify_packet(Some(source.address.ip()), data, buffer) {
                    Ok(Packet::HandshakeInit(init)) => init,
                    Err(TunnResult::WriteToNetwork(cookie)) => {
                        let cookie = cookie.to_vec();
                        self.push(source, cookie, false, None);
                        return None;
                    }
                    _ => return None,
                };
                let secret = StaticSecret::from(self.netmap.as_ref()?.node_key.0);
                let opened = parse_handshake_anon(&secret, &PublicKey::from(&secret), &init);
                return Some(NodePublic(Public(opened.ok()?.peer_static_public)));
            }
            Packet::HandshakeResponse(packet) => packet.receiver_idx,
            Packet::PacketCookieReply(packet) => packet.receiver_idx,
            Packet::PacketData(packet) => packet.receiver_idx,
        };
        self.indexes.get(&(index >> 8)).copied()
    }

    fn receive_disco(&mut self, source: Route, data: &[u8]) {
        let now = Instant::now();
        let Some(sender) = disco::sender(data) else {
            return;
        };
        let Some(peers) = self
            .netmap
            .as_ref()
            .and_then(|netmap| netmap.discos.get(&sender).cloned())
        else {
            return;
        };
        let Some(message) = peers
            .first()
            .and_then(|peer| self.path(*peer, now))
            .and_then(|state| disco::Message::open(data, &state.boxer))
        else {
            return;
        };
        match message {
            disco::Message::Ping { id, .. } => {
                for peer in &peers {
                    if source.is_direct()
                        && let Some(state) = self.path(*peer, now)
                        && state.path.heard_ping(source.address, id, now)
                    {
                        return;
                    }
                }
                let Some(state) = self.direct.paths.get(&peers[0]) else {
                    return;
                };
                let pong = disco::Message::Pong {
                    id,
                    source: source.address,
                };
                let packet = pong.seal(&DiscoPublic(self.disco.public()), &state.boxer);
                self.push(source, packet, false, None);
                if !source.is_direct() {
                    // 对端已完成握手，之前的探测可能早于它到达而丢失。
                    self.ping_via(source, now);
                }
            }
            disco::Message::Pong { id, .. } => {
                for peer in &peers {
                    let Some(state) = self.direct.paths.get_mut(peer) else {
                        continue;
                    };
                    let (known, changed) = state.path.heard_pong(id, now);
                    if let Some(route) = changed {
                        let latency = state.path.latency().unwrap_or_default();
                        self.settings.log(
                            LogLevel::Debug,
                            format_args!(
                                "node {} now using {route} ({latency:.1?})",
                                peer.0.short()
                            ),
                        );
                    }
                    if known {
                        return;
                    }
                }
                self.answered_via(source, id, now);
            }
            // 只有经 DERP 收到的才能确认来自哪个节点。
            _ => {}
        }
    }

    fn receive_relayed_disco(&mut self, region: i32, source: NodePublic, data: &[u8]) {
        let now = Instant::now();
        let own = DiscoPublic(self.disco.public());
        let Some(state) = self.path(source, now) else {
            return;
        };
        if disco::sender(data) != Some(state.disco) {
            return;
        }
        match disco::Message::open(data, &state.boxer) {
            Some(disco::Message::Ping { id, .. }) => {
                let pong = disco::Message::Pong {
                    id,
                    source: netcheck::relay_address(region),
                };
                let packet = pong.seal(&own, &state.boxer);
                if let Some(relay) = self.relay(region) {
                    let _ = relay.queue.try_send(Outgoing::Send(source, packet));
                }
            }
            Some(disco::Message::CallMeMaybe(endpoints)) => {
                let probes = state.path.called(&endpoints, now);
                self.probe_path(source, probes, now);
            }
            Some(disco::Message::CallMeMaybeVia(endpoint)) => {
                self.called_via(source, endpoint, now);
            }
            Some(disco::Message::Allocated {
                generation,
                endpoint,
            }) => self.allocated(source, generation, endpoint, now),
            // 本机不提供中继，与中继的握手只经 UDP 进行。
            _ => {}
        }
    }

    fn decapsulate(&mut self, source: NodePublic, data: &[u8], buffer: &mut [u8]) {
        let sink = self.sink.clone();
        let Some(tunnel) = self.tunnel(source) else {
            return;
        };
        let mut replies = Vec::new();
        let mut delivered = false;
        let mut result = tunnel.tunn.decapsulate(None, data, buffer);
        loop {
            match result {
                TunnResult::WriteToNetwork(reply) => {
                    replies.push(reply.to_vec());
                    result = tunnel.tunn.decapsulate(None, &[], buffer);
                }
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                    if let Some(inputs) = sink.lock().unwrap().as_ref() {
                        deliver(inputs, packet.to_vec());
                    }
                    delivered = true;
                    break;
                }
                TunnResult::Done | TunnResult::Err(_) => break,
            }
        }
        if delivered {
            self.direct.last_active = Some(Instant::now());
        }
        for reply in replies {
            self.transmit(source, reply);
        }
    }

    fn timers(&mut self, buffer: &mut [u8]) {
        let mut outgoing = Vec::new();
        for (peer, tunnel) in &mut self.tunnels {
            if let TunnResult::WriteToNetwork(data) = tunnel.tunn.update_timers(buffer) {
                outgoing.push((*peer, data.to_vec()));
            }
        }
        for (peer, data) in outgoing {
            self.transmit(peer, data);
        }
        let now = Instant::now();
        if let Some(limiter) = &self.handshakes {
            limiter.reset_count();
        }
        let due: Vec<(NodePublic, Probes)> = self
            .direct
            .paths
            .iter_mut()
            .filter(|(_, state)| state.path.active())
            .map(|(peer, state)| (*peer, state.path.tick(now)))
            .collect();
        for (peer, probes) in due {
            self.probe_path(peer, probes, now);
        }
        self.tick_relays(now);
        let home = self.home;
        self.relays.retain(|region, relay| {
            *region == home || now.duration_since(relay.last_used) < RELAY_IDLE
        });
        let active = self
            .direct
            .last_active
            .is_some_and(|at| now.duration_since(at) < disco::SESSION_ACTIVE);
        // 尚无归属区域时对端无法联系本机，不论是否空闲都要重试。
        if self.direct.next_probe.is_some_and(|at| now >= at) && (active || home == 0) {
            self.start_probe(now);
        }
    }
}

/// 等待进行中的探测，没有时一直等待。探测异常结束时返回空报告。
async fn finished<T: Default>(task: &mut Option<AbortOnDropHandle<T>>) -> Option<T> {
    let Some(running) = task else {
        return std::future::pending().await;
    };
    let result = running.await.unwrap_or_default();
    *task = None;
    Some(result)
}

fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}
