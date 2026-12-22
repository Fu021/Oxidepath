//! The tsnet node: login and map polling against the coordination server, and a
//! WireGuard data plane to every peer relayed through DERP.
//!
//! Peers reach this node through its home DERP region, which it reports as
//! `NetInfo.PreferredDERP`. No UDP endpoints are advertised, so magicsock on
//! the other side keeps using the relay path.
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use ipnet::IpNet;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{MissedTickBehavior, interval, sleep, timeout},
};

use super::{
    super::ip_session::{IpPacketSender, deliver},
    control::{Client, ControlUrl, Dial, server_key},
    derp::{self, Event, Outgoing},
    dns::{self, Outcome, Snapshot},
    keys::{DiscoPublic, NodePublic, Private},
    state::{self, Store},
    tailcfg::{self, CAPABILITY_VERSION, DerpRegion, Hostinfo, MapRequest, NetInfo, Node},
};
use crate::config::LogLevel;

/// `version.Long` of the pinned tailscale module.
const TAILSCALE_VERSION: &str = "1.102.3";
const TICK: Duration = Duration::from_millis(250);
const BUFFER: usize = 65536;
/// `disco.Magic`: path discovery messages, which this relay-only node ignores.
const DISCO_MAGIC: &[u8] = "TS💬".as_bytes();

pub(super) struct Settings {
    pub name: String,
    pub dial: Dial,
    pub control_url: String,
    pub state_dir: PathBuf,
    pub hostname: String,
    pub auth_key: String,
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

    fn hostinfo(&self, backend_log_id: &str, home: i32) -> Hostinfo {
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
            no_logs_no_support: true,
            machine: std::env::consts::ARCH.to_owned(),
            userspace: true,
            userspace_router: true,
            net_info: (home != 0).then(|| NetInfo {
                preferred_derp: home,
                working_udp: None,
                derp_latency: BTreeMap::new(),
            }),
        }
    }
}

/// The data-plane view of one netmap.
pub(super) struct Netmap {
    pub node_key: Private,
    pub addresses: Vec<IpNet>,
    pub dns: Snapshot,
    derp: BTreeMap<i32, DerpRegion>,
    /// Communicable peers and their home DERP region.
    peers: HashMap<NodePublic, i32>,
    /// Eligible routes, longest prefix first and lowest node ID among equals.
    routes: Vec<(IpNet, NodePublic)>,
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
    let (homes, home) = watch::channel(0);
    let (packets, outgoing) = mpsc::channel(1024);
    let error = Arc::new(Mutex::new(String::from("Tailscale is starting")));
    let sink: Sink = Arc::default();
    let control = tokio::spawn(control(settings.clone(), netmaps, home, error.clone()));
    let engine = tokio::spawn(
        Engine {
            settings,
            sink: sink.clone(),
            netmap: None,
            key: None,
            tunnels: HashMap::new(),
            next_index: 1,
            relays: HashMap::new(),
            home: 0,
            homes,
            events: None,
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
    mut home: watch::Receiver<i32>,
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
    let disco = Private::generate();
    let log_id = store.backend_log_id();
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
            home: &mut home,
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
    home: &'a mut watch::Receiver<i32>,
    mapped: bool,
}

fn prefs<'a>(settings: &'a Settings, url: &'a ControlUrl) -> state::Prefs<'a> {
    state::Prefs {
        control_url: &url.text,
        hostname: &settings.hostname,
        route_all: settings.route_all,
        exit_node_ip: "",
        exit_node_id: "",
        allow_lan: settings.allow_lan,
    }
}

impl Session<'_> {
    async fn login(&mut self, client: &Client, node_key: &Private) -> io::Result<state::Login> {
        let settings = self.settings;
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
            followup: String::new(),
            hostinfo: settings.hostinfo(self.log_id, *self.home.borrow()),
            ephemeral: settings.ephemeral,
            node_key_signature: None,
        };
        loop {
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
        let home = *self.home.borrow_and_update();
        let request = |home: i32, stream: bool| MapRequest {
            version: CAPABILITY_VERSION,
            compress: "zstd",
            keep_alive: stream,
            node_key: NodePublic(node_key.public()),
            disco_key: DiscoPublic(self.disco.public()),
            stream,
            hostinfo: settings.hostinfo(self.log_id, home),
            endpoints: Vec::new(),
            endpoint_types: Vec::new(),
            omit_peers: !stream,
        };
        let mut stream = client.map(&request(home, true)).await?;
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
                    let Some(netmap) = state.build(settings, &node_key) else {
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
                    self.netmaps.send_replace(Some(Arc::new(netmap)));
                }
                changed = self.home.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    let lite = request(*self.home.borrow_and_update(), false);
                    let client = client.clone();
                    tokio::spawn(async move {
                        if let Ok(mut response) = client.map(&lite).await {
                            while let Ok(Some(_)) = response.next().await {}
                        }
                    });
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
    dns: tailcfg::DnsConfig,
    domain: String,
    profiles: HashMap<i64, tailcfg::UserProfile>,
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
            self.derp = map.regions;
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
        if !response.domain.is_empty() {
            self.domain = response.domain;
        }
        for profile in response.user_profiles {
            self.profiles.insert(profile.id, profile);
        }
        changed
    }

    fn build(&self, settings: &Settings, node_key: &Private) -> Option<Netmap> {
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
        let exit = exit_node(settings, self_node, &peers);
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
        Some(Netmap {
            node_key: node_key.clone(),
            addresses,
            dns: Snapshot::build(self_node, &peers, &self.dns, exit.is_some()),
            derp: self.derp.clone(),
            peers: peers
                .iter()
                .map(|node| (node.key, node.derp_region()))
                .collect(),
            routes: routes
                .into_iter()
                .map(|(prefix, _, key)| (prefix, key))
                .collect(),
        })
    }
}

/// `tsaddr.IsTailscaleIP`: the CGNAT range and the Tailscale ULA.
fn is_tailscale_ip(address: IpAddr) -> bool {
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
fn offers_exit(node: &Node) -> bool {
    let has = |v4: bool| {
        node.allowed_ips
            .iter()
            .any(|p| p.prefix_len() == 0 && p.addr().is_ipv4() == v4)
    };
    has(true) && has(false)
}

/// Resolves the `exit-node` option against the netmap like `SetExitNodeIP`
/// (an IP or a unique node name) and `AutoExitNode` (`auto:*`).
fn exit_node(settings: &Settings, self_node: &Node, peers: &[&Node]) -> Option<i64> {
    let wanted = settings.exit_node.as_str();
    if wanted.is_empty() {
        return None;
    }
    if wanted.starts_with("auto:") {
        let home = self_node.derp_region();
        return peers
            .iter()
            .filter(|node| offers_exit(node) && node.online != Some(false))
            .min_by_key(|node| (node.derp_region() != home, node.id))
            .map(|node| node.id);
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

struct Engine {
    settings: Arc<Settings>,
    sink: Sink,
    netmap: Option<Arc<Netmap>>,
    key: Option<[u8; 32]>,
    tunnels: HashMap<NodePublic, Tunnel>,
    next_index: u32,
    relays: HashMap<i32, mpsc::Sender<Outgoing>>,
    home: i32,
    homes: watch::Sender<i32>,
    events: Option<mpsc::Sender<Event>>,
}

impl Engine {
    async fn run(
        mut self,
        mut netmaps: watch::Receiver<Option<Arc<Netmap>>>,
        mut outgoing: mpsc::Receiver<Vec<u8>>,
    ) {
        let (events, mut incoming) = mpsc::channel::<Event>(1024);
        self.events = Some(events);
        let mut ticks = interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut buffer = vec![0u8; BUFFER];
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
                packet = outgoing.recv() => match packet {
                    Some(packet) => self.send(&packet, &mut buffer),
                    None => return,
                },
                Some(event) = incoming.recv() => self.receive(event, &mut buffer),
                _ = ticks.tick() => self.timers(&mut buffer),
            }
        }
    }

    fn update(&mut self, netmap: Arc<Netmap>) {
        if self.key != Some(netmap.node_key.0) {
            // DERP 连接以节点密钥认证，换钥后全部重建。
            self.key = Some(netmap.node_key.0);
            self.relays.clear();
            self.tunnels.clear();
            self.home = 0;
        }
        self.tunnels.retain(|key, _| netmap.peers.contains_key(key));
        if self.home == 0 || !netmap.derp.contains_key(&self.home) {
            let home = netmap
                .derp
                .values()
                .filter(|region| {
                    !region.avoid
                        && !region.no_measure_no_home
                        && region.nodes.iter().any(|node| !node.stun_only)
                })
                .map(|region| region.region_id)
                .min()
                .unwrap_or(0);
            self.netmap = Some(netmap);
            if home != 0 {
                if let Some(previous) = self.relays.get(&self.home) {
                    let _ = previous.try_send(Outgoing::Preferred(false));
                }
                self.home = home;
                if let Some(relay) = self.relay(home) {
                    let _ = relay.try_send(Outgoing::Preferred(true));
                }
                self.homes.send_replace(home);
            }
        } else {
            self.netmap = Some(netmap);
        }
    }

    fn relay(&mut self, region: i32) -> Option<&mpsc::Sender<Outgoing>> {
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
            self.relays.insert(region, sender);
        }
        self.relays.get(&region)
    }

    fn transmit(&mut self, peer: NodePublic, data: &[u8]) {
        let Some(region) = self
            .netmap
            .as_ref()
            .and_then(|netmap| netmap.peers.get(&peer).copied())
            .filter(|region| *region != 0)
        else {
            return;
        };
        if let Some(relay) = self.relay(region) {
            let _ = relay.try_send(Outgoing::Send(peer, data.to_vec()));
        }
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
        let Some(tunnel) = self.tunnel(peer) else {
            return;
        };
        if let TunnResult::WriteToNetwork(data) = tunnel.tunn.encapsulate(packet, buffer) {
            let data = data.to_vec();
            self.transmit(peer, &data);
        }
    }

    fn receive(&mut self, event: Event, buffer: &mut [u8]) {
        let (source, data) = match event {
            Event::Packet { source, data } => (source, data),
            Event::Connected(region) => {
                self.settings.log(
                    LogLevel::Debug,
                    format_args!("DERP region {region} connected"),
                );
                return;
            }
            Event::Closed(region, reason) => {
                self.settings.log(
                    LogLevel::Debug,
                    format_args!("DERP region {region} disconnected: {reason}"),
                );
                return;
            }
        };
        if data.starts_with(DISCO_MAGIC) {
            // 未通告直连端点，对端经 DERP 发来的探测无需应答。
            return;
        }
        let sink = self.sink.clone();
        let Some(tunnel) = self.tunnel(source) else {
            return;
        };
        let mut replies = Vec::new();
        let mut result = tunnel.tunn.decapsulate(None, &data, buffer);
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
                    break;
                }
                TunnResult::Done | TunnResult::Err(_) => break,
            }
        }
        for reply in replies {
            self.transmit(source, &reply);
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
            self.transmit(peer, &data);
        }
    }
}

fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

/// `LocalClient.QueryDNS`: MagicDNS answers locally, other names go to the
/// tailnet's resolvers, and without any the forwarder answers SERVFAIL.
pub(super) async fn query(netmap: &Netmap, request: &Message) -> io::Result<Message> {
    match netmap.dns.respond(request) {
        Outcome::Reply(reply) => Ok(reply),
        Outcome::Forward(resolvers) => {
            let servers: Vec<SocketAddr> = resolvers
                .iter()
                .filter_map(|r| resolver_address(r))
                .collect();
            if servers.is_empty() {
                return Ok(dns::servfail(request));
            }
            let packet = request.to_vec().map_err(io::Error::other)?;
            let mut last = io::Error::from(io::ErrorKind::TimedOut);
            for server in servers {
                match forward(server, &packet).await {
                    Ok(reply) => {
                        let mut reply = Message::from_vec(&reply).map_err(io::Error::other)?;
                        reply.metadata.id = request.metadata.id;
                        return Ok(reply);
                    }
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}

fn resolver_address(text: &str) -> Option<SocketAddr> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some(address);
    }
    text.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}

async fn forward(server: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    socket.send(packet).await?;
    let mut buffer = vec![0u8; 65535];
    let size = timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    buffer.truncate(size);
    Ok(buffer)
}

/// Resolves a host name through the tailnet's DNS for dials.
pub(super) async fn lookup(
    netmap: &Netmap,
    host: &str,
    families: (bool, bool),
) -> io::Result<Vec<IpAddr>> {
    let mut name = Name::from_ascii(host).map_err(|_| {
        io::Error::new(io::ErrorKind::NotFound, format!("can't resolve ip: {host}"))
    })?;
    name.set_fqdn(true);
    let mut found = Vec::new();
    let mut missing = false;
    for (wanted, kind) in [(families.0, RecordType::A), (families.1, RecordType::AAAA)] {
        if !wanted {
            continue;
        }
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(name.clone(), kind));
        let reply = query(netmap, &request).await?;
        match reply.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => missing = true,
            code => {
                return Err(io::Error::other(format!(
                    "can't resolve ip: {host}: {code}"
                )));
            }
        }
        found.extend(
            reply
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                    _ => None,
                }),
        );
    }
    if found.is_empty() {
        let reason = if missing {
            "no such host"
        } else {
            "no address"
        };
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("can't resolve ip: {host}: {reason}"),
        ));
    }
    Ok(found)
}
