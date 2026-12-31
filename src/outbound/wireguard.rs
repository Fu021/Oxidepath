mod amnezia;
mod bind;
mod relay;
mod workers;

use std::{
    collections::VecDeque,
    future, io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bind::{Binding, Transport};
use boringtun::{
    noise::{Tunn, TunnResult, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};

use crate::{
    config::{Config, LogLevel},
    dns::Resolver,
    tunnel::{
        Target, check_dialer_cycle, ip_device, ip_stream::TunnelStream, ip_tcp::Algorithm,
        statistics::make_id,
    },
};

use super::{
    Dialing, HealthHistory,
    group::invalid,
    ip_dns::{RemoteDns, Stack, Tunnel, dial_order, query_families},
    ip_session::StackSettings,
    ip_udp::{UdpPorts, UdpSockets},
    scalar::{Scalar, default_on_null, flag, strings, text},
};

const QUEUE_SIZE: usize = 128;
const STAGED_PACKETS: usize = 128;
const MAX_PACKET: usize = u16::MAX as usize;
const DEFAULT_MTU: usize = 1408;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct PeerOptions {
    #[serde(deserialize_with = "text")]
    server: String,
    #[serde(deserialize_with = "integer")]
    port: i64,
    #[serde(deserialize_with = "text")]
    public_key: String,
    #[serde(deserialize_with = "text")]
    pre_shared_key: String,
    #[serde(deserialize_with = "reserved")]
    reserved: Option<[u8; 3]>,
    #[serde(deserialize_with = "strings")]
    allowed_ips: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct StackOptions {
    #[serde(deserialize_with = "text")]
    mode: String,
    #[serde(deserialize_with = "text")]
    congestion_controller: String,
}

impl StackOptions {
    pub(super) fn settings(&self) -> StackSettings {
        StackSettings {
            first_udp_port: if self.mode.eq_ignore_ascii_case("gvisor") {
                16_000
            } else {
                49_152
            },
            congestion: Algorithm::named(&self.congestion_controller),
            input_queue: ip_device::InputQueue::Standard,
        }
    }

    pub(super) fn mode(&self) -> &str {
        &self.mode
    }

    pub(super) fn congestion(&self) -> &str {
        &self.congestion_controller
    }

    pub(super) fn valid_mode(&self) -> bool {
        matches!(
            self.mode.to_ascii_lowercase().as_str(),
            "" | "auto" | "mips" | "gvisor"
        )
    }

    pub(super) fn valid_congestion(&self) -> bool {
        matches!(
            self.congestion_controller.to_ascii_lowercase().as_str(),
            "" | "cubic" | "reno" | "bbr" | "bbr3"
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct WireGuardOptions {
    #[serde(deserialize_with = "text")]
    name: String,
    #[serde(default, deserialize_with = "text")]
    ip: String,
    #[serde(default, deserialize_with = "text")]
    ipv6: String,
    #[serde(deserialize_with = "text")]
    private_key: String,
    #[serde(default, deserialize_with = "integer")]
    workers: i64,
    #[serde(default, deserialize_with = "flag")]
    udp: bool,
    #[serde(default, deserialize_with = "integer")]
    mtu: i64,
    #[serde(default, deserialize_with = "integer")]
    persistent_keepalive: i64,
    #[serde(default, deserialize_with = "integer")]
    refresh_server_ip_interval: i64,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(default, deserialize_with = "default_on_null")]
    ip_stack: StackOptions,
    amnezia_wg_option: Option<amnezia::Options>,
    #[serde(default, deserialize_with = "default_on_null")]
    peers: Vec<PeerOptions>,
    #[serde(default, deserialize_with = "flag")]
    remote_dns_resolve: bool,
    #[serde(default, deserialize_with = "strings")]
    dns: Vec<String>,
    #[serde(flatten)]
    endpoint: PeerOptions,
    #[serde(flatten)]
    dialing: Dialing,
}

struct Peer {
    endpoint: Target,
    public_key: Vec<u8>,
    pre_shared_key: Vec<u8>,
    reserved: [u8; 3],
    allowed_ips: Vec<String>,
}

impl Peer {
    async fn resolve(
        &self,
        dialing: &Dialing,
        config: &Config,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<SocketAddr> {
        let mut addresses = config
            .lookup_proxy(
                &self.endpoint.host,
                self.endpoint.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        // mihomo resolves peer endpoints with the node's ip-version.
        dialing.order_addresses(&mut addresses);
        // An address literal reaches the reference's bind without conversion.
        let literal = self.endpoint.host.parse::<std::net::IpAddr>().is_ok();
        addresses
            .into_iter()
            .next()
            .map(|address| match literal {
                true => address,
                false => crate::egress::convert_ip4p(address),
            })
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }
}

pub(crate) struct WireGuard {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    pub server: Target,
    local_addresses: Vec<IpNet>,
    private_key: Vec<u8>,
    peers: Vec<Peer>,
    default_reserved: [u8; 3],
    amnezia: Option<amnezia::Options>,
    mtu: i64,
    workers: i64,
    stack: StackSettings,
    persistent_keepalive: i64,
    refresh_server_ip_interval: i64,
    remote_dns: Option<Arc<RemoteDns>>,
    session: Mutex<Option<Arc<Session>>>,
}

impl WireGuard {
    pub(super) fn new(mut options: WireGuardOptions) -> io::Result<Self> {
        let local_addresses = [(options.ip.as_str(), 32), (options.ipv6.as_str(), 128)]
            .into_iter()
            .filter(|(address, _)| !address.is_empty())
            .map(|(address, prefix)| {
                if address.contains('/') {
                    address.parse().map_err(invalid)
                } else {
                    IpNet::new(address.parse().map_err(invalid)?, prefix).map_err(invalid)
                }
            })
            .collect::<io::Result<Vec<IpNet>>>()?;
        if local_addresses.is_empty() {
            return Err(invalid("WireGuard requires a local address"));
        }
        if !options.ip_stack.valid_mode() {
            return Err(invalid("invalid WireGuard IP stack mode"));
        }
        if !options.ip_stack.valid_congestion() {
            return Err(invalid("invalid WireGuard congestion controller"));
        }
        let default_reserved = options.endpoint.reserved;
        if let Some(amnezia) = &options.amnezia_wg_option {
            amnezia.validate_config()?;
        }
        let private_key = decode_key(&options.private_key)?;
        if options.peers.is_empty() {
            options.endpoint.allowed_ips = local_addresses
                .iter()
                .map(|address| match address {
                    IpNet::V4(_) => "0.0.0.0/0".into(),
                    IpNet::V6(_) => "::/0".into(),
                })
                .collect();
            options.peers.push(options.endpoint);
        }
        let peers = options
            .peers
            .into_iter()
            .map(|peer| {
                if peer.allowed_ips.is_empty() {
                    return Err(invalid("missing allowed-ips for WireGuard peer"));
                }
                Ok(Peer {
                    endpoint: Target {
                        host: peer.server,
                        port: peer.port as u16,
                    },
                    public_key: decode_key(&peer.public_key)?,
                    pre_shared_key: decode_key(&peer.pre_shared_key)?,
                    reserved: peer.reserved.or(default_reserved).unwrap_or_default(),
                    allowed_ips: peer.allowed_ips,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let remote_dns = (options.remote_dns_resolve && !options.dns.is_empty())
            .then(|| RemoteDns::new(&options.dns).map(Arc::new))
            .transpose()?;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing.datagram(),
            server: peers[0].endpoint.clone(),
            local_addresses,
            peers,
            private_key,
            default_reserved: default_reserved.unwrap_or_default(),
            amnezia: options.amnezia_wg_option,
            mtu: options.mtu,
            workers: options.workers,
            stack: options.ip_stack.settings(),
            persistent_keepalive: options.persistent_keepalive,
            refresh_server_ip_interval: options.refresh_server_ip_interval,
            remote_dns,
            session: Mutex::new(None),
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(TunnelStream, IpAddr)> {
        let session = self.session(config, resolver).await?;
        let addresses = resolve(
            self.remote_dns.as_deref(),
            target,
            &session,
            &self.dialing,
            true,
            config,
            resolver,
        )
        .await?;
        let mut last_error = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let Some(index) = session.routes.peer(address.ip()) else {
                continue;
            };
            let Some(stack) = session.stacks.for_ip(address.ip()) else {
                continue;
            };
            match stack.net.tcp_connect(address).await {
                Ok(stream) => {
                    let endpoint = *session.peers[index].endpoint.borrow();
                    return Ok((TunnelStream::new(stream, session), endpoint.ip()));
                }
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let session = self.session(config, resolver).await?;
        Ok(Association {
            sockets: UdpSockets::bind(session.stacks.ipv4.as_ref(), session.stacks.ipv6.as_ref())
                .await?,
            remote_dns: self.remote_dns.clone(),
            dialing: self.dialing.clone(),
            session,
        })
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let session = {
            let mut current = self.session.lock().await;
            if let Some(session) = current
                .as_ref()
                .filter(|session| session.tasks.iter().all(|task| !task.is_finished()))
            {
                Arc::clone(session)
            } else {
                Arc::clone(current.insert(Arc::new(self.open(config, resolver).await?)))
            }
        };
        if self.refresh_server_ip_interval != 0
            && let Ok(mut refreshed) = session.refreshed.try_lock()
            && refreshed.elapsed()
                > Duration::from_secs(self.refresh_server_ip_interval.max(0) as u64)
        {
            match self.refresh(&session, config, resolver).await {
                Ok(()) => *refreshed = Instant::now(),
                Err(error) => crate::logging::print(
                    LogLevel::Warning,
                    &format!(
                        "[WG]({})UpdateServerAddr failed to generate wireguard ipc conf: {error}",
                        self.name
                    ),
                ),
            }
        }
        Ok(session)
    }

    async fn refresh(
        &self,
        session: &Session,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<()> {
        let Some(binding) = session.binding.opened() else {
            return Ok(());
        };
        let mut updates = Vec::new();
        for (peer, current) in self.peers.iter().zip(&session.peers) {
            let endpoint = peer.resolve(&self.dialing, config, resolver).await?;
            if *current.endpoint.borrow() != endpoint {
                let transport = Transport::open(
                    &self.dialer_proxy,
                    &self.dialing,
                    binding.as_ref(),
                    endpoint,
                    config,
                    resolver,
                )
                .await?;
                updates.push((
                    current,
                    PeerUpdate {
                        endpoint,
                        transport,
                    },
                ));
            }
        }
        for (peer, update) in updates {
            let endpoint = update.endpoint;
            peer.updates
                .send(update)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            peer.endpoint
                .clone()
                .wait_for(|current| *current == endpoint)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    }

    async fn open(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Session> {
        let private_key = fixed_key(&self.private_key)?;
        if self.local_addresses.iter().any(|local| {
            use tokio_smoltcp::smoltcp::wire::IpAddress;
            let address = IpAddress::from(local.addr());
            !address.is_unicast() && !address.is_unspecified()
        }) {
            return Err(invalid("invalid WireGuard local address"));
        }
        let mtu = if self.mtu == 0 {
            DEFAULT_MTU
        } else {
            usize::try_from(self.mtu)
                .ok()
                .filter(|mtu| (68..=MAX_PACKET - 64).contains(mtu))
                .ok_or_else(|| invalid("invalid WireGuard MTU"))?
        };
        if mtu < 1280
            && self
                .local_addresses
                .iter()
                .any(|address| matches!(address, IpNet::V6(_)))
        {
            return Err(invalid("invalid WireGuard IPv6 MTU"));
        }
        let count = workers::count(self.workers)?;
        let keepalive = u16::try_from(self.persistent_keepalive).map_err(invalid)?;
        let amnezia = self
            .amnezia
            .as_ref()
            .map(amnezia::Options::profile)
            .transpose()?
            .map(Arc::new);
        let legacy = amnezia.as_ref().is_some_and(|profile| !profile.is_v3());
        let mut prepared = Vec::with_capacity(self.peers.len());
        let mut senders = Vec::with_capacity(self.peers.len());
        let mut routes = Vec::with_capacity(self.peers.len());
        for (index, peer) in self.peers.iter().enumerate() {
            let public_key = PublicKey::from(fixed_key(&peer.public_key)?);
            let preshared = if peer.pre_shared_key.is_empty() {
                None
            } else {
                Some(fixed_key(&peer.pre_shared_key)?)
            };
            for prefix in &peer.allowed_ips {
                routes.push((prefix.parse::<IpNet>().map_err(invalid)?, index));
            }
            let endpoint = peer.resolve(&self.dialing, config, resolver).await?;
            let (sender, packets) = mpsc::channel(QUEUE_SIZE);
            let ready = Arc::new(AtomicBool::new(legacy));
            senders.push(PeerQueue {
                sender,
                ready: Arc::clone(&ready),
            });
            prepared.push((
                endpoint,
                public_key,
                preshared,
                peer.reserved,
                packets,
                ready,
            ));
        }
        routes.sort_by_key(|(prefix, _)| prefix.prefix_len());
        let routes = Arc::new(Routes(routes));
        let mut stacks = Families::default();
        let mut incoming = Families::default();
        let mut outgoing = Families::default();
        let udp_ports = UdpPorts::new(self.stack.first_udp_port);
        for local in &self.local_addresses {
            // An entire handshake backlog can be echoed before the
            // application next polls its UDP socket. Bound memory even
            // when a peer advertises an unusually large MTU.
            let buffers = tokio_smoltcp::BufferSize {
                udp_rx_meta_size: STAGED_PACKETS,
                udp_rx_size: STAGED_PACKETS * mtu.min(DEFAULT_MTU),
                ..Default::default()
            };
            let (net, input, output) = ip_device::stack(
                *local,
                mtu,
                self.stack.congestion,
                buffers,
                self.stack.input_queue,
            )
            .await?;
            *stacks.for_ip_mut(local.addr()) = Some(Stack {
                address: local.addr(),
                udp_ports: udp_ports.clone(),
                net,
            });
            *incoming.for_ip_mut(local.addr()) = Some(input);
            *outgoing.for_ip_mut(local.addr()) = Some(output);
        }
        let mut tasks = Vec::with_capacity(3 * count + 2);
        let workers = workers::Workers::start(
            count,
            (config.log_level() == LogLevel::Debug).then(|| self.name.as_str().into()),
            &mut tasks,
        );
        let learned_ipv4_reserved = (self.peers.len() > 1).then_some(self.default_reserved);
        // The v3 device starts its TUN reader before applying the private
        // key and s4. Both address families share this one read loop.
        let prefix = Arc::new(AtomicUsize::new(
            amnezia
                .as_ref()
                .map_or(0, |profile| profile.initial_prefix()),
        ));
        tasks.push(tokio::spawn(forward(
            outgoing,
            senders,
            Arc::clone(&routes),
            Arc::clone(&prefix),
        )));
        // Derive all peer keys off the I/O worker. Do not start any
        // individual peer until the device configuration is complete.
        let peer_routes = Arc::clone(&routes);
        let (peers, sessions) = tokio::task::spawn_blocking(move || {
            let mut peers = Vec::with_capacity(prepared.len());
            let mut sessions = Vec::with_capacity(prepared.len());
            let local_public = amnezia
                .as_ref()
                .map(|_| PublicKey::from(&StaticSecret::from(private_key)));
            if let Some(profile) = &amnezia {
                prefix.store(profile.transport_prefix(), Ordering::Release);
            }
            let rate_limiter = amnezia
                .as_ref()
                .filter(|profile| profile.disables_cookies() || profile.has_timers())
                .zip(local_public.as_ref())
                .map(|(profile, local)| {
                    let limit = if profile.disables_cookies() {
                        u64::MAX
                    } else {
                        10
                    };
                    Arc::new(RateLimiter::new(local, limit))
                });
            for (index, (endpoint, public_key, preshared, reserved, packets, ready)) in
                prepared.into_iter().enumerate()
            {
                let codec = amnezia
                    .as_ref()
                    .zip(local_public.as_ref())
                    .map(|(profile, local)| {
                        amnezia::Codec::new(
                            Arc::clone(profile),
                            local.as_bytes(),
                            public_key.as_bytes(),
                        )
                    });
                let tunnel = Tunn::new(
                    StaticSecret::from(private_key),
                    public_key,
                    preshared,
                    (keepalive != 0).then_some(keepalive),
                    index as u32,
                    rate_limiter.clone(),
                );
                let (updates, changes) = mpsc::channel(1);
                let (bound, current) = watch::channel(endpoint);
                peers.push(PeerHandle {
                    updates,
                    endpoint: current,
                });
                let (offer, pending) = oneshot::channel();
                let crypto = workers::Crypto::new(tunnel, workers.clone());
                let timers = amnezia
                    .as_ref()
                    .and_then(|profile| profile.timers(keepalive));
                let rate_limiter = rate_limiter.clone();
                let incoming = incoming.clone();
                let routes = Arc::clone(&peer_routes);
                let start = async move {
                    let transport = pending.await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                    PeerSession {
                        transport,
                        crypto,
                        configured_reserved: reserved,
                        active_reserved: reserved,
                        learned_ipv4_reserved,
                        amnezia: codec,
                        timers,
                        rate_limiter,
                        mtu,
                        index,
                        endpoint: bound,
                        incoming,
                        routes,
                    }
                    .run(packets, changes)
                    .await
                };
                sessions.push((endpoint, offer, ready, start));
            }
            (peers, sessions)
        })
        .await
        .map_err(io::Error::other)?;
        let (binding, activation) = Binding::start(self, config, resolver, sessions);
        tasks.push(activation);
        Ok(Session {
            binding,
            stacks,
            peers,
            refreshed: Mutex::new(Instant::now()),
            routes,
            tasks,
        })
    }
}

async fn resolve(
    remote_dns: Option<&RemoteDns>,
    target: &Target,
    session: &Arc<Session>,
    dialing: &Dialing,
    stream: bool,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Vec<SocketAddr>> {
    let mut addresses = match remote_dns {
        Some(remote) => {
            let families = query_families(dialing, config);
            remote
                .resolve(target, session, families, config, resolver)
                .await?
        }
        None => {
            config
                .lookup(&target.host, target.port, resolver.map(Arc::as_ref))
                .await?
        }
    };
    dial_order(
        &mut addresses,
        target,
        dialing,
        config,
        stream && remote_dns.is_some(),
    );
    Ok(addresses)
}

fn decode_key(key: &str) -> io::Result<Vec<u8>> {
    crate::go_base64::STD.decode(key).map_err(invalid)
}

fn fixed_key(key: &[u8]) -> io::Result<[u8; 32]> {
    key.try_into()
        .map_err(|_| invalid("invalid WireGuard key length"))
}

fn integer<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid WireGuard integer")),
    }
}

fn reserved<'de, D: Deserializer<'de>>(input: D) -> Result<Option<[u8; 3]>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Bytes {
        Base64(String),
        List(Vec<Option<Scalar>>),
    }

    let bytes = match Option::<Bytes>::deserialize(input)? {
        None => return Ok(None),
        Some(Bytes::Base64(text)) => decode_key(&text).map_err(D::Error::custom)?,
        Some(Bytes::List(values)) => values
            .into_iter()
            .map(|value| {
                let Some(value) = value else {
                    return Ok(0);
                };
                // Numeric values narrow to a byte, but strings must parse as uint8.
                let quoted = matches!(value, Scalar::Text(_));
                let number = value
                    .unsigned()
                    .ok_or_else(|| D::Error::custom("invalid WireGuard reserved byte"))?;
                if quoted {
                    u8::try_from(number).map_err(D::Error::custom)
                } else {
                    Ok(number as u8)
                }
            })
            .collect::<Result<Vec<_>, D::Error>>()?,
    };
    match bytes.as_slice() {
        [] => Ok(None),
        &[a, b, c] => Ok(Some([a, b, c])),
        _ => Err(D::Error::custom("WireGuard reserved requires three bytes")),
    }
}

#[derive(Clone)]
struct Families<T> {
    ipv4: Option<T>,
    ipv6: Option<T>,
}

impl<T> Default for Families<T> {
    fn default() -> Self {
        Self {
            ipv4: None,
            ipv6: None,
        }
    }
}

impl<T> Families<T> {
    fn for_ip(&self, ip: IpAddr) -> Option<&T> {
        if ip.is_ipv4() {
            self.ipv4.as_ref()
        } else {
            self.ipv6.as_ref()
        }
    }

    fn for_ip_mut(&mut self, ip: IpAddr) -> &mut Option<T> {
        if ip.is_ipv4() {
            &mut self.ipv4
        } else {
            &mut self.ipv6
        }
    }
}

struct Routes(Vec<(IpNet, usize)>);

impl Routes {
    fn peer(&self, address: IpAddr) -> Option<usize> {
        self.0
            .iter()
            .rev()
            .find(|(prefix, _)| prefix.contains(&address))
            .map(|(_, index)| *index)
    }
}

struct Session {
    binding: Arc<Binding>,
    stacks: Families<Stack>,
    peers: Vec<PeerHandle>,
    refreshed: Mutex<Instant>,
    routes: Arc<Routes>,
    tasks: Vec<JoinHandle<io::Result<()>>>,
}

impl Tunnel for Session {
    fn dns_stack(&self, address: IpAddr) -> Option<&Stack> {
        self.routes.peer(address)?;
        self.stacks.for_ip(address)
    }
}

struct PeerHandle {
    updates: mpsc::Sender<PeerUpdate>,
    endpoint: watch::Receiver<SocketAddr>,
}

struct PeerUpdate {
    endpoint: SocketAddr,
    transport: Transport,
}

impl Drop for Session {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Debug, PartialEq)]
struct OutboundPacket {
    payload: Vec<u8>,
    prefix: usize,
}

// The per-peer handshake queue retains the newest packets. Keep the
// sampled prefix with each payload until there is a session to seal it.
fn stage(queue: &mut VecDeque<OutboundPacket>, packet: OutboundPacket) {
    if queue.len() == STAGED_PACKETS {
        queue.pop_front();
    }
    queue.push_back(packet);
}

struct PeerQueue {
    sender: mpsc::Sender<OutboundPacket>,
    ready: Arc<AtomicBool>,
}

async fn forward(
    mut outputs: Families<mpsc::Receiver<Vec<u8>>>,
    peers: Vec<PeerQueue>,
    routes: Arc<Routes>,
    prefix: Arc<AtomicUsize>,
) -> io::Result<()> {
    while outputs.ipv4.is_some() || outputs.ipv6.is_some() {
        // Sample before blocking, even if this read ends up unroutable.
        let prefix = prefix.load(Ordering::Acquire);
        let packet = tokio::select! {
            packet = next_packet(&mut outputs.ipv4) => packet,
            packet = next_packet(&mut outputs.ipv6) => packet,
        };
        if let Some(packet) = packet
            && let Some(index) = Tunn::dst_address(&packet).and_then(|ip| routes.peer(ip))
            // WireGuard checks the selected peer when reading from the
            // interface. A packet read before startup is never staged.
            && peers[index].ready.load(Ordering::Acquire)
        {
            let _ = peers[index].sender.try_send(OutboundPacket {
                payload: packet,
                prefix,
            });
        }
    }
    Ok(())
}

async fn next_packet(packets: &mut Option<mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    let packet = match packets {
        Some(packets) => packets.recv().await,
        None => future::pending().await,
    };
    if packet.is_none() {
        *packets = None;
    }
    packet
}

struct PeerSession {
    transport: Transport,
    crypto: workers::Crypto,
    configured_reserved: [u8; 3],
    active_reserved: [u8; 3],
    learned_ipv4_reserved: Option<[u8; 3]>,
    amnezia: Option<amnezia::Codec>,
    timers: Option<amnezia::timing::Timers>,
    rate_limiter: Option<Arc<RateLimiter>>,
    mtu: usize,
    index: usize,
    endpoint: watch::Sender<SocketAddr>,
    incoming: Families<mpsc::Sender<Vec<u8>>>,
    routes: Arc<Routes>,
}

enum Transmission {
    Protocol,
    Keepalive,
    Data(usize),
}

impl PeerSession {
    async fn run(
        mut self,
        mut outgoing: mpsc::Receiver<OutboundPacket>,
        mut updates: mpsc::Receiver<PeerUpdate>,
    ) -> io::Result<()> {
        let mut receive_buffer = vec![0; MAX_PACKET];
        let mut send_buffer = vec![0; MAX_PACKET];
        let mut staged = VecDeque::new();
        let milliseconds = if self.timers.is_some() { 50 } else { 250 };
        let mut timer = interval(Duration::from_millis(milliseconds));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // A peer with persistent keepalive starts a handshake even if the
        // first routed packet belongs to a different peer.
        self.crypto.local().defer_handshake_confirmation();
        let mut startup_keepalive = self.crypto.local().persistent_keepalive().is_some();
        if startup_keepalive {
            let result = self
                .crypto
                .local()
                .format_handshake_initiation(&mut send_buffer, false);
            self.handle(result, Transmission::Protocol).await?;
        }
        loop {
            let mut flush = false;
            let mut confirm = false;
            let result = tokio::select! {
                update = updates.recv() => {
                    let Some(update) = update else { return Ok(()); };
                    self.transport = update.transport;
                    self.endpoint.send_replace(update.endpoint);
                    self.active_reserved = self.configured_reserved;
                    continue;
                },
                packet = outgoing.recv() => match packet {
                    Some(packet) => {
                        if let Some(timers) = &mut self.timers {
                            if timers.exhausted() {
                                timers.allow_new_handshake();
                            } else if timers.session_expired()
                                || self.crypto.local().time_since_last_handshake().is_none()
                            {
                                timers.restart_attempts();
                            }
                            if timers.session_expired() {
                                timers.request_refresh();
                                stage(&mut staged, packet);
                                continue;
                            }
                        }
                        if self.crypto.local().time_since_last_handshake().is_none() {
                            stage(&mut staged, packet);
                            self.crypto.local().format_handshake_initiation(&mut send_buffer, false)
                        } else {
                            self.send_data(packet, &mut send_buffer).await?;
                            continue;
                        }
                    },
                    None => return Ok(()),
                },
                received = self.transport.recv(&mut receive_buffer) => {
                    let (received_source, size) = match received {
                        Ok((source, size)) if size >= 4 => (source, size),
                        Ok(_) => continue,
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => continue,
                        Err(error) => return Err(error),
                    };
                    let span = if let Some(codec) = &mut self.amnezia {
                        let Some(span) = codec.receive(&mut receive_buffer[..size]) else { continue; };
                        span
                    } else {
                        receive_buffer[1..4].fill(0);
                        0..size
                    };
                    if self.timers.as_ref().is_some_and(|timers| !timers.permits_receive(&receive_buffer[span.clone()])) {
                        continue;
                    }
                    let source = received_source.map_or_else(|| self.endpoint.borrow().ip(), |addr| addr.ip());
                    let result = self.crypto.process(&mut receive_buffer, Some((source, span.clone())), &mut send_buffer).await?;
                    let packet = &receive_buffer[span];
                    let verified = authenticated(packet[0], &result);
                    if let Some(timers) = &mut self.timers && verified {
                        let data = matches!(&result, TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..));
                        timers.received(packet, data);
                    }
                    if verified {
                        let mut roamed = false;
                        if let Some(remote) = received_source
                            && remote != *self.endpoint.borrow()
                            && self.transport.roam(remote)?
                        {
                            self.endpoint.send_replace(remote);
                            roamed = true;
                        }
                        // The reference's unconnected UDP bind learns mapped IPv4 addresses
                        // and roamed endpoints. Its per-endpoint override is keyed by the
                        // originally configured address.
                        if let Some(reserved) = self.learned_ipv4_reserved
                            && self.amnezia.is_none()
                            && (roamed || (source.is_ipv4() && self.transport.learns_mapped_ipv4()))
                        {
                            self.active_reserved = reserved;
                        }
                    }
                    confirm = packet[0] == 2 && matches!(result, TunnResult::Done);
                    flush = confirm || matches!(result, TunnResult::WriteToNetwork(_));
                    result
                },
                _ = timer.tick() => match &mut self.timers {
                    Some(timers) => {
                        use amnezia::timing::Action;

                        if let Some(limiter) = &self.rate_limiter {
                            limiter.reset_count();
                        }
                        match timers.tick() {
                            Some(Action::Handshake) => self.crypto.local().format_handshake_initiation(&mut send_buffer, false),
                            Some(Action::Retry) => self.crypto.local().format_handshake_initiation(&mut send_buffer, true),
                            Some(Action::Keepalive) if timers.can_send_keepalive() => {
                                self.send_keepalive(&mut send_buffer).await?;
                                continue;
                            }
                            Some(Action::Keepalive) => {
                                timers.request_refresh();
                                TunnResult::Done
                            }
                            None => TunnResult::Done,
                        }
                    }
                    None => {
                        let result = self.crypto.local().update_timers(&mut send_buffer);
                        if self.crypto.local().is_expired() {
                            staged.clear();
                        }
                        result
                    }
                },
            };
            self.handle(result, Transmission::Protocol).await?;
            if flush {
                // Persistent keepalive was staged before any application data.
                // Otherwise either queue can supply confirmation at counter 0.
                if confirm && startup_keepalive {
                    self.send_keepalive(&mut send_buffer).await?;
                    startup_keepalive = false;
                    confirm = false;
                }
                loop {
                    let result = self.crypto.local().decapsulate(None, &[], &mut send_buffer);
                    if !matches!(result, TunnResult::WriteToNetwork(_)) {
                        break;
                    }
                    confirm = false;
                    self.handle(result, Transmission::Protocol).await?;
                }
                if !staged.is_empty()
                    && self.crypto.local().time_since_last_handshake().is_some()
                    && !self
                        .timers
                        .as_ref()
                        .is_some_and(|timers| timers.session_expired())
                {
                    while let Some(packet) = staged.pop_front() {
                        confirm = false;
                        self.send_data(packet, &mut send_buffer).await?;
                    }
                }
                if confirm {
                    self.send_keepalive(&mut send_buffer).await?;
                }
            }
        }
    }

    async fn send_data(
        &mut self,
        mut packet: OutboundPacket,
        buffer: &mut Vec<u8>,
    ) -> io::Result<()> {
        if let Some(codec) = &mut self.amnezia {
            codec.pad_transport(&mut packet.payload, self.mtu, packet.prefix);
        }
        let result = self
            .crypto
            .process(&mut packet.payload, None, buffer)
            .await?;
        self.handle(result, Transmission::Data(packet.prefix)).await
    }

    async fn send_keepalive(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        let mut payload = Vec::new();
        if let Some(codec) = &mut self.amnezia {
            codec.pad_transport(&mut payload, self.mtu, codec.transport_prefix());
        }
        let result = self.crypto.process(&mut payload, None, buffer).await?;
        self.handle(result, Transmission::Keepalive).await
    }

    async fn handle(
        &mut self,
        result: TunnResult<'_>,
        transmission: Transmission,
    ) -> io::Result<()> {
        match result {
            TunnResult::Done | TunnResult::Err(_) => {}
            TunnResult::WriteToNetwork(packet) => {
                let result = if let Some(codec) = &mut self.amnezia {
                    let prefix = match transmission {
                        Transmission::Data(prefix) => prefix,
                        _ => codec.transport_prefix(),
                    };
                    codec.send(&mut self.transport, packet, prefix).await
                } else {
                    packet[1..4].copy_from_slice(&self.active_reserved);
                    self.transport.send(packet).await
                };
                if result.is_ok()
                    && let Some(timers) = &mut self.timers
                {
                    timers.sent(packet, matches!(transmission, Transmission::Keepalive));
                }
                if let Err(error) = result
                    && error.kind() != io::ErrorKind::ConnectionRefused
                {
                    return Err(error);
                }
            }
            TunnResult::WriteToTunnelV4(packet, source) => self.deliver(packet, source.into()),
            TunnResult::WriteToTunnelV6(packet, source) => self.deliver(packet, source.into()),
        }
        Ok(())
    }

    fn deliver(&self, packet: &[u8], source: IpAddr) {
        if self.routes.peer(source) == Some(self.index)
            && let Some(sender) = self.incoming.for_ip(source)
        {
            let _ = sender.try_send(packet.to_vec());
        }
    }
}

fn authenticated(kind: u8, result: &TunnResult<'_>) -> bool {
    match (kind, result) {
        (1, TunnResult::WriteToNetwork(reply)) => reply.first() == Some(&2),
        (2, TunnResult::Done) => true,
        (
            4,
            TunnResult::Done | TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..),
        ) => true,
        _ => false,
    }
}

pub(crate) struct Association {
    sockets: UdpSockets,
    remote_dns: Option<Arc<RemoteDns>>,
    dialing: Dialing,
    session: Arc<Session>,
}

impl Association {
    pub async fn resolve(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        resolve(
            self.remote_dns.as_deref(),
            target,
            &self.session,
            &self.dialing,
            false,
            config,
            resolver,
        )
        .await
    }

    pub async fn send(&self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if self.session.routes.peer(address.ip()).is_none() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        self.sockets
            .socket(address.ip())
            .ok_or(io::ErrorKind::AddrNotAvailable)?
            .send_to(payload, address)
            .await?;
        Ok(())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.sockets.receive().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_confirmation_preserves_counter_zero_for_queued_data() {
        for defer in [false, true] {
            let left = StaticSecret::from([1; 32]);
            let right = StaticSecret::from([2; 32]);
            let left_public = PublicKey::from(&left);
            let mut sender = Tunn::new(left, PublicKey::from(&right), None, None, 1, None);
            let mut peer = Tunn::new(right, left_public, None, None, 2, None);
            if defer {
                sender.defer_handshake_confirmation();
            }
            let mut tx = [0; 256];
            let mut rx = [0; 256];
            let mut payload = [0; 20];
            payload[0] = 0x45;
            payload[3] = 20;
            let TunnResult::WriteToNetwork(init) = sender.encapsulate(&payload, &mut tx) else {
                panic!("expected handshake initiation");
            };
            let TunnResult::WriteToNetwork(response) = peer.decapsulate(None, init, &mut rx) else {
                panic!("expected handshake response");
            };
            let result = sender.decapsulate(None, response, &mut tx);
            if defer {
                assert!(matches!(result, TunnResult::Done));
            } else {
                assert!(matches!(result, TunnResult::WriteToNetwork(p) if p.len() == 32));
            }
            // A replay must never be treated as another confirmation request.
            let replay = sender.decapsulate(None, response, &mut tx);
            assert!(!authenticated(2, &replay));
            let TunnResult::WriteToNetwork(data) = sender.decapsulate(None, &[], &mut tx) else {
                panic!("expected queued packet");
            };
            assert_eq!(data[8..16], u64::from(!defer).to_le_bytes());
            assert!(matches!(
                peer.decapsulate(None, data, &mut rx),
                TunnResult::WriteToTunnelV4(p, _) if p == payload
            ));
        }
    }

    #[test]
    fn handshake_queue_evicts_the_oldest_payload_and_its_prefix() {
        let mut staged = VecDeque::new();
        for id in 0..160u8 {
            stage(
                &mut staged,
                OutboundPacket {
                    payload: vec![id],
                    prefix: usize::from(id % 16),
                },
            );
        }
        assert_eq!(staged.len(), 128);
        for (id, packet) in (32..160u8).zip(staged) {
            assert_eq!(packet.payload, [id]);
            assert_eq!(packet.prefix, usize::from(id % 16));
        }
    }

    #[tokio::test]
    async fn device_samples_prefix_before_read_across_families() {
        let (ipv4, v4) = mpsc::channel(1);
        let (ipv6, v6) = mpsc::channel(1);
        let (first, mut a) = mpsc::channel(1);
        let (second, mut b) = mpsc::channel(1);
        let prefix = Arc::new(AtomicUsize::new(0));
        let queue = |sender| PeerQueue {
            sender,
            ready: Arc::new(AtomicBool::new(true)),
        };
        let reader = forward(
            Families {
                ipv4: Some(v4),
                ipv6: Some(v6),
            },
            vec![queue(first), queue(second)],
            Arc::new(Routes(vec![
                ("10.88.0.1/32".parse().unwrap(), 0),
                ("fd88::1/128".parse().unwrap(), 1),
            ])),
            Arc::clone(&prefix),
        );
        tokio::pin!(reader);
        // Poll explicitly so changing s4 never depends on the test scheduler.
        assert!(futures_util::poll!(&mut reader).is_pending());
        prefix.store(9, Ordering::Release);
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[16..].copy_from_slice(&[10, 88, 0, 1]);
        ipv4.try_send(packet.clone()).unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert_eq!(a.try_recv().unwrap().prefix, 0);
        prefix.store(16, Ordering::Release);
        let mut other = vec![0; 40];
        other[0] = 0x60;
        other[24..].copy_from_slice(&"fd88::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        ipv6.try_send(other).unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert_eq!(b.try_recv().unwrap().prefix, 9);
        ipv4.try_send(packet).unwrap();
        assert!(futures_util::poll!(&mut reader).is_pending());
        assert_eq!(a.try_recv().unwrap().prefix, 16);
    }

    #[tokio::test]
    async fn packets_are_admitted_only_after_the_selected_peer_starts() {
        let routes = Routes(vec![
            ("0.0.0.0/0".parse().unwrap(), 0),
            ("10.88.0.1/32".parse().unwrap(), 1),
        ]);
        let (input, output) = mpsc::channel(4);
        let (default, mut active) = mpsc::channel(4);
        let (specific, mut starting) = mpsc::channel(4);
        let ready = Arc::new(AtomicBool::new(false));
        let worker = tokio::spawn(forward(
            Families {
                ipv4: Some(output),
                ipv6: None,
            },
            vec![
                PeerQueue {
                    sender: default,
                    ready: Arc::new(AtomicBool::new(true)),
                },
                PeerQueue {
                    sender: specific,
                    ready: Arc::clone(&ready),
                },
            ],
            Arc::new(routes),
            Arc::new(AtomicUsize::new(0)),
        ));
        let packet = |last| {
            let mut bytes = vec![0; 20];
            bytes[0] = 0x45;
            bytes[16..].copy_from_slice(&[10, 88, 0, last]);
            bytes
        };
        input.send(packet(1)).await.unwrap();
        // This packet crosses the same FIFO, so the first dispatch is complete.
        input.send(packet(2)).await.unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(2), active.recv())
            .await
            .unwrap();
        assert_eq!(
            delivered,
            Some(OutboundPacket {
                payload: packet(2),
                prefix: 0
            })
        );
        ready.store(true, Ordering::Release);
        input.send(packet(1)).await.unwrap();
        drop(input);
        worker.await.unwrap().unwrap();
        assert_eq!(
            starting.recv().await,
            Some(OutboundPacket {
                payload: packet(1),
                prefix: 0
            })
        );
        assert_eq!(starting.recv().await, None);
        assert_eq!(active.recv().await, None);
    }
}
