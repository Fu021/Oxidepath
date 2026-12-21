//! EasyTier outbound on the upstream Rust core, following mihomo
//! `adapter/outbound/easytier.go`: the instance starts on first use, restarts
//! with backoff, and dials IPv4 through the core's user-space stack.

mod host;
mod overlay;
mod toml;

use std::{
    cell::RefCell,
    collections::HashMap,
    fs, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use easytier_core::{
    config::toml::TomlConfig,
    connectivity::composite::ConnectorHostAdapter,
    gateway::{DataPlaneTcpStream, DataPlaneUdpSocket},
    instance::{CoreHostAdapters, CoreInstance},
    process_runtime::CoreProcessRuntime,
};
use hickory_proto::op::Message;
use serde::{Deserialize, Deserializer};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::LocalSet,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, LogLevel},
    dns::Resolver,
    tunnel::{Target, check_dialer_cycle, statistics::make_id},
};

use super::{
    Dialing, HealthHistory,
    group::invalid,
    scalar::{Scalar, flag, strings, text},
};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// mihomo `C.DefaultTCPTimeout`, the context the tunnel dials with.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const INSTANCE_ID_FILE: &str = "instance_id";

type Host = ConnectorHostAdapter<host::Runtime, host::Environment>;
type Core = CoreInstance<Host>;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct EasyTierOptions {
    #[serde(deserialize_with = "text")]
    name: String,
    #[serde(default, deserialize_with = "text")]
    network_name: String,
    #[serde(default, deserialize_with = "text")]
    network_secret: String,
    #[serde(default, deserialize_with = "text")]
    hostname: String,
    #[serde(default, deserialize_with = "text")]
    ipv4: String,
    #[serde(default, deserialize_with = "flag")]
    dhcp: bool,
    #[serde(default, deserialize_with = "strings")]
    peers: Vec<String>,
    #[serde(default, deserialize_with = "strings")]
    listeners: Vec<String>,
    #[serde(default, deserialize_with = "optional_flag")]
    no_listener: Option<bool>,
    #[serde(default, deserialize_with = "strings")]
    mapped_listeners: Vec<String>,
    #[serde(default, deserialize_with = "strings")]
    exit_nodes: Vec<String>,
    #[serde(default, deserialize_with = "strings")]
    proxy_networks: Vec<String>,
    #[serde(default, deserialize_with = "text")]
    instance_name: String,
    #[serde(default, deserialize_with = "text")]
    state_dir: String,
    #[serde(default, deserialize_with = "flag")]
    udp: bool,
    #[serde(default, deserialize_with = "optional_flag")]
    accept_dns: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    enable_exit_node: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    enable_encryption: Option<bool>,
    #[serde(default, deserialize_with = "text")]
    encryption_algorithm: String,
    #[serde(default, deserialize_with = "optional_flag")]
    private_mode: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    latency_first: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    disable_p2p: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    enable_kcp_proxy: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    disable_kcp_input: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    enable_quic_proxy: Option<bool>,
    #[serde(default, deserialize_with = "optional_flag")]
    disable_quic_input: Option<bool>,
    #[serde(default, deserialize_with = "integer")]
    mtu: i64,
    #[serde(default, deserialize_with = "text")]
    tld_dns_zone: String,
    #[serde(default, deserialize_with = "optional_flag")]
    secure_mode: Option<bool>,
    #[serde(default, deserialize_with = "text")]
    local_private_key: String,
    #[serde(default, deserialize_with = "text")]
    local_public_key: String,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

/// A present null leaves mihomo's `*bool` unset.
fn optional_flag<'de, D: Deserializer<'de>>(input: D) -> Result<Option<bool>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flag {
        Bool(bool),
        Integer(i64),
        Unsigned(u64),
    }

    Ok(
        Option::<Flag>::deserialize(input)?.map(|value| match value {
            Flag::Bool(value) => value,
            Flag::Integer(value) => value != 0,
            Flag::Unsigned(value) => value != 0,
        }),
    )
}

fn integer<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    use serde::de::Error as _;
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid EasyTier integer")),
    }
}

pub(crate) struct EasyTier {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    pub server: Target,
    shared: Arc<Shared>,
    registration: u64,
}

/// Work for the instance thread. The core runs on its own current-thread
/// runtime like the reference's single-threaded WASM guest, so its generic
/// state never has to cross threads; only data-plane handles come back.
enum Request {
    Connect(
        SocketAddr,
        Duration,
        oneshot::Sender<io::Result<DataPlaneTcpStream>>,
    ),
    Bind(oneshot::Sender<io::Result<DataPlaneUdpSocket>>),
    Nodes(oneshot::Sender<Vec<overlay::Node>>),
}

struct Shared {
    name: String,
    config_toml: String,
    state_dir: PathBuf,
    instance_name: String,
    zone: String,
    underlay: Arc<host::Underlay>,
    ready: watch::Sender<bool>,
    requests: Mutex<Option<mpsc::UnboundedSender<Request>>>,
    closed: CancellationToken,
}

impl EasyTier {
    pub(super) fn new(options: EasyTierOptions, directory: &Path) -> io::Result<Self> {
        let instance_name = if options.instance_name.is_empty() {
            options.name.clone()
        } else {
            options.instance_name
        };
        let structured = toml::Config {
            network_name: options.network_name.clone(),
            network_secret: options.network_secret,
            hostname: options.hostname,
            ipv4: options.ipv4,
            dhcp: options.dhcp,
            peers: options.peers,
            listeners: options.listeners,
            no_listener: options.no_listener,
            mapped_listeners: options.mapped_listeners,
            exit_nodes: options.exit_nodes,
            proxy_networks: options.proxy_networks,
            instance_name: instance_name.clone(),
            accept_dns: options.accept_dns,
            enable_exit_node: options.enable_exit_node,
            enable_encryption: options.enable_encryption,
            encryption_algorithm: options.encryption_algorithm,
            private_mode: options.private_mode,
            latency_first: options.latency_first,
            disable_p2p: options.disable_p2p,
            enable_kcp_proxy: options.enable_kcp_proxy,
            disable_kcp_input: options.disable_kcp_input,
            enable_quic_proxy: options.enable_quic_proxy,
            disable_quic_input: options.disable_quic_input,
            mtu: options.mtu,
            tld_dns_zone: options.tld_dns_zone.clone(),
            secure_mode: options.secure_mode,
            local_private_key: options.local_private_key,
            local_public_key: options.local_public_key,
        };
        let config_toml = structured.render().map_err(invalid)?;
        let state_dir = if options.state_dir.is_empty() {
            Path::new("easytier").join(&options.name)
        } else {
            PathBuf::from(&options.state_dir)
        };
        let (state_dir, _) = crate::controller::ui::check_safe_path(directory, &state_dir)?;
        let host = if options.network_name.is_empty() {
            "easytier".to_owned()
        } else {
            options.network_name
        };
        let instance_name = if instance_name.is_empty() {
            "easytier".to_owned()
        } else {
            instance_name
        };
        let shared = Arc::new(Shared {
            name: options.name.clone(),
            config_toml,
            state_dir,
            instance_name,
            zone: overlay::normalize_zone(&options.tld_dns_zone),
            underlay: Arc::new(host::Underlay::new(
                options.name.clone(),
                options.dialer_proxy.clone(),
                options.dialing.clone(),
            )),
            ready: watch::Sender::new(false),
            requests: Mutex::new(None),
            closed: CancellationToken::new(),
        });
        let registration = register(&options.name, &shared);
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            server: Target { host, port: 0 },
            shared,
            registration,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(DataPlaneTcpStream, IpAddr)> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let deadline = Instant::now() + DIAL_TIMEOUT;
        self.shared
            .ensure_started(config, resolver, deadline)
            .await?;
        let ip = self
            .shared
            .resolve_ipv4(&target.host, config, resolver)
            .await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let address = SocketAddr::new(ip.into(), target.port);
        let stream = self
            .shared
            .request(|reply| Request::Connect(address, remaining, reply))
            .await??;
        Ok((stream, IpAddr::V4(ip)))
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        self.shared
            .ensure_started(config, resolver, Instant::now() + DIAL_TIMEOUT)
            .await?;
        let socket = self.shared.request(Request::Bind).await??;
        Ok(Association {
            socket,
            shared: Arc::clone(&self.shared),
        })
    }
}

impl Drop for EasyTier {
    fn drop(&mut self) {
        unregister(&self.name, self.registration);
        self.shared.closed.cancel();
    }
}

fn not_ready() -> io::Error {
    io::Error::other("easytier instance is not ready")
}

impl Shared {
    async fn ensure_started(
        self: &Arc<Self>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        deadline: Instant,
    ) -> io::Result<()> {
        self.underlay.update(config, resolver);
        {
            let mut requests = self.requests.lock().unwrap();
            if requests.is_none() {
                let (sender, receiver) = mpsc::unbounded_channel();
                let shared = Arc::clone(self);
                std::thread::Builder::new()
                    .name(format!("easytier-{}", self.name))
                    .spawn(move || shared.thread(receiver))?;
                *requests = Some(sender);
            }
        }
        let mut ready = self.ready.subscribe();
        let wait = async {
            tokio::select! {
                result = ready.wait_for(|ready| *ready) => result.map(|_| ()).map_err(|_| closed()),
                () = self.closed.cancelled() => Err(closed()),
            }
        };
        tokio::time::timeout_at(deadline, wait)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded"))?
    }

    async fn request<T>(&self, make: impl FnOnce(oneshot::Sender<T>) -> Request) -> io::Result<T> {
        let (reply, response) = oneshot::channel();
        let sender = self
            .requests
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(not_ready)?;
        sender.send(make(reply)).map_err(|_| closed())?;
        response.await.map_err(|_| not_ready())
    }

    fn warn(&self, message: std::fmt::Arguments<'_>) {
        let level = self
            .underlay
            .config()
            .map_or(LogLevel::Warning, |config| config.log_level());
        if level >= LogLevel::Warning {
            crate::logging::print(
                LogLevel::Warning,
                &format!("[EasyTier]({}) {message}", self.name),
            );
        }
    }

    fn thread(self: Arc<Self>, requests: mpsc::UnboundedReceiver<Request>) {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                self.warn(format_args!("start failed: {error}"));
                return;
            }
        };
        let current = Rc::new(RefCell::new(None::<Arc<Core>>));
        let local = LocalSet::new();
        local.block_on(&runtime, async {
            tokio::task::spawn_local(serve(Rc::clone(&current), requests));
            self.run(&current).await;
        });
        if let Some(core) = current.borrow_mut().take() {
            runtime.block_on(core.stop());
        }
        self.requests.lock().unwrap().take();
    }

    /// mihomo `EasyTier.loop`: start, serve until the instance stops, then
    /// restart; failures back off from 1s to 30s.
    async fn run(&self, current: &RefCell<Option<Arc<Core>>>) {
        let mut backoff = MIN_BACKOFF;
        while !self.closed.is_cancelled() {
            match self.init().await {
                Ok(core) => {
                    backoff = MIN_BACKOFF;
                    current.replace(Some(Arc::clone(&core)));
                    self.ready.send_replace(true);
                    tokio::select! {
                        () = core.wait() => {}
                        () = self.closed.cancelled() => {}
                    }
                    self.ready.send_replace(false);
                    current.replace(None);
                    core.stop().await;
                    if self.closed.is_cancelled() {
                        return;
                    }
                    self.warn(format_args!("instance stopped; restarting in {backoff:?}"));
                }
                Err(error) => {
                    self.warn(format_args!("start failed: {error}; retry in {backoff:?}"));
                }
            }
            tokio::select! {
                () = tokio::time::sleep(backoff) => {}
                () = self.closed.cancelled() => return,
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    async fn init(&self) -> anyhow::Result<Arc<Core>> {
        fs::create_dir_all(&self.state_dir)
            .map_err(|error| anyhow::anyhow!("easytier: create state-dir: {error}"))?;
        let stored = fs::read_to_string(self.state_dir.join(INSTANCE_ID_FILE)).unwrap_or_default();
        let id = match stored.trim() {
            "" => uuid::Uuid::new_v4(),
            text => parse_instance_id(text)?,
        }
        .hyphenated()
        .to_string();
        let source = toml::bind_identity(&self.config_toml, &id, &self.instance_name);
        let config = TomlConfig::new_from_str_with_source("WASI create config", &source)?;
        let runtime = Arc::new(host::Runtime(Arc::clone(&self.underlay)));
        let host = Arc::new(ConnectorHostAdapter::new(
            Arc::clone(&runtime),
            Arc::new(host::Environment),
        ));
        let mut adapters = CoreHostAdapters::new(
            host,
            runtime,
            Arc::new(host::Discard),
            CoreProcessRuntime::new(),
        );
        adapters.instance_runtime = Arc::new(host::Instance);
        adapters.config.set_smoltcp_stack(true);
        let core = CoreInstance::from_toml(config, adapters)?;
        write_instance_id(&self.state_dir, &id)?;
        core.start().await?;
        Ok(core)
    }

    async fn resolve_ipv4(
        &self,
        host: &str,
        config: &Config,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Ipv4Addr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip.to_canonical() {
                IpAddr::V4(ip) => Ok(ip),
                IpAddr::V6(_) => Err(io::Error::other(
                    "easytier: overlay dial supports IPv4 only",
                )),
            };
        }
        let nodes = self.request(Request::Nodes).await?;
        if let Some(ip) = overlay::lookup(host, &self.zone, &nodes) {
            return Ok(ip);
        }
        if overlay::is_magic(host, &self.zone) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("easytier: overlay hostname {host:?} was not found"),
            ));
        }
        config
            .lookup_proxy(host, 0, resolver.map(Arc::as_ref))
            .await?
            .into_iter()
            .find_map(|address| match address.ip().to_canonical() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("easytier: resolve {host:?}: no IPv4 address"),
                )
            })
    }
}

fn closed() -> io::Error {
    io::Error::other("easytier outbound closed")
}

async fn serve(
    current: Rc<RefCell<Option<Arc<Core>>>>,
    mut requests: mpsc::UnboundedReceiver<Request>,
) {
    while let Some(request) = requests.recv().await {
        let core = current.borrow().clone();
        tokio::task::spawn_local(async move {
            match request {
                Request::Connect(address, timeout, reply) => {
                    let result = match core {
                        Some(core) => core
                            .data_plane_tcp_connect(address, timeout)
                            .await
                            .map_err(io::Error::other),
                        None => Err(not_ready()),
                    };
                    let _ = reply.send(result);
                }
                Request::Bind(reply) => {
                    let result = match core {
                        Some(core) => core
                            .data_plane_udp_bind(0, DIAL_TIMEOUT)
                            .await
                            .map_err(io::Error::other),
                        None => Err(not_ready()),
                    };
                    let _ = reply.send(result);
                }
                Request::Nodes(reply) => {
                    let nodes = match core {
                        Some(core) => overlay_nodes(&core).await,
                        None => Vec::new(),
                    };
                    let _ = reply.send(nodes);
                }
            }
        });
    }
}

/// mihomo `EasyTier.overlayNodes`: this node, then every route.
async fn overlay_nodes(core: &Core) -> Vec<overlay::Node> {
    let mut nodes = Vec::new();
    let local = core.node_snapshot().await;
    let node = overlay::Node {
        hostname: local.hostname,
        ipv4: local.ipv4_addr.map(|inet| inet.address()),
    };
    if !node.hostname.is_empty() || node.ipv4.is_some() {
        nodes.push(node);
    }
    for route in core.route_snapshots().await {
        let Some(address) = route.ipv4_addr.and_then(|inet| inet.address) else {
            continue;
        };
        nodes.push(overlay::Node {
            hostname: route.hostname,
            ipv4: Some(Ipv4Addr::from(address.addr)),
        });
    }
    nodes
}

fn parse_instance_id(text: &str) -> anyhow::Result<uuid::Uuid> {
    let normalized = text.trim().replace('-', "");
    let mut bytes = [0; 16];
    if normalized.len() != 32 || hex::decode_to_slice(&normalized, &mut bytes).is_err() {
        anyhow::bail!("invalid EasyTier instance ID {text:?}");
    }
    Ok(uuid::Uuid::from_bytes(bytes))
}

fn write_instance_id(directory: &Path, id: &str) -> io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(directory.join(INSTANCE_ID_FILE))?
        .write_all(format!("{id}\n").as_bytes())
}

pub(crate) struct Association {
    socket: DataPlaneUdpSocket,
    shared: Arc<Shared>,
}

impl Association {
    pub async fn resolve(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        let ip = self
            .shared
            .resolve_ipv4(&target.host, config, resolver)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("can't resolve ip: {error}")))?;
        Ok(vec![SocketAddr::new(ip.into(), target.port)])
    }

    pub async fn send(&self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        if !address.is_ipv4() {
            return Err(io::Error::other(
                "easytier: overlay dial supports IPv4 only",
            ));
        }
        self.socket.send_to(payload, address).await.map(|_| ())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        let mut buffer = vec![0; u16::MAX as usize];
        let (size, source) = self.socket.recv_from(&mut buffer).await?;
        buffer.truncate(size);
        Ok((
            SocketAddr::new(source.ip().to_canonical(), source.port()),
            buffer,
        ))
    }
}

type Registry = HashMap<String, Vec<(u64, Weak<Shared>)>>;

/// mihomo `dns.RegisterEasyTierDnsClient`: the newest live outbound with a
/// name answers `easytier://<name>`.
static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);
static NEXT_REGISTRATION: AtomicU64 = AtomicU64::new(1);

fn register(name: &str, shared: &Arc<Shared>) -> u64 {
    let id = NEXT_REGISTRATION.fetch_add(1, Ordering::Relaxed);
    REGISTRY
        .lock()
        .unwrap()
        .entry(name.to_owned())
        .or_default()
        .push((id, Arc::downgrade(shared)));
    id
}

fn unregister(name: &str, id: u64) {
    let mut registry = REGISTRY.lock().unwrap();
    if let Some(entries) = registry.get_mut(name) {
        entries.retain(|(entry, _)| *entry != id);
        if entries.is_empty() {
            registry.remove(name);
        }
    }
}

/// The `easytier://<proxy>` nameserver.
pub(crate) async fn exchange_dns(
    name: &str,
    request: &Message,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Message> {
    let shared = REGISTRY
        .lock()
        .unwrap()
        .get(name)
        .and_then(|entries| {
            entries
                .iter()
                .rev()
                .find_map(|(_, shared)| shared.upgrade())
        })
        .ok_or_else(|| io::Error::other(format!("proxy {name:?} does not provide EasyTier DNS")))?;
    if request.queries.is_empty() {
        return Err(io::Error::other("should have one question at least"));
    }
    shared
        .ensure_started(config, resolver, Instant::now() + DIAL_TIMEOUT)
        .await?;
    let nodes = shared.request(Request::Nodes).await?;
    Ok(overlay::answer(request, &shared.zone, &nodes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_ids_accept_hyphenless_text() {
        let id = parse_instance_id("0123456789abcdef0123456789ABCDEF").unwrap();
        assert_eq!(
            id.hyphenated().to_string(),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert!(parse_instance_id("xyz").is_err());
    }
}
