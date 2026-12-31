//! Tailscale outbound following mihomo `adapter/outbound/tailscale.go`: a tsnet
//! node logs in on first use and dials through a private IP stack.
mod control;
mod derp;
mod disco;
mod dns;
mod doh;
mod exit;
mod forward;
mod keys;
mod netcheck;
mod node;
mod noise;
mod portmap;
mod state;
mod tailcfg;
mod tls;
mod udp;

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex as StdMutex, Weak, atomic::Ordering},
    time::Duration,
};

use hickory_proto::op::Message;
use ipnet::IpNet;
use portable_atomic::AtomicU64;
use serde::{Deserialize, Deserializer};
use tokio::{sync::Mutex, time::timeout};

use super::{
    Dialing, HealthHistory,
    ip_dns::query_families,
    ip_session::{Association, Lookup, Session, StackSettings},
    scalar::{flag, text},
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, check_dialer_cycle, ip_device::InputQueue, ip_tcp::Algorithm,
        statistics::make_id,
    },
};
use control::Dial;
use forward::Forwarder;
use node::{Handle, Netmap, Settings};

const DEFAULT_STATE_DIR: &str = "tailscale";
/// tsnet's netstack MTU.
const MTU: usize = 1280;
/// gVisor's first ephemeral port.
const STACK: StackSettings = StackSettings {
    first_udp_port: 16_000,
    // Tailscale has no ip-stack selector. Keep random loss on long
    // direct and relayed paths from stalling the inner TCP upload.
    congestion: Algorithm::Bbr3,
    input_queue: if cfg!(target_os = "linux") {
        InputQueue::Gro
    } else {
        InputQueue::Standard
    },
};
/// How long a dial waits for the node to reach Running.
const READY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct TailscaleOptions {
    #[serde(deserialize_with = "text")]
    name: String,
    #[serde(default, deserialize_with = "text")]
    hostname: String,
    #[serde(default, deserialize_with = "text")]
    auth_key: String,
    #[serde(default)]
    advertise_tags: Vec<String>,
    #[serde(default, deserialize_with = "text")]
    control_url: String,
    #[serde(default, deserialize_with = "text")]
    state_dir: String,
    #[serde(default, deserialize_with = "flag")]
    ephemeral: bool,
    #[serde(default, deserialize_with = "flag")]
    udp: bool,
    #[serde(default, deserialize_with = "optional_flag")]
    accept_routes: Option<bool>,
    #[serde(default, deserialize_with = "text")]
    exit_node: String,
    #[serde(default, deserialize_with = "optional_flag")]
    exit_node_allow_lan_access: Option<bool>,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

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

/// tsnet's default hostname: the executable's base name.
fn default_hostname() -> String {
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .and_then(|path| {
            path.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "tsnet".into())
}

pub(crate) struct Tailscale {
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

struct Shared {
    name: String,
    hostname: String,
    auth_key: String,
    advertise_tags: Arc<[String]>,
    control_url: String,
    state_dir: PathBuf,
    ephemeral: bool,
    route_all: bool,
    exit_node: String,
    allow_lan: bool,
    dialer_proxy: String,
    dialing: Dialing,
    id: String,
    runtime: Mutex<Option<Runtime>>,
}

struct Runtime {
    handle: Handle,
    attached: Option<(Vec<IpNet>, Arc<Session>)>,
}

/// 与 tailcfg.CheckTag 一致，标签名只接受 ASCII 字母、数字和连字符。
fn check_tag(tag: &str) -> io::Result<()> {
    let reason = match tag.strip_prefix("tag:") {
        None => "tags must start with 'tag:'",
        Some("") => "tag names must not be empty",
        Some(name) if !name.as_bytes()[0].is_ascii_alphabetic() => {
            "tag names must start with a letter, after 'tag:'"
        }
        Some(name)
            if name
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && b != b'-') =>
        {
            "tag names can only contain numbers, letters, or dashes"
        }
        Some(_) => return Ok(()),
    };
    Err(super::group::invalid(format!(
        "invalid advertise-tags {tag:?}: {reason}"
    )))
}

impl Tailscale {
    pub(super) fn new(options: TailscaleOptions, directory: &Path) -> io::Result<Self> {
        for tag in &options.advertise_tags {
            check_tag(tag)?;
        }
        let state_dir = if options.state_dir.is_empty() {
            PathBuf::from(DEFAULT_STATE_DIR)
        } else {
            PathBuf::from(&options.state_dir)
        };
        let (state_dir, _) = crate::controller::ui::check_safe_path(directory, &state_dir)?;
        let id = make_id();
        let shared = Arc::new(Shared {
            name: options.name.clone(),
            hostname: if options.hostname.is_empty() {
                default_hostname()
            } else {
                options.hostname.clone()
            },
            auth_key: options.auth_key,
            advertise_tags: options.advertise_tags.into(),
            control_url: options.control_url.clone(),
            state_dir,
            ephemeral: options.ephemeral,
            // tsnet 每次启动都从 NewPrefs 开始，未设置时不接受子网路由。
            route_all: options.accept_routes.unwrap_or(false),
            exit_node: options.exit_node,
            allow_lan: options.exit_node_allow_lan_access.unwrap_or(false),
            dialer_proxy: options.dialer_proxy.clone(),
            dialing: options.dialing.clone(),
            id: id.clone(),
            runtime: Mutex::new(None),
        });
        let registration = register(&options.name, &shared);
        Ok(Self {
            server: Target {
                host: if options.control_url.is_empty() {
                    DEFAULT_STATE_DIR.into()
                } else {
                    options.control_url
                },
                port: 0,
            },
            name: options.name,
            id,
            health: HealthHistory::default(),
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            shared,
            registration,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let (session, netmap) = Box::pin(self.shared.ready(config, resolver)).await?;
        let addresses: Vec<IpAddr> = match target.host.parse::<IpAddr>() {
            Ok(address) => vec![address],
            Err(_) => {
                let forwarder = self.shared.forwarder(&session, &netmap, config, resolver);
                let families = query_families(&self.dialing, config);
                Box::pin(forwarder.lookup(&target.host, families)).await?
            }
        };
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let target = Target {
                host: address.to_string(),
                port: target.port,
            };
            match Box::pin(session.clone().connect_checked(
                &self.dialing,
                None,
                &target,
                config,
                resolver,
                &|_| Ok(()),
            ))
            .await
            {
                Ok(connected) => return Ok(connected),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let (session, _) = Box::pin(self.shared.ready(config, resolver)).await?;
        let shared = Arc::downgrade(&self.shared);
        let (config, resolver) = (config.clone(), resolver.cloned());
        let lookup: Lookup = Arc::new(move |target: Target, families| {
            let (shared, config, resolver) = (shared.clone(), config.clone(), resolver.clone());
            Box::pin(async move {
                let shared = shared
                    .upgrade()
                    .ok_or_else(|| io::Error::other("Tailscale outbound closed"))?;
                let (session, netmap) = Box::pin(shared.ready(&config, resolver.as_ref())).await?;
                let forwarder = shared.forwarder(&session, &netmap, &config, resolver.as_ref());
                let addresses = forwarder.lookup(&target.host, families).await?;
                Ok(addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port))
                    .collect())
            })
        });
        session
            .associate_with(&self.dialing, None, None, Some(lookup))
            .await
    }
}

impl Drop for Tailscale {
    fn drop(&mut self) {
        unregister(&self.name, self.registration);
    }
}

impl Shared {
    fn dial(&self, config: &Arc<Config>, resolver: Option<&Arc<Resolver>>) -> Dial {
        Dial {
            id: self.id.clone(),
            dialer_proxy: self.dialer_proxy.clone(),
            dialing: self.dialing.clone(),
            config: config.clone(),
            resolver: resolver.cloned(),
        }
    }

    fn forwarder(
        &self,
        session: &Arc<Session>,
        netmap: &Arc<Netmap>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> Forwarder {
        Forwarder {
            session: Arc::clone(session),
            netmap: Arc::clone(netmap),
            dial: self.dial(config, resolver),
        }
    }

    fn settings(&self, config: &Arc<Config>, resolver: Option<&Arc<Resolver>>) -> Settings {
        Settings {
            name: self.name.clone(),
            dial: self.dial(config, resolver),
            control_url: self.control_url.clone(),
            state_dir: self.state_dir.clone(),
            hostname: self.hostname.clone(),
            auth_key: self.auth_key.clone(),
            advertise_tags: Arc::clone(&self.advertise_tags),
            ephemeral: self.ephemeral,
            route_all: self.route_all,
            exit_node: self.exit_node.clone(),
            allow_lan: self.allow_lan,
            log_level: config.log_level(),
        }
    }

    /// Starts the node on first use, as mihomo's `ensureStarted` does.
    async fn start(&self, config: &Arc<Config>, resolver: Option<&Arc<Resolver>>) {
        let mut runtime = self.runtime.lock().await;
        if runtime.is_none() {
            *runtime = Some(Runtime {
                handle: node::start(Arc::new(self.settings(config, resolver))),
                attached: None,
            });
        }
    }

    /// The current netmap once the node is Running.
    async fn netmap(&self) -> io::Result<Arc<Netmap>> {
        let (mut netmaps, error) = {
            let runtime = self.runtime.lock().await;
            let runtime = runtime
                .as_ref()
                .ok_or_else(|| io::Error::other("Tailscale is not started"))?;
            (runtime.handle.netmap.clone(), runtime.handle.error.clone())
        };
        let waited = timeout(READY_TIMEOUT, netmaps.wait_for(Option::is_some)).await;
        match waited {
            Ok(Ok(netmap)) => Ok(netmap.clone().unwrap()),
            Ok(Err(_)) => Err(io::Error::other("Tailscale outbound closed")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Tailscale is not running: {}",
                    error.lock().unwrap().clone()
                ),
            )),
        }
    }

    async fn ready(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Arc<Session>, Arc<Netmap>)> {
        self.start(config, resolver).await;
        let netmap = self.netmap().await?;
        let mut runtime = self.runtime.lock().await;
        let runtime = runtime
            .as_mut()
            .ok_or_else(|| io::Error::other("Tailscale is not started"))?;
        if let Some((addresses, session)) = &runtime.attached
            && *addresses == netmap.addresses
            && session.running()
        {
            return Ok((session.clone(), netmap));
        }
        let remote = netmap
            .addresses
            .first()
            .map(IpNet::addr)
            .ok_or_else(|| io::Error::other("Tailscale node has no addresses"))?;
        let session = Session::new(&netmap.addresses, MTU, STACK, remote).await?;
        let packets = runtime.handle.packets.clone();
        let sink = runtime.handle.sink.clone();
        session.attach(remote, move |inputs, mut outgoing| async move {
            *sink.lock().unwrap() = Some(inputs);
            while let Some(packet) = outgoing.recv().await {
                if packets.send(packet).await.is_err() {
                    break;
                }
            }
            Ok(())
        });
        runtime.attached = Some((netmap.addresses.clone(), session.clone()));
        Ok((session, netmap))
    }
}

type Registry = HashMap<String, Vec<(u64, Weak<Shared>)>>;

/// mihomo `dns.RegisterTailscaleDnsClient`: the newest live outbound with a
/// name answers `tailscale://<name>`.
static REGISTRY: LazyLock<StdMutex<Registry>> = LazyLock::new(StdMutex::default);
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

/// The `tailscale://<proxy>` nameserver.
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
        .ok_or_else(|| {
            io::Error::other(format!("proxy {name:?} does not provide Tailscale DNS"))
        })?;
    if request.queries.is_empty() {
        return Err(io::Error::other("should have one question at least"));
    }
    let (session, netmap) = Box::pin(shared.ready(config, resolver)).await?;
    let forwarder = shared.forwarder(&session, &netmap, config, resolver);
    let mut reply = forwarder.query(request).await?;
    reply.metadata.id = request.metadata.id;
    Ok(reply)
}
