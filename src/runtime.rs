use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use futures_util::future::join_all;
use socket2::{Domain, Socket, Type};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Mutex, RwLock as AsyncRwLock, mpsc},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, ControllerOverrides, LogLevel, SettingsPatch},
    controller::{server::Servers, storage::Store},
    dns::{self, Resolver},
    inbound::{
        Binding, Protocol,
        access::ListenerPatch,
        mieru as mieru_inbound, quic as quic_inbound, shadowsocks as shadowsocks_inbound,
        socks5_udp, tcp,
        tcp_options::TcpOptions,
        transparent,
        tunnel::{self, Bound, Tunnel},
        vmess as vmess_inbound,
    },
    outbound::SelectError,
    rules::geodata::Geodata,
    tunnel::statistics::Manager,
};

pub(crate) struct SignalReload {
    pub contents: Option<String>,
    pub overrides: ControllerOverrides,
}

pub async fn run(
    config: Config,
    directory: PathBuf,
    config_path: PathBuf,
    reload: SignalReload,
) -> io::Result<Option<PathBuf>> {
    #[cfg(unix)]
    let (shutdown, mut hangup) = {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let shutdown = async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        (shutdown, signal(SignalKind::hangup())?)
    };
    #[cfg(not(unix))]
    let shutdown = std::future::pending::<()>();
    tokio::pin!(shutdown);
    let startup_tcp = TcpOptions::default();
    let tcp_controller = Servers::bind_tcp(&config, startup_tcp).await;
    let manager = Arc::new(Manager::default());
    let (runtime, mut events) =
        Runtime::start(config, Arc::clone(&manager), directory, config_path).await?;
    let snapshot = runtime.snapshot();
    let mut controllers = Servers::default();
    controllers
        .start(
            Arc::clone(&snapshot.config),
            tcp_controller,
            startup_tcp,
            &runtime,
            &manager,
        )
        .await;
    if snapshot.config.geo_auto_update {
        let hours = u64::try_from(snapshot.config.geo_update_interval).unwrap_or_default();
        if hours == 0 {
            eprintln!(
                "oxidepath: invalid GEO update interval: {}",
                snapshot.config.geo_update_interval
            );
        } else {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move {
                if let Err(error) = Geodata::watch(&runtime, hours).await {
                    eprintln!("oxidepath: GEO database update: {error}");
                }
            });
        }
    }
    drop(snapshot);
    runtime.initialize_ui().await;
    let ticker = tokio::spawn(Arc::clone(&manager).tick());
    let result = loop {
        let reload_requested = async {
            #[cfg(unix)]
            hangup.recv().await;
            #[cfg(not(unix))]
            std::future::pending::<()>().await;
        };
        tokio::select! {
            event = events.recv() => match event {
                Some(RuntimeEvent::Failure(error)) => break Err(error),
                Some(RuntimeEvent::Restart(executable)) => {
                    controllers.graceful_shutdown().await;
                    break Ok(Some(executable));
                }
                None => break Err(io::Error::other("listener supervision stopped")),
            },
            _ = &mut shutdown => break Ok(None),
            _ = reload_requested => {
                let previous_tcp = runtime.snapshot().config.inbound_tcp;
                match runtime.reload_on_signal(&reload).await {
                    Ok(()) => {
                        let config = Arc::clone(&runtime.snapshot().config);
                        controllers.restart(config, previous_tcp, &runtime, &manager).await;
                        runtime.initialize_ui().await;
                    }
                    Err(error) => eprintln!("oxidepath: Parse config error: {error}"),
                }
            }
        }
    };
    ticker.abort();
    drop(controllers);
    #[cfg(target_os = "linux")]
    if let Some(service) = runtime.services.lock().await.tun.take() {
        service.stop().await;
    }
    result
}

pub struct Snapshot {
    pub config: Arc<Config>,
    pub resolver: Option<Arc<Resolver>>,
}

impl Snapshot {
    fn new(mut config: Config, manager: &Arc<Manager>) -> Self {
        config.configure_egress();
        config.restore_proxy_selection();
        config.connection_manager = Some(Arc::clone(manager));
        let config = Arc::new(config);
        let resolver = Resolver::new(&config, config.log_level() >= LogLevel::Warning);
        Self { config, resolver }
    }

    async fn initialize_providers(&self) {
        let warn = self.config.log_level() >= LogLevel::Warning;
        join_all(
            self.config
                .outbounds
                .providers
                .values()
                .map(|provider| async move {
                    if let Err(error) = provider.initialize(self).await
                        && warn
                    {
                        eprintln!("oxidepath: proxy provider {:?}: {error}", provider.name);
                    }
                }),
        )
        .await;
        join_all(
            self.config
                .rule_providers
                .iter()
                .map(|(name, provider)| async move {
                    if let Err(error) = provider.initialize(self).await
                        && warn
                    {
                        eprintln!("oxidepath: rule provider {name:?}: {error}");
                    }
                }),
        )
        .await;
    }
}

struct Services {
    inbounds: HashMap<Binding, InboundService>,
    tunnels: HashMap<Tunnel, TunnelService>,
    #[cfg(target_os = "linux")]
    tun: Option<TunService>,
    dns: Option<(dns::ListenAddress, Vec<JoinHandle<()>>)>,
    providers: JoinSet<()>,
}

#[cfg(target_os = "linux")]
struct TunService {
    config: crate::inbound::tun::Config,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

#[cfg(target_os = "linux")]
impl TunService {
    async fn stop(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

struct TunnelService {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl TunnelService {
    async fn stop(self) {
        self.stop.cancel();
        self.task.abort();
        let _ = self.task.await;
    }
}

struct InboundService {
    tcp_options: TcpOptions,
    stop_udp: CancellationToken,
    tcp: Option<JoinHandle<()>>,
    udp: Option<JoinHandle<()>>,
}

impl InboundService {
    async fn stop(self) {
        self.stop_udp.cancel();
        if let Some(tcp) = self.tcp {
            tcp.abort();
            let _ = tcp.await;
        }
        if let Some(udp) = self.udp {
            let _ = udp.await;
        }
    }
}

enum RuntimeEvent {
    Failure(io::Error),
    Restart(PathBuf),
}

pub struct Runtime {
    current: RwLock<Arc<Snapshot>>,
    services: Arc<Mutex<Services>>,
    provider_updates: Arc<AsyncRwLock<()>>,
    ui_updates: Mutex<()>,
    pub(crate) storage: Arc<Store>,
    manager: Arc<Manager>,
    events: mpsc::UnboundedSender<RuntimeEvent>,
    directory: PathBuf,
    config_path: PathBuf,
}

impl Runtime {
    async fn start(
        config: Config,
        manager: Arc<Manager>,
        directory: PathBuf,
        config_path: PathBuf,
    ) -> io::Result<(Arc<Self>, mpsc::UnboundedReceiver<RuntimeEvent>)> {
        let (events, receiver) = mpsc::unbounded_channel();
        let snapshot = Snapshot::new(config, &manager);
        snapshot.initialize_providers().await;
        let storage = Arc::new(Store::open(&directory).await);
        let runtime = Arc::new(Self {
            current: RwLock::new(Arc::new(snapshot)),
            services: Arc::new(Mutex::new(Services {
                inbounds: HashMap::new(),
                tunnels: HashMap::new(),
                #[cfg(target_os = "linux")]
                tun: None,
                dns: None,
                providers: JoinSet::new(),
            })),
            provider_updates: Arc::default(),
            ui_updates: Mutex::default(),
            storage,
            manager,
            events,
            directory,
            config_path,
        });
        let snapshot = runtime.snapshot();
        runtime.install(&snapshot.config).await?;
        Ok((runtime, receiver))
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.current.read().unwrap())
    }

    pub(crate) fn request_restart(&self, executable: PathBuf) -> io::Result<()> {
        self.events
            .send(RuntimeEvent::Restart(executable))
            .map_err(io::Error::other)
    }

    async fn initialize_ui(self: &Arc<Self>) {
        if self.snapshot().config.controller_ui_update.automatic()
            && let Err(error) = self.update_ui(true).await
        {
            eprintln!("oxidepath: {error}");
        }
    }

    pub(crate) async fn update_ui(self: &Arc<Self>, automatic: bool) -> Result<(), String> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let _updating = runtime.ui_updates.lock().await;
            let snapshot = runtime.snapshot();
            snapshot
                .config
                .controller_ui_update
                .refresh(&snapshot, automatic)
                .await
        })
        .await
        .map_err(|error| error.to_string())?
    }

    pub(crate) async fn patch_settings(
        self: &Arc<Self>,
        mut patch: SettingsPatch,
    ) -> io::Result<()> {
        // Once a listener has been taken down, finish the change even if the
        // controller client disconnects before receiving the response.
        let runtime = Arc::clone(self);
        let update = tokio::spawn(async move {
            let mut services = runtime.services.lock().await;
            let snapshot = runtime.snapshot();
            let config = &snapshot.config;
            let pending =
                bind_defaults(&mut services, config, std::mem::take(&mut patch.listeners)).await;
            config.patch(patch);
            for (key, bound) in pending {
                runtime.spawn_inbound(&mut services, key, bound, config.inbound_tcp);
            }
        });
        update.await.map_err(io::Error::other)
    }

    pub fn select_proxy(&self, name: &str, member: &str) -> Result<(), SelectError> {
        let current = self.current.read().unwrap();
        let config = &current.config;
        config
            .outbounds
            .select(name, member, config.log_level() >= LogLevel::Warning)
    }

    pub async fn refresh_rule_provider(&self, name: &str) -> Option<io::Result<()>> {
        let _active = Arc::clone(&self.provider_updates).read_owned().await;
        let snapshot = self.snapshot();
        let provider = snapshot.config.rule_providers.get(name)?;
        Some(provider.refresh(&snapshot).await)
    }

    pub async fn refresh_proxy_provider(&self, name: &str) -> Option<io::Result<()>> {
        let _active = Arc::clone(&self.provider_updates).read_owned().await;
        let snapshot = self.snapshot();
        let provider = snapshot.config.outbounds.providers.get(name)?;
        Some(provider.refresh(&snapshot).await)
    }

    pub fn flush_fake_ip(&self) -> io::Result<()> {
        let snapshot = self.snapshot();
        if let Some(resolver) = &snapshot.resolver {
            resolver.flush_fake_ip()?;
        }
        Ok(())
    }

    pub fn clear_dns_cache(&self) {
        let snapshot = self.snapshot();
        if let (Some(resolver), Some(dns)) = (&snapshot.resolver, &snapshot.config.dns) {
            resolver.clear_cache(dns);
        }
    }

    pub async fn reload(
        self: &Arc<Self>,
        payload: &str,
        path: &str,
        force: bool,
    ) -> Result<(), String> {
        let contents = if !payload.is_empty() {
            payload.to_owned()
        } else {
            let path = if path.is_empty() {
                self.config_path.clone()
            } else {
                let path = Path::new(path);
                if !path.is_absolute() {
                    return Err("path is not a absolute path".into());
                }
                let canonical = tokio::fs::canonicalize(path)
                    .await
                    .map_err(|error| error.to_string())?;
                let directory = tokio::fs::canonicalize(&self.directory)
                    .await
                    .map_err(|error| error.to_string())?;
                if !canonical.starts_with(directory) {
                    return Err(format!(
                        "path is not subpath of home directory: {}",
                        path.display()
                    ));
                }
                canonical
            };
            let contents = tokio::fs::read_to_string(&path)
                .await
                .map_err(|error| error.to_string())?;
            if contents.is_empty() {
                return Err(format!("configuration file {} is empty", path.display()));
            }
            contents
        };
        let geodata = self.snapshot().config.geodata.clone();
        let config = Config::parse_with_geodata(&contents, &self.directory, geodata, None)
            .map_err(|error| error.to_string())?;
        self.apply_reload(config, force, false).await
    }

    async fn reload_on_signal(self: &Arc<Self>, reload: &SignalReload) -> Result<(), String> {
        let file_contents;
        let contents = if let Some(contents) = reload.contents.as_deref() {
            contents
        } else {
            file_contents = tokio::fs::read_to_string(&self.config_path)
                .await
                .map_err(|error| error.to_string())?;
            if file_contents.is_empty() {
                return Err(format!(
                    "configuration file {} is empty",
                    self.config_path.display()
                ));
            }
            &file_contents
        };
        let geodata = self.snapshot().config.geodata.clone();
        let config =
            Config::parse_with_geodata(contents, &self.directory, geodata, Some(&reload.overrides))
                .map_err(|error| error.to_string())?;
        self.apply_reload(config, true, true).await
    }

    async fn apply_reload(
        self: &Arc<Self>,
        mut config: Config,
        force: bool,
        replace_controller: bool,
    ) -> Result<(), String> {
        let mut services = Arc::clone(&self.services).lock_owned().await;
        let previous = self.snapshot();
        for (name, listener) in &mut config.named_listeners {
            if let Some(existing) = previous.config.named_listeners.get(name)
                && listener.same_realm(existing)
            {
                listener.clone_from(existing);
            }
        }
        if !force {
            *config.inbound.defaults.get_mut().unwrap() =
                previous.config.inbound.defaults.read().unwrap().clone();
        }
        if !replace_controller || config.controller_ui.is_none() {
            config
                .controller_ui
                .clone_from(&previous.config.controller_ui);
        }
        if !replace_controller {
            config.controller.clone_from(&previous.config.controller);
            config.controller_routing_mark = previous.config.controller_routing_mark;
            config
                .controller_tls
                .clone_from(&previous.config.controller_tls);
            config
                .controller_unix
                .clone_from(&previous.config.controller_unix);
            config
                .controller_doh
                .clone_from(&previous.config.controller_doh);
            config.secret.clone_from(&previous.config.secret);
        }
        let prepared = prepare(&config, &services).map_err(|error| error.to_string())?;
        let previous_resolver = previous.resolver.clone();
        let runtime = Arc::clone(self);
        let updates = Arc::clone(&self.provider_updates);
        let (result, receive) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let provider_updates = updates.write_owned().await;
            let snapshot = Snapshot::new(config, &runtime.manager);
            snapshot.initialize_providers().await;
            let mut prepared = match runtime.rebind(&mut services, prepared).await {
                Ok(prepared) => prepared,
                Err(error) => {
                    runtime.current.read().unwrap().config.configure_egress();
                    let _ = result.send(Err(error.to_string()));
                    return;
                }
            };
            if force {
                prepared.inbounds.extend(
                    bind_defaults(&mut services, &snapshot.config, ListenerPatch::default()).await,
                );
            }
            if let (Some(resolver), Some(previous)) = (&snapshot.resolver, &previous_resolver) {
                resolver.inherit(previous, snapshot.config.log_level() >= LogLevel::Warning);
            }
            {
                let mut current = runtime.current.write().unwrap();
                snapshot.config.configure_egress();
                snapshot.config.restore_proxy_selection();
                *current = Arc::new(snapshot);
            }
            runtime.replace(&mut services, prepared).await;
            drop(services);
            drop(provider_updates);
            if !replace_controller {
                runtime.initialize_ui().await;
            }
            let _ = result.send(Ok(()));
        });
        receive.await.map_err(|error| error.to_string())?
    }

    async fn install(self: &Arc<Self>, config: &Config) -> io::Result<()> {
        let mut services = self.services.lock().await;
        let mut prepared = prepare(config, &services)?;
        prepared
            .inbounds
            .extend(bind_defaults(&mut services, config, ListenerPatch::default()).await);
        self.replace(&mut services, prepared).await;
        Ok(())
    }

    fn supervise<F>(&self, task: F) -> JoinHandle<()>
    where
        F: std::future::Future<Output = io::Result<()>> + Send + 'static,
    {
        let events = self.events.clone();
        tokio::spawn(async move {
            let error = match task.await {
                Ok(()) => io::Error::other("listener stopped unexpectedly"),
                Err(error) => error,
            };
            let _ = events.send(RuntimeEvent::Failure(error));
        })
    }

    async fn rebind(
        self: &Arc<Self>,
        services: &mut Services,
        mut prepared: Prepared,
    ) -> io::Result<Prepared> {
        let replaced = services
            .inbounds
            .iter()
            .filter(|(key, _)| {
                !prepared.inbound_keys.contains(key)
                    && prepared
                        .deferred
                        .iter()
                        .any(|replacement| overlaps(key.address, replacement.address))
            })
            .map(|(key, service)| (key.clone(), service.tcp_options))
            .collect::<Vec<_>>();
        for (key, _) in &replaced {
            services.inbounds.remove(key).unwrap().stop().await;
        }
        let result = prepared
            .deferred
            .iter()
            .map(|key| bind_inbound(key, prepared.tcp_options).map(|bound| (key.clone(), bound)))
            .collect::<io::Result<Vec<_>>>();
        match result {
            Ok(inbounds) => {
                prepared.inbounds.extend(inbounds);
                Ok(prepared)
            }
            Err(error) => {
                drop(prepared);
                let mut restore_errors = Vec::new();
                for (key, tcp_options) in replaced {
                    match bind_inbound(&key, tcp_options) {
                        Ok(bound) => self.spawn_inbound(services, key, bound, tcp_options),
                        Err(error) => restore_errors.push(error.to_string()),
                    }
                }
                if restore_errors.is_empty() {
                    Err(error)
                } else {
                    Err(io::Error::other(format!(
                        "{error}; restore previous listeners: {}",
                        restore_errors.join(", ")
                    )))
                }
            }
        }
    }

    async fn replace(self: &Arc<Self>, services: &mut Services, prepared: Prepared) {
        let removed = services
            .inbounds
            .keys()
            .filter(|key| key.name.is_some() && !prepared.inbound_keys.contains(key))
            .cloned()
            .collect::<Vec<_>>();
        for key in removed {
            services.inbounds.remove(&key).unwrap().stop().await;
        }
        for (key, bound) in prepared.inbounds {
            self.spawn_inbound(services, key, bound, prepared.tcp_options);
        }
        let snapshot = self.snapshot();
        let config = &snapshot.config;
        self.replace_dns(services, config).await;
        self.replace_tunnels(services).await;
        #[cfg(target_os = "linux")]
        self.replace_tun(services).await;
        services.providers = JoinSet::new();
        for name in config.rule_providers.keys() {
            let name = name.clone();
            let snapshot = Arc::clone(&snapshot);
            let updates = Arc::clone(&self.provider_updates);
            services.providers.spawn(async move {
                snapshot.config.rule_providers[&name]
                    .watch(&snapshot, &updates)
                    .await;
            });
        }
        for name in config.outbounds.providers.keys() {
            let name = name.clone();
            let updates = Arc::clone(&self.provider_updates);
            let health_snapshot = Arc::clone(&snapshot);
            let health_name = name.clone();
            services.providers.spawn(async move {
                health_snapshot.config.outbounds.providers[&health_name]
                    .watch_health(&health_snapshot)
                    .await;
            });
            let snapshot = Arc::clone(&snapshot);
            services.providers.spawn(async move {
                snapshot.config.outbounds.providers[&name]
                    .watch(&snapshot, &updates)
                    .await;
            });
        }
        for (index, _) in config.outbounds.groups().iter().enumerate() {
            let snapshot = Arc::clone(&snapshot);
            services.providers.spawn(async move {
                snapshot.config.outbounds.groups()[index]
                    .watch_health(&snapshot)
                    .await;
            });
        }
    }

    async fn replace_dns(self: &Arc<Self>, services: &mut Services, config: &Config) {
        let listen = config.dns.as_ref().and_then(|dns| dns.listen.as_ref());
        if services.dns.as_ref().map(|(address, _)| address) == listen {
            return;
        }
        if let Some((_, tasks)) = services.dns.take() {
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
        }
        let Some((dns, address)) = config.dns.as_ref().zip(listen) else {
            return;
        };
        let mark = dns.listen_routing_mark;
        let options = config.inbound_tcp;
        let mut tasks = Vec::with_capacity(2);
        match address.bind_tcp(mark, options) {
            Ok(tcp) => tasks.push(self.supervise(dns::serve_tcp(tcp, Arc::clone(self)))),
            Err(error) => eprintln!("oxidepath: bind DNS TCP {}: {error}", address.address),
        }
        match address.bind_udp(mark, options) {
            Ok(udp) => tasks.push(self.supervise(dns::serve_udp(udp, Arc::clone(self)))),
            Err(error) => eprintln!("oxidepath: bind DNS UDP {}: {error}", address.address),
        }
        services.dns = Some((address.clone(), tasks));
    }

    /// Keeps unchanged forwards, closes removed ones, then starts new ones.
    /// Like mihomo, a forward that cannot listen is logged and skipped.
    async fn replace_tunnels(self: &Arc<Self>, services: &mut Services) {
        let snapshot = self.snapshot();
        let wanted = &snapshot.config.tunnels;
        let removed = services
            .tunnels
            .keys()
            .filter(|key| !wanted.contains(key))
            .cloned()
            .collect::<Vec<_>>();
        for key in removed {
            services.tunnels.remove(&key).unwrap().stop().await;
        }
        for key in wanted {
            if services.tunnels.contains_key(key) {
                continue;
            }
            let bound = match tunnel::bind(key, snapshot.config.inbound_tcp).await {
                Ok(bound) => bound,
                Err(error) => {
                    if snapshot.config.log_level() >= LogLevel::Error {
                        let network = if key.udp { "udp" } else { "tcp" };
                        eprintln!(
                            "oxidepath: start tunnel {network}/{}:{} at {}: {error}",
                            key.target.host, key.target.port, key.address
                        );
                    }
                    continue;
                }
            };
            let tunnel = Arc::new(key.clone());
            let runtime = Arc::clone(self);
            let manager = Arc::clone(&self.manager);
            let stop = CancellationToken::new();
            let task = match bound {
                Bound::Tcp(listener) => {
                    tokio::spawn(tunnel::serve_tcp(listener, tunnel, runtime, manager))
                }
                Bound::Udp(socket) => {
                    let stop = stop.clone();
                    tokio::spawn(async move {
                        let _ = tunnel::serve_udp(socket, tunnel, runtime, manager, stop).await;
                    })
                }
            };
            services
                .tunnels
                .insert(key.clone(), TunnelService { stop, task });
        }
    }

    #[cfg(target_os = "linux")]
    async fn replace_tun(self: &Arc<Self>, services: &mut Services) {
        let snapshot = self.snapshot();
        let config = snapshot.config.tun.as_ref();
        if services.tun.as_ref().map(|service| &service.config) == config {
            return;
        }
        if let Some(service) = services.tun.take() {
            service.stop().await;
        }
        if let Some(config) = config {
            match crate::inbound::tun::bind(config, &snapshot.config.rule_providers) {
                Ok(bound) => {
                    let stop = CancellationToken::new();
                    let cancelled = stop.clone();
                    let runtime = Arc::clone(self);
                    let manager = Arc::clone(&self.manager);
                    let events = self.events.clone();
                    let task = tokio::spawn(async move {
                        if let Err(error) =
                            crate::inbound::tun::serve(bound, runtime, manager, cancelled).await
                        {
                            let _ = events.send(RuntimeEvent::Failure(error));
                        }
                    });
                    services.tun = Some(TunService {
                        config: config.clone(),
                        stop,
                        task,
                    });
                }
                Err(error) if snapshot.config.log_level() >= LogLevel::Error => {
                    eprintln!("oxidepath: start TUN: {error}");
                }
                Err(_) => {}
            }
        }
    }

    fn spawn_inbound(
        self: &Arc<Self>,
        services: &mut Services,
        key: Binding,
        bound: BoundInbound,
        tcp_options: TcpOptions,
    ) {
        let stop_udp = CancellationToken::new();
        let (tcp, udp) = match bound {
            BoundInbound::Tcp(tcp, udp) => (
                Some(self.supervise(tcp::listen(
                    tcp,
                    key.clone(),
                    Arc::clone(self),
                    Arc::clone(&self.manager),
                ))),
                udp,
            ),
            BoundInbound::Quic(socket) => (None, Some(socket)),
        };
        let udp = udp.map(|udp| {
            let stop = stop_udp.clone();
            let runtime = Arc::clone(self);
            let manager = Arc::clone(&self.manager);
            let events = self.events.clone();
            let mut binding = key.clone();
            binding.protocol = key.udp_protocol();
            tokio::spawn(async move {
                let result =
                    if binding.protocol.is_quic() || binding.protocol == Protocol::TrustTunnel {
                        quic_inbound::listen(udp, binding, runtime, manager, stop).await
                    } else if binding.protocol == Protocol::Vmess {
                        vmess_inbound::listen_udp(udp, binding, runtime, manager, stop).await
                    } else if binding.protocol == Protocol::Mieru {
                        mieru_inbound::listen_udp(udp, binding, runtime, manager, stop).await
                    } else if binding.protocol == Protocol::Shadowsocks {
                        shadowsocks_inbound::listen_udp(udp, binding, runtime, manager, stop).await
                    } else {
                        socks5_udp::listen(udp, binding, runtime, manager, stop).await
                    };
                if let Err(error) = result {
                    let _ = events.send(RuntimeEvent::Failure(error));
                }
            })
        });
        services.inbounds.insert(
            key,
            InboundService {
                tcp_options,
                stop_udp,
                tcp,
                udp,
            },
        );
    }
}

async fn bind_defaults(
    services: &mut Services,
    config: &Config,
    patch: ListenerPatch,
) -> Vec<(Binding, BoundInbound)> {
    let mut defaults = config.inbound.defaults.read().unwrap().clone();
    defaults.patch(patch);
    let address = defaults
        .lan
        .address()
        .inspect_err(|error| {
            eprintln!("oxidepath: {error}");
        })
        .ok();
    let mut pending = Vec::new();
    defaults.active.clear();
    // Replay each protocol in mihomo's order. A port owned by a later
    // protocol is still busy, even when it will be released by this change.
    for (protocol, port) in &mut defaults.ports {
        let old = services
            .inbounds
            .keys()
            .find(|key| key.name.is_none() && key.protocol == *protocol)
            .cloned();
        let next = address
            .filter(|_| *port != 0)
            .map(|ip| Binding::default_listener(SocketAddr::new(ip, *port), *protocol));
        if let Some(old) = old {
            if next.as_ref().is_some_and(|key| key.address == old.address) {
                defaults.active.push(old);
                continue;
            }
            services.inbounds.remove(&old).unwrap().stop().await;
        }
        let Some(mut key) = next else {
            *port = 0;
            continue;
        };
        let tcp = match bind_inbound_tcp(&key, config.inbound_tcp) {
            Ok(tcp) => tcp,
            Err(error) => {
                eprintln!("oxidepath: {error}");
                *port = 0;
                continue;
            }
        };
        let udp = match key.udp.then(|| bind_inbound_udp(&key)).transpose() {
            Ok(socket) => socket,
            Err(error) => {
                eprintln!("oxidepath: {error}");
                match protocol {
                    Protocol::Mixed => continue,
                    Protocol::Socks5 => {
                        *port = 0;
                        continue;
                    }
                    _ => None,
                }
            }
        };
        key.udp = udp.is_some();
        defaults.active.push(key.clone());
        pending.push((key, BoundInbound::Tcp(tcp, udp)));
    }
    *config.inbound.defaults.write().unwrap() = defaults;
    pending
}

struct Prepared {
    tcp_options: TcpOptions,
    inbound_keys: HashSet<Binding>,
    inbounds: Vec<(Binding, BoundInbound)>,
    deferred: Vec<Binding>,
}

fn prepare(config: &Config, services: &Services) -> io::Result<Prepared> {
    let listeners = config
        .named_listeners
        .values()
        .flat_map(|listener| listener.bindings())
        .collect::<Vec<_>>();
    let mut inbound_keys = listeners.iter().cloned().collect::<HashSet<_>>();
    inbound_keys.extend(
        config
            .inbound
            .defaults
            .read()
            .unwrap()
            .active
            .iter()
            .cloned(),
    );
    let mut inbounds = Vec::new();
    let mut deferred = Vec::new();
    for key in listeners {
        if services.inbounds.contains_key(&key) {
            continue;
        }
        if services
            .inbounds
            .keys()
            .any(|old| !inbound_keys.contains(old) && overlaps(old.address, key.address))
        {
            deferred.push(key);
            continue;
        }
        let bound = bind_inbound(&key, config.inbound_tcp)?;
        inbounds.push((key, bound));
    }
    Ok(Prepared {
        tcp_options: config.inbound_tcp,
        inbound_keys,
        inbounds,
        deferred,
    })
}

fn overlaps(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port()
        && (left.ip() == right.ip()
            || (left.ip().is_unspecified() && (left.is_ipv6() || right.is_ipv4()))
            || (right.ip().is_unspecified() && (right.is_ipv6() || left.is_ipv4())))
}

fn listener_socket(address: SocketAddr, kind: Type, tcp_options: TcpOptions) -> io::Result<Socket> {
    let socket = tcp_options.socket(Domain::for_address(address), kind)?;
    if address.is_ipv6() && address.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    if kind == Type::STREAM {
        #[cfg(not(windows))]
        socket.set_reuse_address(true)?;
    }
    Ok(socket)
}

pub(crate) fn bind_tcp_listener(
    address: SocketAddr,
    mark: u32,
    tcp_options: TcpOptions,
) -> io::Result<TcpListener> {
    let socket = bind_marked_socket(address, Type::STREAM, mark, tcp_options)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(crate) fn bind_marked_socket(
    address: SocketAddr,
    kind: Type,
    mark: u32,
    tcp_options: TcpOptions,
) -> io::Result<Socket> {
    let socket = listener_socket(address, kind, tcp_options)?;
    #[cfg(target_os = "linux")]
    if mark != 0 {
        socket.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

fn bind_socket(
    address: SocketAddr,
    kind: Type,
    transparent_proxy: bool,
    tcp_options: TcpOptions,
) -> io::Result<Socket> {
    let socket = listener_socket(address, kind, tcp_options)?;
    if transparent_proxy {
        transparent::prepare(&socket, address.is_ipv6(), kind == Type::DGRAM)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

enum BoundInbound {
    Tcp(TcpListener, Option<UdpSocket>),
    Quic(UdpSocket),
}

fn bind_inbound(key: &Binding, tcp_options: TcpOptions) -> io::Result<BoundInbound> {
    if key.protocol.is_quic() || !key.tcp {
        return bind_inbound_udp(key).map(BoundInbound::Quic);
    }
    let tcp = bind_inbound_tcp(key, tcp_options)?;
    let udp = key.udp.then(|| bind_inbound_udp(key)).transpose()?;
    Ok(BoundInbound::Tcp(tcp, udp))
}

fn bind_inbound_tcp(key: &Binding, tcp_options: TcpOptions) -> io::Result<TcpListener> {
    let address = key.address;
    bind_socket(
        address,
        Type::STREAM,
        key.protocol == Protocol::Tproxy,
        tcp_options,
    )
    .and_then(|socket| {
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    })
    .map_err(|error| io::Error::new(error.kind(), format!("bind {address}: {error}")))
}

fn bind_inbound_udp(key: &Binding) -> io::Result<UdpSocket> {
    let address = key.address;
    bind_socket(
        address,
        Type::DGRAM,
        key.udp_protocol() == Protocol::Tproxy,
        TcpOptions::default(),
    )
    .and_then(|socket| UdpSocket::from_std(socket.into()))
    .map_err(|error| io::Error::new(error.kind(), format!("bind UDP {address}: {error}")))
}
