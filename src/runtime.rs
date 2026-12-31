use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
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
        legacy, mieru as mieru_inbound,
        named::NamedListener,
        quic as quic_inbound, shadowsocks as shadowsocks_inbound, socks5_udp, tcp,
        tcp_options::TcpOptions,
        transparent,
        tunnel::{self, Bound, Tunnel},
        vmess as vmess_inbound,
    },
    logging, ntp,
    outbound::SelectError,
    rules::geodata::Geodata,
    tunnel::statistics::Manager,
};

pub(crate) struct SignalReload {
    pub contents: Option<String>,
    pub overrides: ControllerOverrides,
}

/// Shell commands mihomo runs after startup and before a signalled exit.
pub struct Scripts {
    pub post_up: Option<String>,
    pub post_down: Option<String>,
}

/// mihomo's `cmd.ExecShell`: `sh -c`, or `cmd.exe /C` on Windows, with the combined output in errors.
async fn shell(script: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        #[cfg(not(windows))]
        let mut command = {
            let mut command = std::process::Command::new("sh");
            command.arg("-c").arg(&script);
            command
        };
        #[cfg(windows)]
        let mut command = {
            use std::os::windows::process::CommandExt;
            let mut command = std::process::Command::new("cmd.exe");
            // With /S the interpreter only drops the outer quotes and keeps those of the script.
            command
                .args(["/S", "/C"])
                .raw_arg(format!("\"{script}\""))
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
            command
        };
        let output = command
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|error| error.to_string())?;
        if output.status.success() {
            return Ok(());
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Err(format!("{}, {text}", output.status))
    })
    .await
    .map_err(|error| error.to_string())?
}

pub async fn run(
    config: Config,
    directory: PathBuf,
    config_path: PathBuf,
    reload: SignalReload,
    scripts: Scripts,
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
    #[cfg(windows)]
    let shutdown = {
        use tokio::signal::windows;
        let mut interrupt = windows::ctrl_c()?;
        let mut terminate = windows::ctrl_break()?;
        let mut close = windows::ctrl_close()?;
        let mut logoff = windows::ctrl_logoff()?;
        let mut system = windows::ctrl_shutdown()?;
        async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
                _ = close.recv() => {}
                _ = logoff.recv() => {}
                _ = system.recv() => {}
            }
        }
    };
    tokio::pin!(shutdown);
    let startup_tcp = TcpOptions::default();
    let tcp_controller = Servers::bind_tcp(&config, startup_tcp).await;
    let manager = Arc::new(Manager::default());
    let (runtime, mut events) =
        Runtime::start(config, Arc::clone(&manager), directory, config_path).await;
    let updates = Arc::clone(&runtime.provider_updates).write_owned().await;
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
    let ticker = tokio::spawn(Arc::clone(&manager).tick());
    let releases = tokio::spawn(crate::memory::watch(Arc::clone(&manager)));
    // The controller answers while subscriptions download, and a slow one must not delay an exit.
    let interrupted = tokio::select! {
        () = runtime.load_providers(&snapshot) => false,
        () = &mut shutdown => true,
    };
    drop(updates);
    if snapshot.config.geo_auto_update && !interrupted {
        let hours = u64::try_from(snapshot.config.geo_update_interval).unwrap_or_default();
        if hours == 0 {
            logging::print(
                LogLevel::Error,
                &format!(
                    "[GEO] Invalid update interval: {}",
                    snapshot.config.geo_update_interval
                ),
            );
        } else {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { Geodata::watch(&runtime, hours).await });
        }
    }
    drop(snapshot);
    if !interrupted {
        runtime.initialize_ui().await;
    }
    if !interrupted
        && let Some(script) = scripts.post_up
        && let Err(error) = shell(script).await
    {
        // mihomo treats this as fatal and skips post-down.
        logging::fatal(&format!("post-up script error: {error}"));
        std::process::exit(1);
    }
    let result = loop {
        if interrupted {
            break Ok(None);
        }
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
                    Err(error) => logging::print(
                        LogLevel::Error,
                        &format!("Parse config error: {error}"),
                    ),
                }
            }
        }
    };
    ticker.abort();
    releases.abort();
    drop(controllers);
    {
        let mut services = runtime.services.lock().await;
        if let Some(service) = services.tun.take() {
            service.stop().await;
        }
        for (_, service) in services.named_tuns.drain() {
            service.service.stop().await;
        }
    }
    if result.is_ok() {
        crate::iptables::cleanup().await;
    }
    // mihomo 的 `/restart` 同样先经 `executor.Shutdown` 输出这条提示。
    if result.is_ok() {
        logging::print(LogLevel::Warning, "Oxidepath shutting down");
    }
    // Listeners are still open, as when mihomo runs post-down.
    if matches!(result, Ok(None))
        && !interrupted
        && let Some(script) = scripts.post_down
        && let Err(error) = shell(script).await
    {
        logging::print(LogLevel::Error, &format!("post-down script error: {error}"));
    }
    let snapshot = runtime.snapshot();
    if let Some(resolver) = &snapshot.resolver {
        resolver.save_fake_ip(snapshot.config.log_level() >= LogLevel::Warning);
    }
    if result.is_ok() {
        // Only after post-down. Give all endpoints one shared budget to send
        // CONNECTION_CLOSE before the executor drops their UDP sockets.
        let _ = tokio::time::timeout(Duration::from_millis(250), runtime.close_quic()).await;
    }
    result
}

#[derive(Clone)]
pub struct Snapshot {
    // Existing UDP sessions keep older snapshots. They must observe the
    // same loading state as newly accepted TCP connections.
    loading: Arc<AtomicBool>,
    pub config: Arc<Config>,
    pub resolver: Option<Arc<Resolver>>,
}

struct LoadingGuard<'a>(&'a AtomicBool);

impl<'a> LoadingGuard<'a> {
    fn begin(loading: &'a AtomicBool) -> Self {
        loading.store(true, Ordering::Release);
        Self(loading)
    }
}

impl Drop for LoadingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Snapshot {
    pub(crate) fn loading_state(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.loading)
    }

    pub(crate) fn loading(&self) -> bool {
        self.loading.load(Ordering::Acquire)
    }

    /// 重载真正替换配置后，旧连接仍可用原快照，但不再启动后台检查。
    pub(crate) fn is_current(&self) -> bool {
        self.config.dns_runtime.upgrade().is_some_and(|runtime| {
            Arc::ptr_eq(&self.config, &runtime.current.read().unwrap().config)
        })
    }

    fn new(
        mut config: Config,
        manager: &Arc<Manager>,
        loading: Arc<AtomicBool>,
        runtime: Weak<Runtime>,
    ) -> Self {
        config.outbounds.prepare_random_source();
        config.dns_runtime = runtime;
        config.configure_egress();
        log_applied(&config);
        config.restore_proxy_selection();
        config.connection_manager = Some(Arc::clone(manager));
        let config = Arc::new(config);
        let resolver = Resolver::new(&config, config.log_level() >= LogLevel::Warning);
        Self {
            config,
            resolver,
            loading,
        }
    }

    async fn initialize_providers(&self) {
        // mihomo 的 `default` 是装载全部节点的兼容订阅，先于各订阅初始化。
        logging::print(LogLevel::Info, "Start initial compatible provider default");
        // Each group with its own members also owns a compatible provider,
        // the ones `/providers/proxies` lists. mihomo walks them in map order.
        for group in self.config.outbounds.groups() {
            if !group.implicit && !group.options.proxies.is_empty() {
                logging::print(
                    LogLevel::Info,
                    &format!("Start initial compatible provider {}", group.options.name),
                );
            }
        }
        join_all(
            self.config
                .outbounds
                .providers
                .values()
                .map(|provider| async move {
                    logging::print(
                        LogLevel::Info,
                        &format!("Start initial provider {}", provider.name),
                    );
                    if let Err(error) = provider.initialize(self).await {
                        logging::print(
                            LogLevel::Error,
                            &format!("initial proxy provider {} error: {error}", provider.name),
                        );
                    }
                }),
        )
        .await;
        join_all(
            self.config
                .rule_providers
                .iter()
                .map(|(name, provider)| async move {
                    logging::print(LogLevel::Info, &format!("Start initial provider {name}"));
                    if let Err(error) = provider.initialize(self).await {
                        logging::print(
                            LogLevel::Error,
                            &format!("initial rule provider {name} error: {error}"),
                        );
                    }
                }),
        )
        .await;
    }
}

/// The addresses a named `tunnel` listener has bound, logged once all of them listen.
struct NamedTunnelLog {
    name: Arc<str>,
    target: String,
    tcp: Vec<String>,
    udp: Vec<String>,
    failed: bool,
}

/// mihomo 应用配置时按新的日志级别记录认证、嗅探与拨号设置。
fn log_applied(config: &Config) {
    if config.inbound.usernames().is_some() {
        logging::print(LogLevel::Info, "Authentication of local server updated");
    }
    logging::print(
        LogLevel::Info,
        if config.sniffer.enabled {
            "Sniffer is loaded and working"
        } else {
            "Sniffer is closed"
        },
    );
    let dialing = config.dialing();
    if dialing.tcp_concurrent {
        logging::print(LogLevel::Info, "Use tcp concurrent");
    }
    if dialing.routing_mark > 0 {
        logging::print(
            LogLevel::Info,
            &format!("Use routing mark: {:#x}", dialing.routing_mark),
        );
    }
}

struct Services {
    named: HashMap<Arc<str>, Arc<NamedListener>>,
    legacy: [Option<legacy::Active>; 3],
    legacy_orphans: Vec<(Arc<str>, Arc<NamedListener>)>,
    inbounds: HashMap<Binding, InboundService>,
    tunnels: HashMap<Tunnel, TunnelService>,
    tun: Option<TunService>,
    named_tuns: HashMap<Arc<str>, NamedTunService>,
    dns: Option<(dns::ListenAddress, Vec<JoinHandle<()>>)>,
    providers: JoinSet<()>,
}

struct TunService {
    config: crate::inbound::tun::Config,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

struct NamedTunService {
    proxy: String,
    rule: String,
    service: TunService,
}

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
    exiting: AtomicBool,
    provider_updates: Arc<AsyncRwLock<()>>,
    ui_updates: Mutex<()>,
    /// 控制器回显的地理数据自动更新开关与间隔。mihomo 在订阅全部加载后才写入，客户端可据此判断配置已生效。
    geo_updates: std::sync::Mutex<(bool, i64)>,
    /// 运行中的顶层 TUN 网卡名，供控制器回显。
    tun_device: std::sync::Mutex<Option<String>>,
    ntp: std::sync::Mutex<Option<ntp::Service>>,
    pub(crate) storage: Arc<Store>,
    manager: Arc<Manager>,
    events: mpsc::UnboundedSender<RuntimeEvent>,
    directory: PathBuf,
    config_path: PathBuf,
}

impl Runtime {
    pub(crate) fn tun_device(&self) -> Option<String> {
        self.tun_device.lock().unwrap().clone()
    }

    async fn start(
        config: Config,
        manager: Arc<Manager>,
        directory: PathBuf,
        config_path: PathBuf,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<RuntimeEvent>) {
        let (events, receiver) = mpsc::unbounded_channel();
        let storage = Arc::new(Store::open(&directory).await);
        let runtime = Arc::new_cyclic(|runtime| Self {
            current: RwLock::new(Arc::new(Snapshot::new(
                config,
                &manager,
                Arc::default(),
                runtime.clone(),
            ))),
            services: Arc::new(Mutex::new(Services {
                named: HashMap::new(),
                legacy: Default::default(),
                legacy_orphans: Vec::new(),
                inbounds: HashMap::new(),
                tunnels: HashMap::new(),
                tun: None,
                named_tuns: HashMap::new(),
                dns: None,
                providers: JoinSet::new(),
            })),
            exiting: AtomicBool::new(false),
            provider_updates: Arc::default(),
            ui_updates: Mutex::default(),
            geo_updates: std::sync::Mutex::default(),
            tun_device: std::sync::Mutex::default(),
            ntp: std::sync::Mutex::default(),
            storage,
            manager,
            events,
            directory,
            config_path,
        });
        let snapshot = runtime.snapshot();
        // As on reload, connections accepted before every provider is loaded are closed.
        snapshot.loading.store(true, Ordering::Release);
        runtime.restart_ntp(&snapshot);
        {
            let mut services = runtime.services.lock().await;
            let pending =
                bind_listeners(&mut services, &snapshot.config, &runtime.directory, true).await;
            runtime.replace(&mut services, pending).await;
            crate::iptables::apply(&snapshot.config.iptables).await;
        }
        (runtime, receiver)
    }

    /// mihomo loads providers after listeners, DNS, TUN, iptables and tunnels are applied.
    async fn load_providers(&self, snapshot: &Arc<Snapshot>) {
        {
            let _loading = LoadingGuard::begin(&snapshot.loading);
            snapshot.initialize_providers().await;
            // 规则集加载前，引用它的 DNS 分流规则不会命中。固定版把那时的结果一直缓存到
            // 过期（#2780、#3293），这里加载完就清掉。
            if !snapshot.config.rule_providers.is_empty()
                && let (Some(resolver), Some(dns)) = (&snapshot.resolver, &snapshot.config.dns)
            {
                resolver.clear_cache(dns);
            }
        }
        self.watch_providers(&mut *self.services.lock().await, snapshot);
        *self.geo_updates.lock().unwrap() = (
            snapshot.config.geo_auto_update,
            snapshot.config.geo_update_interval,
        );
        crate::memory::release_soon();
    }

    pub(crate) fn geo_updates(&self) -> (bool, i64) {
        *self.geo_updates.lock().unwrap()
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

    pub(crate) fn exiting(&self) -> bool {
        self.exiting.load(Ordering::Acquire)
    }

    async fn close_quic(&self) {
        let mut tasks = Vec::new();
        {
            let mut services = self.services.lock().await;
            // The same stop token also handles listener removal during reload.
            self.exiting.store(true, Ordering::Release);
            for (binding, service) in &mut services.inbounds {
                if binding.udp_protocol().uses_quic_udp()
                    && let Some(task) = service.udp.take()
                {
                    service.stop_udp.cancel();
                    tasks.push(task);
                }
            }
        }
        join_all(tasks).await;
    }

    async fn initialize_ui(self: &Arc<Self>) {
        if self.snapshot().config.controller_ui_update.automatic()
            && let Err(error) = self.update_ui(true).await
        {
            logging::print(LogLevel::Error, &format!("Error downloading UI: {error}"));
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
            let mut pending =
                bind_defaults(&mut services, config, std::mem::take(&mut patch.listeners)).await;
            let legacy = config
                .legacy
                .read()
                .unwrap()
                .settings
                .patched(std::mem::take(&mut patch.legacy));
            pending.extend(bind_legacy(&mut services, config, &runtime.directory, legacy).await);
            if let Some(tun_patch) = patch.tun.take() {
                let next = config.tun.read().unwrap().patched(tun_patch);
                match next {
                    Ok(next) => {
                        *config.tun.write().unwrap() = next;
                        runtime.replace_tun(&mut services).await;
                    }
                    Err(error) => logging::print(
                        LogLevel::Error,
                        &format!("Start TUN listening error: {error}"),
                    ),
                }
            }
            config.patch(patch);
            for (key, bound) in pending {
                runtime.spawn_inbound(&mut services, key, bound);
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
        crate::dns::clear_system_cache();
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
        config: Config,
        force: bool,
        replace_controller: bool,
    ) -> Result<(), String> {
        // Finish even if the requesting client disconnects. Serialize full
        // reloads with provider updates, without blocking PATCH on downloads.
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            {
                let _updates = runtime.provider_updates.write().await;
                Box::pin(runtime.reload_services(config, force, replace_controller)).await;
            }
            if !replace_controller {
                runtime.initialize_ui().await;
            }
        })
        .await
        .map_err(|error| error.to_string())
    }

    async fn reload_services(
        self: &Arc<Self>,
        mut config: Config,
        force: bool,
        replace_controller: bool,
    ) {
        let mut services = self.services.lock().await;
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
            *config.legacy.get_mut().unwrap() = previous.config.legacy.read().unwrap().clone();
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
        let snapshot = Arc::new(Snapshot::new(
            config,
            &self.manager,
            Arc::clone(&previous.loading),
            Arc::downgrade(self),
        ));
        let _loading = LoadingGuard::begin(&snapshot.loading);
        // mihomo rebuilds NTP before it applies listeners.
        self.restart_ntp(&snapshot);
        let pending = bind_listeners(&mut services, &snapshot.config, &self.directory, force).await;
        if let (Some(resolver), Some(previous)) = (&snapshot.resolver, &previous.resolver) {
            resolver.inherit(previous, snapshot.config.log_level() >= LogLevel::Warning);
        }
        {
            let mut current = self.current.write().unwrap();
            snapshot.config.restore_proxy_selection();
            *current = Arc::clone(&snapshot);
        }
        drop(previous);
        self.replace(&mut services, pending).await;
        crate::iptables::apply(&snapshot.config.iptables).await;
        drop(services);

        self.load_providers(&snapshot).await;
    }

    /// mihomo rebuilds the NTP service whenever a configuration is applied.
    fn restart_ntp(&self, snapshot: &Arc<Snapshot>) {
        let mut service = self.ntp.lock().unwrap();
        if let Some(previous) = service.take() {
            previous.stop();
        }
        *service = ntp::Service::start(snapshot);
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

    async fn replace(
        self: &Arc<Self>,
        services: &mut Services,
        pending: Vec<(Binding, BoundInbound)>,
    ) {
        for (key, bound) in pending {
            self.spawn_inbound(services, key, bound);
        }
        let snapshot = self.snapshot();
        let config = &snapshot.config;
        self.replace_dns(services, config).await;
        self.replace_tunnels(services).await;
        self.replace_tun(services).await;
        services.providers = JoinSet::new();
    }

    fn watch_providers(&self, services: &mut Services, snapshot: &Arc<Snapshot>) {
        let config = &snapshot.config;
        for name in config.rule_providers.keys() {
            let name = name.clone();
            let snapshot = Arc::clone(snapshot);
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
            let health_snapshot = Arc::clone(snapshot);
            let health_name = name.clone();
            services.providers.spawn(async move {
                health_snapshot.config.outbounds.providers[&health_name]
                    .watch_health(&health_snapshot)
                    .await;
            });
            let snapshot = Arc::clone(snapshot);
            services.providers.spawn(async move {
                snapshot.config.outbounds.providers[&name]
                    .watch(&snapshot, &updates)
                    .await;
            });
        }
        for (index, _) in config.outbounds.groups().iter().enumerate() {
            let snapshot = Arc::clone(snapshot);
            services.providers.spawn(async move {
                snapshot.config.outbounds.groups()[index]
                    .watch_health(&snapshot)
                    .await;
            });
        }
    }

    async fn replace_dns(self: &Arc<Self>, services: &mut Services, config: &Config) {
        let listen = config.dns.as_ref().and_then(|dns| dns.listen.as_ref());
        let errors = config
            .dns
            .as_ref()
            .map_or(&[][..], |dns| &dns.listen_errors);
        if services.dns.as_ref().map(|(address, _)| address) == listen {
            for error in errors {
                logging::print(LogLevel::Error, error);
            }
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
        for error in errors {
            logging::print(LogLevel::Error, error);
        }
        let Some((dns, address)) = config.dns.as_ref().zip(listen) else {
            return;
        };
        let mark = dns.listen_routing_mark;
        let options = config.inbound_tcp;
        let mut tasks = Vec::with_capacity(2);
        let requested = &address.requested;
        match address.bind_udp(mark, options) {
            Ok(udp) => {
                if let Ok(local) = udp.local_addr() {
                    logging::print(
                        LogLevel::Info,
                        &format!("DNS server(UDP) listening at: {local}"),
                    );
                }
                tasks.push(self.supervise(dns::serve_udp(udp, Arc::clone(self))));
            }
            Err(error) => logging::print(
                LogLevel::Error,
                &format!(
                    "Start DNS server(UDP) error: {}",
                    logging::go_listen_error("udp", requested, &error)
                ),
            ),
        }
        match address.bind_tcp(mark, options) {
            Ok(tcp) => {
                if let Ok(local) = tcp.local_addr() {
                    logging::print(
                        LogLevel::Info,
                        &format!("DNS server(TCP) listening at: {local}"),
                    );
                }
                tasks.push(self.supervise(dns::serve_tcp(tcp, Arc::clone(self))));
            }
            Err(error) => logging::print(
                LogLevel::Error,
                &format!(
                    "Start DNS server(TCP) error: {}",
                    logging::go_listen_error("tcp", requested, &error)
                ),
            ),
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
        // 命名转发监听器全部地址就绪后才记一条，地址先列 TCP 再列 UDP。
        let mut named: Vec<NamedTunnelLog> = Vec::new();
        for key in wanted {
            if services.tunnels.contains_key(key) {
                continue;
            }
            let target = if key.target.host.contains(':') {
                format!("[{}]:{}", key.target.host, key.target.port)
            } else {
                format!("{}:{}", key.target.host, key.target.port)
            };
            let network = if key.udp { "udp" } else { "tcp" };
            let entry = (!key.name.is_empty()).then(|| {
                if named.last().is_none_or(|entry| entry.name != key.name) {
                    named.push(NamedTunnelLog {
                        name: Arc::clone(&key.name),
                        target: target.clone(),
                        tcp: Vec::new(),
                        udp: Vec::new(),
                        failed: false,
                    });
                }
                named.len() - 1
            });
            let bound = match tunnel::bind(key, snapshot.config.inbound_tcp).await {
                Ok(bound) => bound,
                Err(error) => {
                    let error = logging::go_listen_error(network, &key.address, &error);
                    let message = match entry {
                        None => format!("Start tunnel {target} error: {error}"),
                        Some(index) if !named[index].failed => {
                            named[index].failed = true;
                            format!("Listener {} listen err: {error}", key.name)
                        }
                        Some(_) => continue,
                    };
                    logging::print(LogLevel::Error, &message);
                    continue;
                }
            };
            let local = match &bound {
                Bound::Tcp(listener) => listener.local_addr(),
                Bound::Udp(socket) => socket.local_addr(),
            }
            .map_or_else(|_| key.address.clone(), |local| local.to_string());
            match entry {
                None => logging::print(
                    LogLevel::Info,
                    &format!(
                        "Tunnel({network}/{target}) proxy {} listening at: {local}",
                        key.proxy
                    ),
                ),
                Some(index) if key.udp => named[index].udp.push(format!("udp://{local}")),
                Some(index) => named[index].tcp.push(format!("tcp://{local}")),
            }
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
        for NamedTunnelLog {
            name,
            target,
            tcp,
            udp,
            failed,
        } in named
        {
            if !failed {
                let addresses = [tcp, udp].concat().join(",");
                logging::print(
                    LogLevel::Info,
                    &format!("Tunnel[{name}]({target})proxy listening at: {addresses}"),
                );
            }
        }
    }

    async fn replace_tun(self: &Arc<Self>, services: &mut Services) {
        let snapshot = self.snapshot();
        let for_device =
            |tun: &crate::inbound::tun::Config| tun.for_device(snapshot.resolver.is_some());
        let tun = snapshot.config.tun.write().unwrap().for_reload(
            snapshot.resolver.is_some(),
            services.tun.as_ref().map(|service| &service.config),
        );
        let config = tun.active();
        if services.tun.as_ref().map(|service| &service.config) != config {
            if let Some(service) = services.tun.take() {
                service.stop().await;
            }
            *self.tun_device.lock().unwrap() = None;
            if let Some(config) = config {
                services.tun = self.start_tun(config, &snapshot, None);
            }
        }
        let stale = services
            .named_tuns
            .iter()
            .filter(|(name, active)| {
                !snapshot
                    .config
                    .named_listeners
                    .get(*name)
                    .is_some_and(|listener| {
                        listener
                            .tun
                            .as_ref()
                            .is_some_and(|tun| for_device(tun) == active.service.config)
                            && listener.proxy == active.proxy
                            && listener.rule == active.rule
                    })
            })
            .map(|(name, _)| Arc::clone(name))
            .collect::<Vec<_>>();
        for name in stale {
            if let Some(active) = services.named_tuns.remove(&name) {
                active.service.stop().await;
            }
        }
        let mut pending = snapshot
            .config
            .named_listeners
            .iter()
            .filter(|(name, listener)| {
                listener.tun.is_some() && !services.named_tuns.contains_key(*name)
            })
            .map(|(name, listener)| (Arc::clone(name), Arc::clone(listener)))
            .collect::<Vec<_>>();
        pending.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, listener) in pending {
            let Some(tun_config) = listener.tun.as_ref().map(for_device) else {
                continue;
            };
            if let Some(service) = self.start_tun(&tun_config, &snapshot, Some(Arc::clone(&name))) {
                services.named_tuns.insert(
                    name,
                    NamedTunService {
                        proxy: listener.proxy.clone(),
                        rule: listener.rule.clone(),
                        service,
                    },
                );
            }
        }
    }

    fn report_tun(&self, bound: &crate::inbound::tun::Bound, listener: Option<&str>) {
        let address = bound.address();
        let message = match listener {
            Some(name) => format!("Tun[{name}] proxy listening at: {address}"),
            None => {
                *self.tun_device.lock().unwrap() = bound.device_name().ok();
                format!("[TUN] Tun adapter listening at: {address}")
            }
        };
        logging::print(LogLevel::Info, &message);
    }

    fn start_tun(
        self: &Arc<Self>,
        config: &crate::inbound::tun::Config,
        snapshot: &Snapshot,
        listener_name: Option<Arc<str>>,
    ) -> Option<TunService> {
        match crate::inbound::tun::bind(config, &snapshot.config.rule_providers) {
            Ok(bound) => {
                self.report_tun(&bound, listener_name.as_deref());
                let stop = CancellationToken::new();
                let cancelled = stop.clone();
                let runtime = Arc::clone(self);
                let manager = Arc::clone(&self.manager);
                let reopened = config.clone();
                let task = tokio::spawn(async move {
                    let mut bound = bound;
                    // The device may disappear while the system sleeps or because of another
                    // program. Without a TUN all traffic would go out directly, so open it again.
                    while let Err(error) = crate::inbound::tun::serve(
                        bound,
                        Arc::clone(&runtime),
                        Arc::clone(&manager),
                        listener_name.clone(),
                        cancelled.child_token(),
                    )
                    .await
                    {
                        logging::print(
                            LogLevel::Error,
                            &format!("[TUN] stopped: {error}, opening it again"),
                        );
                        if listener_name.is_none() {
                            *runtime.tun_device.lock().unwrap() = None;
                        }
                        bound = tokio::select! {
                            biased;
                            () = cancelled.cancelled() => return,
                            bound = runtime.reopen_tun(&reopened) => bound,
                        };
                        runtime.report_tun(&bound, listener_name.as_deref());
                    }
                });
                Some(TunService {
                    config: config.clone(),
                    stop,
                    task,
                })
            }
            Err(error) => {
                logging::print(
                    LogLevel::Error,
                    &match listener_name {
                        Some(name) => format!("Listener {name} listen err: {error}"),
                        None => format!("Start TUN listening error: {error}"),
                    },
                );
                None
            }
        }
    }

    async fn reopen_tun(&self, config: &crate::inbound::tun::Config) -> crate::inbound::tun::Bound {
        let mut reported = false;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            match crate::inbound::tun::bind(config, &self.snapshot().config.rule_providers) {
                Ok(bound) => return bound,
                Err(error) if !reported => {
                    logging::print(
                        LogLevel::Error,
                        &format!("Start TUN listening error: {error}"),
                    );
                    reported = true;
                }
                Err(_) => {}
            }
        }
    }

    fn spawn_inbound(self: &Arc<Self>, services: &mut Services, key: Binding, bound: BoundInbound) {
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
                let result = if binding.protocol.uses_quic_udp() {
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
        services
            .inbounds
            .insert(key, InboundService { stop_udp, tcp, udp });
    }
}

async fn stop_named(services: &mut Services, name: &str) {
    let keys = services
        .inbounds
        .keys()
        .filter(|key| key.name.as_deref() == Some(name))
        .cloned()
        .collect::<Vec<_>>();
    for key in keys {
        services.inbounds.remove(&key).unwrap().stop().await;
    }
}

async fn bind_listeners(
    services: &mut Services,
    config: &Config,
    directory: &Path,
    force: bool,
) -> Vec<(Binding, BoundInbound)> {
    let mut pending = Vec::new();
    if force {
        let legacy = config.legacy.read().unwrap().settings.clone();
        pending.extend(bind_legacy(services, config, directory, legacy).await);
    }
    // A replacement closes only its own name. Removed names and default
    // listeners still own their sockets while new names try to bind.
    for (name, listener) in &config.named_listeners {
        if let Some(previous) = services.named.get(name) {
            if previous.same_binding(listener) {
                continue;
            }
            stop_named(services, name).await;
        }
        let before = pending.len();
        for warning in &listener.start_warnings {
            logging::print(LogLevel::Warning, warning);
        }
        let mut failed = listener.start_error.is_some();
        if let Some(error) = &listener.start_error {
            logging::print(
                LogLevel::Error,
                &format!("Listener {name} listen err: {error}"),
            );
        }
        for key in listener.bindings() {
            if let Err(error) = bind_named(key, config.inbound_tcp, &mut pending) {
                logging::print(
                    LogLevel::Error,
                    &format!("Listener {name} listen err: {error}"),
                );
                failed = true;
                break;
            }
        }
        if !failed && pending.len() > before {
            let (kind, suffix) = listener.protocol.listener_label();
            logging::print(
                LogLevel::Info,
                &format!(
                    "{kind}[{name}] {suffix} listening at: {}",
                    listening_addresses(listener.protocol, &pending[before..]).join(",")
                ),
            );
        }
        // A failed replacement leaves the previous registration closed.
        // Keep ownership of partial starts so explicit removal closes them.
        if pending.len() > before {
            services
                .named
                .insert(Arc::clone(name), Arc::clone(listener));
        }
    }
    let removed = services
        .named
        .keys()
        .filter(|name| !config.named_listeners.contains_key(*name))
        .cloned()
        .collect::<Vec<_>>();
    for name in removed {
        stop_named(services, &name).await;
        services.named.remove(&name);
    }
    let active = services
        .inbounds
        .keys()
        .filter(|key| key.name.is_some())
        .cloned()
        .chain(pending.iter().map(|(key, _)| key.clone()))
        .collect();
    assert!(config.active_named.set(active).is_ok());
    if force {
        pending.extend(bind_defaults(services, config, ListenerPatch::default()).await);
    }
    pending
}

fn bind_named(
    mut key: Binding,
    tcp_options: TcpOptions,
    pending: &mut Vec<(Binding, BoundInbound)>,
) -> io::Result<()> {
    let bound = if key.protocol.is_quic() || !key.tcp {
        let udp = bind_inbound_udp(&key)?;
        key.tcp = false;
        BoundInbound::Quic(udp)
    } else {
        let tcp = bind_inbound_tcp(&key, tcp_options)?;
        let udp = match key.udp.then(|| bind_inbound_udp(&key)).transpose() {
            Ok(udp) => udp,
            Err(error) => {
                if matches!(key.protocol, Protocol::Mixed | Protocol::Socks5) {
                    key.udp = false;
                    pending.push((key, BoundInbound::Tcp(tcp, None)));
                }
                return Err(error);
            }
        };
        BoundInbound::Tcp(tcp, udp)
    };
    pending.push((key, bound));
    Ok(())
}

/// Starts the top-level legacy inbounds whose settings changed, keeping the
/// unchanged ones running.
async fn bind_legacy(
    services: &mut Services,
    config: &Config,
    directory: &Path,
    settings: legacy::Settings,
) -> Vec<(Binding, BoundInbound)> {
    let mut pending = Vec::new();
    let requested = settings.requested(directory);
    let kinds = ["ShadowSocks", "Vmess", "Tuic"];
    for ((slot, requested), kind) in services.legacy.iter_mut().zip(requested).zip(kinds) {
        if let (Some(active), Some(requested)) = (&*slot, &requested)
            && active.identity == requested.identity
        {
            continue;
        }
        if let Some(active) = slot.take() {
            let keys = services
                .inbounds
                .keys()
                .filter(|key| key.name.as_deref() == Some(&*active.listener.name))
                .cloned()
                .collect::<Vec<_>>();
            for key in keys {
                services.inbounds.remove(&key).unwrap().stop().await;
            }
        }
        let Some(requested) = requested else {
            continue;
        };
        let listener = match requested.listener {
            Ok(listener) => Arc::new(listener),
            Err(error) => {
                logging::print(
                    LogLevel::Error,
                    &format!("Start {kind} server error: {error}"),
                );
                continue;
            }
        };
        let mut bound = Vec::new();
        let started = listener
            .bindings()
            .try_for_each(|key| bind_named(key, config.inbound_tcp, &mut bound));
        if let Err(error) = started {
            logging::print(
                LogLevel::Error,
                &format!("Start {kind} server error: {error}"),
            );
            // mihomo 不关闭已监听的前序地址，之后也不再管理它们，直到进程退出。
            if !bound.is_empty() {
                let alias: Arc<str> =
                    format!("{}\0{}", listener.name, services.legacy_orphans.len()).into();
                for (key, _) in &mut bound {
                    key.name = Some(Arc::clone(&alias));
                }
                services.legacy_orphans.push((alias, listener));
                pending.extend(bound);
            }
            continue;
        }
        for address in listening_addresses(listener.protocol, &bound) {
            logging::print(
                LogLevel::Info,
                &format!("{kind} proxy listening at: {address}"),
            );
        }
        pending.extend(bound);
        *slot = Some(legacy::Active {
            identity: requested.identity,
            view: requested.view,
            listener,
        });
    }
    *config.legacy.write().unwrap() = legacy::State {
        settings,
        active: services.legacy.clone(),
        orphans: services.legacy_orphans.clone(),
    };
    pending
}

async fn bind_defaults(
    services: &mut Services,
    config: &Config,
    patch: ListenerPatch,
) -> Vec<(Binding, BoundInbound)> {
    let mut defaults = config.inbound.defaults.read().unwrap().clone();
    defaults.patch(patch);
    // mihomo 拼出 `host:port` 后才在监听时校验地址，每个非零端口各报一次错并丢掉端口。
    let address = defaults.lan.address().ok();
    let bind_address = defaults.lan.bind_address.clone();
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
        let (server, listening) = default_listener_names(*protocol);
        let failed = |error: &io::Error| {
            logging::print(
                LogLevel::Error,
                &format!("Start {server} server error: {error}"),
            );
        };
        let Some(mut key) = next else {
            if address.is_none() && *port != 0 {
                let error =
                    io::Error::other(format!("invalid network address: {bind_address}:{port}"));
                if *protocol == Protocol::HttpConnect {
                    failed(&error);
                }
                failed(&error);
            }
            *port = 0;
            continue;
        };
        let tcp = match bind_inbound_tcp(&key, config.inbound_tcp) {
            Ok(tcp) => tcp,
            Err(error) => {
                // mihomo 的 HTTP 入站在返回前和延迟函数里各记一次。
                if *protocol == Protocol::HttpConnect {
                    failed(&error);
                }
                failed(&error);
                *port = 0;
                continue;
            }
        };
        let local = tcp
            .local_addr()
            .map_or_else(|_| key.address.to_string(), |local| local.to_string());
        let udp = match key.udp.then(|| bind_inbound_udp(&key)).transpose() {
            Ok(socket) => socket,
            Err(error) => match protocol {
                Protocol::Mixed => {
                    failed(&error);
                    continue;
                }
                Protocol::Socks5 => {
                    failed(&error);
                    *port = 0;
                    continue;
                }
                // 透明代理的 UDP 失败只告警，监听成功后延迟函数仍按错误记一次。
                _ => {
                    logging::print(
                        LogLevel::Warning,
                        &format!("Failed to start {server} UDP Listener: {error}"),
                    );
                    logging::print(LogLevel::Info, &format!("{listening} {local}"));
                    failed(&error);
                    key.udp = false;
                    defaults.active.push(key.clone());
                    pending.push((key, BoundInbound::Tcp(tcp, None)));
                    continue;
                }
            },
        };
        logging::print(LogLevel::Info, &format!("{listening} {local}"));
        key.udp = udp.is_some();
        defaults.active.push(key.clone());
        pending.push((key, BoundInbound::Tcp(tcp, udp)));
    }
    *config.inbound.defaults.write().unwrap() = defaults;
    pending
}

/// The addresses mihomo lists for a started listener: one socket per address,
/// then the UDP sockets of Shadowsocks, TrustTunnel and Naive listeners.
fn listening_addresses(protocol: Protocol, bound: &[(Binding, BoundInbound)]) -> Vec<String> {
    let text = |local: io::Result<SocketAddr>| local.map(|local| local.to_string());
    let mut addresses = Vec::new();
    let mut udp = Vec::new();
    for (key, socket) in bound {
        let fallback = key.address.to_string();
        match socket {
            BoundInbound::Tcp(tcp, datagram) => {
                addresses.push(text(tcp.local_addr()).unwrap_or_else(|_| fallback.clone()));
                if let Some(datagram) = datagram
                    && matches!(
                        protocol,
                        Protocol::Shadowsocks | Protocol::TrustTunnel | Protocol::Naive
                    )
                {
                    udp.push(text(datagram.local_addr()).unwrap_or(fallback));
                }
            }
            BoundInbound::Quic(datagram) => {
                addresses.push(text(datagram.local_addr()).unwrap_or(fallback));
            }
        }
    }
    addresses.extend(udp);
    addresses
}

/// mihomo 顶层入站在错误日志与监听日志中的名称。
fn default_listener_names(protocol: Protocol) -> (&'static str, &'static str) {
    match protocol {
        Protocol::HttpConnect => ("HTTP", "HTTP proxy listening at:"),
        Protocol::Socks5 => ("SOCKS", "SOCKS proxy listening at:"),
        Protocol::Redir => ("Redir", "Redirect proxy listening at:"),
        Protocol::Tproxy => ("TProxy", "TProxy server listening at:"),
        _ => ("Mixed(http+socks)", "Mixed(http+socks) proxy listening at:"),
    }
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mark != 0 {
        socket.set_mark(mark)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = mark;
    if kind == Type::DGRAM {
        crate::egress::ignore_unreachable_peers(&socket2::SockRef::from(&socket));
    }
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
    // Errors read like Go's: a failed bind is a `*net.OpError`, while mihomo
    // returns the bare errno when the transparent socket option is refused.
    if transparent_proxy {
        transparent::prepare(&socket, address.is_ipv6(), kind == Type::DGRAM)
            .map_err(|error| io::Error::new(error.kind(), logging::go_errno(&error)))?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into()).map_err(|error| {
        let network = if kind == Type::DGRAM { "udp" } else { "tcp" };
        io::Error::new(
            error.kind(),
            logging::go_listen_error(network, &address.to_string(), &error),
        )
    })?;
    Ok(socket)
}

enum BoundInbound {
    Tcp(TcpListener, Option<UdpSocket>),
    Quic(UdpSocket),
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
}
