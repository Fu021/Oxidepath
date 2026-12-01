use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{Mutex, RwLock as AsyncRwLock, mpsc},
    task::{JoinHandle, JoinSet},
};

use crate::{
    config::{Config, LogLevel},
    controller,
    dns::{self, Resolver},
    inbound::{Protocol, socks5_udp, tcp},
    outbound::SelectError,
    tunnel::statistics::Manager,
};

type InboundKey = (SocketAddr, Protocol);

pub async fn run(config: Config, directory: PathBuf, config_path: PathBuf) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    let manager = Arc::new(Manager::default());
    let controller_address = config.controller;
    let (runtime, mut failures) =
        Runtime::start(config, Arc::clone(&manager), directory, config_path).await?;
    let ticker = Arc::clone(&manager);
    tasks.spawn(async move {
        ticker.tick().await;
        Ok(())
    });
    if let Some(address) = controller_address {
        let listener = TcpListener::bind(address).await.map_err(|error| {
            io::Error::new(error.kind(), format!("bind controller {address}: {error}"))
        })?;
        tasks.spawn(controller::serve(
            listener,
            Arc::clone(&runtime),
            Arc::clone(&manager),
        ));
    }
    tokio::select! {
        result = tasks.join_next() => match result {
            Some(result) => result?,
            None => Err(io::Error::other("runtime stopped")),
        },
        result = failures.recv() => Err(result.unwrap_or_else(|| io::Error::other("listener supervision stopped"))),
    }
}

pub struct Snapshot {
    pub config: Arc<Config>,
    pub resolver: Option<Arc<Resolver>>,
}

struct Services {
    inbounds: HashMap<InboundKey, Vec<JoinHandle<()>>>,
    dns: Option<(SocketAddr, Vec<JoinHandle<()>>)>,
    providers: JoinSet<()>,
}

pub struct Runtime {
    current: RwLock<Arc<Snapshot>>,
    services: Arc<Mutex<Services>>,
    provider_updates: Arc<AsyncRwLock<()>>,
    manager: Arc<Manager>,
    failures: mpsc::UnboundedSender<io::Error>,
    directory: PathBuf,
    config_path: PathBuf,
}

impl Runtime {
    pub async fn start(
        config: Config,
        manager: Arc<Manager>,
        directory: PathBuf,
        config_path: PathBuf,
    ) -> io::Result<(Arc<Self>, mpsc::UnboundedReceiver<io::Error>)> {
        let (failures, receiver) = mpsc::unbounded_channel();
        config.restore_proxy_selection();
        config.initialize_proxy_providers().await;
        config.initialize_rule_providers().await;
        let resolver = config.dns.as_ref().map(|dns| Arc::new(Resolver::new(dns)));
        let runtime = Arc::new(Self {
            current: RwLock::new(Arc::new(Snapshot {
                config: Arc::new(config),
                resolver,
            })),
            services: Arc::new(Mutex::new(Services {
                inbounds: HashMap::new(),
                dns: None,
                providers: JoinSet::new(),
            })),
            provider_updates: Arc::default(),
            manager,
            failures,
            directory,
            config_path,
        });
        let snapshot = runtime.snapshot();
        runtime
            .install(
                &snapshot.config.listeners,
                snapshot.config.dns.as_ref().and_then(|dns| dns.listen),
            )
            .await?;
        Ok((runtime, receiver))
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.current.read().unwrap())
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
        Some(provider.refresh().await)
    }

    pub async fn refresh_proxy_provider(&self, name: &str) -> Option<io::Result<()>> {
        let _active = Arc::clone(&self.provider_updates).read_owned().await;
        let snapshot = self.snapshot();
        let provider = snapshot.config.outbounds.providers.get(name)?;
        Some(provider.refresh().await)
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
        let mut config =
            Config::parse(&contents, &self.directory).map_err(|error| error.to_string())?;
        let mut services = Arc::clone(&self.services).lock_owned().await;
        let previous = self.snapshot();
        if !force {
            config.listeners.clone_from(&previous.config.listeners);
        }
        config.controller = previous.config.controller;
        config.secret.clone_from(&previous.config.secret);
        let dns_address = config.dns.as_ref().and_then(|dns| dns.listen);
        let prepared = prepare(&config.listeners, dns_address, &services)
            .await
            .map_err(|error| error.to_string())?;
        let previous_resolver = previous.resolver.clone();
        let runtime = Arc::clone(self);
        let updates = Arc::clone(&self.provider_updates);
        let (result, receive) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _provider_updates = updates.write_owned().await;
            config.initialize_proxy_providers().await;
            config.initialize_rule_providers().await;
            let resolver = config.dns.as_ref().map(|dns| Arc::new(Resolver::new(dns)));
            if let (Some(resolver), Some(previous)) = (&resolver, &previous_resolver) {
                resolver.inherit(previous);
            }
            {
                let mut current = runtime.current.write().unwrap();
                config.restore_proxy_selection();
                *current = Arc::new(Snapshot {
                    config: Arc::new(config),
                    resolver,
                });
            }
            runtime.replace(&mut services, prepared);
            let _ = result.send(());
        });
        receive.await.map_err(|error| error.to_string())
    }

    async fn install(
        self: &Arc<Self>,
        listeners: &[InboundKey],
        dns: Option<SocketAddr>,
    ) -> io::Result<()> {
        let mut services = self.services.lock().await;
        let prepared = prepare(listeners, dns, &services).await?;
        self.replace(&mut services, prepared);
        Ok(())
    }

    fn supervise<F>(&self, task: F) -> JoinHandle<()>
    where
        F: std::future::Future<Output = io::Result<()>> + Send + 'static,
    {
        let failures = self.failures.clone();
        tokio::spawn(async move {
            let error = match task.await {
                Ok(()) => io::Error::other("listener stopped unexpectedly"),
                Err(error) => error,
            };
            let _ = failures.send(error);
        })
    }

    fn replace(self: &Arc<Self>, services: &mut Services, prepared: Prepared) {
        services.inbounds.retain(|key, tasks| {
            if prepared.inbound_keys.contains(key) {
                true
            } else {
                for task in tasks.drain(..) {
                    task.abort();
                }
                false
            }
        });
        if services
            .dns
            .as_ref()
            .is_some_and(|(address, _)| Some(*address) != prepared.dns_address)
            && let Some((_, tasks)) = services.dns.take()
        {
            for task in tasks {
                task.abort();
            }
        }
        for (key, tcp, udp) in prepared.inbounds {
            self.spawn_inbound(services, key, tcp, udp);
        }
        if let Some((address, tcp, udp)) = prepared.dns {
            let tasks = vec![
                self.supervise(dns::serve_tcp(tcp, Arc::clone(self))),
                self.supervise(dns::serve_udp(udp, Arc::clone(self))),
            ];
            services.dns = Some((address, tasks));
        }
        let config = Arc::clone(&self.snapshot().config);
        services.providers = JoinSet::new();
        for name in config.rule_providers.keys() {
            let name = name.clone();
            let config = Arc::clone(&config);
            services.providers.spawn(async move {
                config.rule_providers[&name].watch().await;
            });
        }
        for name in config.outbounds.providers.keys() {
            let name = name.clone();
            let config = Arc::clone(&config);
            let updates = Arc::clone(&self.provider_updates);
            services.providers.spawn(async move {
                config.outbounds.providers[&name].watch(&updates).await;
            });
        }
    }

    fn spawn_inbound(
        self: &Arc<Self>,
        services: &mut Services,
        key: InboundKey,
        tcp: TcpListener,
        udp: Option<UdpSocket>,
    ) {
        let mut tasks = vec![self.supervise(tcp::listen(
            tcp,
            key.1,
            Arc::clone(self),
            Arc::clone(&self.manager),
        ))];
        if let Some(udp) = udp {
            tasks.push(self.supervise(socks5_udp::listen(
                udp,
                Arc::clone(self),
                Arc::clone(&self.manager),
            )));
        }
        services.inbounds.insert(key, tasks);
    }
}

struct Prepared {
    inbound_keys: HashSet<InboundKey>,
    inbounds: Vec<(InboundKey, TcpListener, Option<UdpSocket>)>,
    dns_address: Option<SocketAddr>,
    dns: Option<(SocketAddr, TcpListener, UdpSocket)>,
}

async fn prepare(
    listeners: &[InboundKey],
    dns_address: Option<SocketAddr>,
    services: &Services,
) -> io::Result<Prepared> {
    let inbound_keys = listeners.iter().copied().collect::<HashSet<_>>();
    let mut inbounds = Vec::new();
    for &key in listeners {
        if services.inbounds.contains_key(&key) {
            continue;
        }
        let (tcp, udp) = bind_inbound(key).await?;
        inbounds.push((key, tcp, udp));
    }
    let dns = if let Some(address) = dns_address
        && services
            .dns
            .as_ref()
            .is_none_or(|(current, _)| *current != address)
    {
        let (tcp, udp) = dns::bind(address).await?;
        Some((address, tcp, udp))
    } else {
        None
    };
    Ok(Prepared {
        inbound_keys,
        inbounds,
        dns_address,
        dns,
    })
}

async fn bind_inbound(key: InboundKey) -> io::Result<(TcpListener, Option<UdpSocket>)> {
    let address = key.0;
    let tcp = TcpListener::bind(address)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("bind {}: {error}", address)))?;
    let udp = if matches!(key.1, Protocol::Socks5 | Protocol::Mixed) {
        Some(UdpSocket::bind(address).await.map_err(|error| {
            io::Error::new(error.kind(), format!("bind UDP {}: {error}", address))
        })?)
    } else {
        None
    };
    Ok((tcp, udp))
}
