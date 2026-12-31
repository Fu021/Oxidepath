//! Shared userspace IP stacks, TCP streams, UDP sockets and tunnel DNS.
use super::{
    Dialing,
    ip_dns::{RemoteDns, Stack, Tunnel, dial_order, query_families},
    ip_udp::{UdpPorts, UdpSockets},
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, ip_device, ip_stream::TunnelStream, ip_tcp::Algorithm},
};
use ipnet::IpNet;
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use portable_atomic::AtomicU64;
use tokio::{
    sync::{Mutex as AsyncMutex, OwnedMutexGuard, mpsc, watch},
    task::{JoinHandle, JoinSet},
};
pub(super) type IpPacketSender = (bool, mpsc::Sender<Vec<u8>>);

/// A tunnel's own name resolution for UDP targets, given the wanted families.
pub(super) type Lookup = Arc<
    dyn Fn(
            Target,
            (bool, bool),
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>
        + Send
        + Sync,
>;

pub(super) struct IpPacketReceiver(OwnedMutexGuard<mpsc::Receiver<Vec<u8>>>);

impl IpPacketReceiver {
    pub(super) async fn recv(&mut self) -> Option<Vec<u8>> {
        self.0.recv().await
    }
}

struct CarrierState {
    running: AtomicBool,
    generation: AtomicU64,
}

struct CarrierGuard {
    state: Arc<CarrierState>,
    alive: watch::Sender<bool>,
    generation: u64,
}

impl Drop for CarrierGuard {
    fn drop(&mut self) {
        if self.state.generation.load(Ordering::Acquire) == self.generation {
            self.state.running.store(false, Ordering::Release);
            let _ = self.alive.send(false);
        }
    }
}

/// Settings for the inner stacks of one tunnel.
#[derive(Clone, Copy)]
pub(super) struct StackSettings {
    pub(super) first_udp_port: u16,
    pub(super) congestion: Algorithm,
    pub(super) input_queue: ip_device::InputQueue,
}

pub(super) struct Session {
    stacks: Vec<Stack>,
    inputs: Vec<IpPacketSender>,
    outgoing: Arc<AsyncMutex<mpsc::Receiver<Vec<u8>>>>,
    alive: watch::Sender<bool>,
    state: Arc<CarrierState>,
    pump: JoinHandle<()>,
    carrier: Mutex<Option<JoinHandle<io::Result<()>>>>,
    remote: Mutex<IpAddr>,
}

impl Session {
    fn stack(&self, address: IpAddr) -> Option<&Stack> {
        self.stacks
            .iter()
            .find(|stack| stack.address.is_ipv4() == address.is_ipv4())
    }

    pub(super) fn running(&self) -> bool {
        self.state.running.load(Ordering::Acquire)
    }

    pub(super) async fn new(
        networks: &[IpNet],
        mtu: usize,
        settings: StackSettings,
        remote: IpAddr,
    ) -> io::Result<Arc<Self>> {
        let mut stacks = Vec::with_capacity(networks.len());
        let mut inputs = Vec::with_capacity(networks.len());
        let mut sources = Vec::with_capacity(networks.len());
        let udp_ports = UdpPorts::new(settings.first_udp_port);
        for local in networks {
            let (net, to_stack, from_stack) = ip_device::stack(
                *local,
                mtu,
                settings.congestion,
                Default::default(),
                settings.input_queue,
            )
            .await?;
            stacks.push(Stack {
                net,
                address: local.addr(),
                udp_ports: udp_ports.clone(),
            });
            inputs.push((local.addr().is_ipv4(), to_stack));
            sources.push(from_stack);
        }
        let (output, packets) = mpsc::channel::<Vec<u8>>(128);
        let (alive, alive_rx) = watch::channel(false);
        let pump = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for mut source in sources {
                let output = output.clone();
                let mut alive_rx = alive_rx.clone();
                tasks.spawn(async move {
                    while let Some(packet) = source.recv().await {
                        if !*alive_rx.borrow_and_update() {
                            continue;
                        }
                        tokio::select! {
                            biased;
                            sent = output.send(packet) => {
                                if sent.is_err() {
                                    break;
                                }
                            }
                            changed = alive_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            drop(output);
            while tasks.join_next().await.is_some() {}
        });
        Ok(Arc::new(Session {
            stacks,
            inputs,
            outgoing: Arc::new(AsyncMutex::new(packets)),
            alive,
            state: Arc::new(CarrierState {
                running: AtomicBool::new(false),
                generation: AtomicU64::new(0),
            }),
            pump,
            carrier: Mutex::new(None),
            remote: Mutex::new(remote),
        }))
    }

    pub(super) fn attach<F, Fut>(&self, remote: IpAddr, transfer: F)
    where
        F: FnOnce(Vec<IpPacketSender>, IpPacketReceiver) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        if let Some(previous) = self.carrier.lock().unwrap().take() {
            previous.abort();
        }
        let _ = self.alive.send(false);
        if let Ok(mut rx) = self.outgoing.try_lock() {
            while rx.try_recv().is_ok() {}
        }
        *self.remote.lock().unwrap() = remote;
        let generation = self.state.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.state.running.store(true, Ordering::Release);
        let _ = self.alive.send(true);
        let inputs = self.inputs.clone();
        let outgoing = Arc::clone(&self.outgoing);
        let guard = CarrierGuard {
            state: Arc::clone(&self.state),
            alive: self.alive.clone(),
            generation,
        };
        let handle = tokio::spawn(async move {
            let _guard = guard;
            let rx = outgoing.lock_owned().await;
            transfer(inputs, IpPacketReceiver(rx)).await
        });
        *self.carrier.lock().unwrap() = Some(handle);
    }

    pub(super) async fn start<F, Fut>(
        networks: &[IpNet],
        mtu: usize,
        settings: StackSettings,
        remote: IpAddr,
        transfer: F,
    ) -> io::Result<Arc<Self>>
    where
        F: FnOnce(Vec<IpPacketSender>, IpPacketReceiver) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let session = Self::new(networks, mtu, settings, remote).await?;
        session.attach(remote, transfer);
        Ok(session)
    }
    pub(super) async fn connect(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        self.connect_checked(dialing, remote_dns, target, config, resolver, &|_| Ok(()))
            .await
    }

    /// Like [`Self::connect`], skipping resolved addresses `check` rejects.
    pub(super) async fn connect_checked(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        check: &(dyn Fn(IpAddr) -> io::Result<()> + Send + Sync),
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let session = self;
        let mut addresses = resolve(
            remote_dns.map(Arc::as_ref),
            target,
            &session,
            query_families(dialing, config),
            config,
            resolver,
        )
        .await?;
        dial_order(
            &mut addresses,
            target,
            dialing,
            config,
            remote_dns.is_some(),
        );
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            if let Err(error) = check(address.ip()) {
                last = error;
                continue;
            }
            let Some(stack) = session.stack(address.ip()) else {
                continue;
            };
            match stack.net.tcp_connect(address).await {
                Ok(stream) => {
                    let remote = *session.remote.lock().unwrap();
                    return Ok((Box::new(TunnelStream::new(stream, session)), remote));
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    pub(super) async fn associate(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
    ) -> io::Result<Association> {
        self.associate_checked(dialing, remote_dns, None).await
    }

    /// Like [`Self::associate`], rejecting sends to destinations `check` refuses.
    pub(super) async fn associate_checked(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
        check: Option<Arc<dyn Fn(IpAddr) -> io::Result<()> + Send + Sync>>,
    ) -> io::Result<Association> {
        self.associate_with(dialing, remote_dns, check, None).await
    }

    /// Like [`Self::associate_checked`], resolving domain targets with `lookup`.
    pub(super) async fn associate_with(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
        check: Option<Arc<dyn Fn(IpAddr) -> io::Result<()> + Send + Sync>>,
        lookup: Option<Lookup>,
    ) -> io::Result<Association> {
        let session = self;
        Ok(Association {
            sockets: UdpSockets::bind(
                session.stacks.iter().find(|stack| stack.address.is_ipv4()),
                session.stacks.iter().find(|stack| stack.address.is_ipv6()),
            )
            .await?,
            remote_dns: remote_dns.cloned(),
            dialing: dialing.clone(),
            session,
            check,
            lookup,
        })
    }
}

async fn resolve(
    dns: Option<&RemoteDns>,
    target: &Target,
    session: &Arc<Session>,
    families: (bool, bool),
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Vec<SocketAddr>> {
    match dns {
        Some(dns) => {
            dns.resolve(target, session, families, config, resolver)
                .await
        }
        None => {
            config
                .lookup(&target.host, target.port, resolver.map(Arc::as_ref))
                .await
        }
    }
}

impl Tunnel for Session {
    fn dns_stack(&self, address: IpAddr) -> Option<&Stack> {
        self.stack(address)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.pump.abort();
        if let Some(carrier) = self.carrier.get_mut().unwrap().take() {
            carrier.abort();
        }
    }
}

pub(crate) struct Association {
    sockets: UdpSockets,
    remote_dns: Option<Arc<RemoteDns>>,
    dialing: Dialing,
    session: Arc<Session>,
    check: Option<Arc<dyn Fn(IpAddr) -> io::Result<()> + Send + Sync>>,
    lookup: Option<Lookup>,
}

impl Association {
    pub(crate) async fn resolve(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        let families = query_families(&self.dialing, config);
        let mut addresses = match &self.lookup {
            Some(lookup) if target.host.parse::<IpAddr>().is_err() => {
                lookup(target.clone(), families).await?
            }
            _ => {
                resolve(
                    self.remote_dns.as_deref(),
                    target,
                    &self.session,
                    families,
                    config,
                    resolver,
                )
                .await?
            }
        };
        dial_order(&mut addresses, target, &self.dialing, config, false);
        Ok(addresses)
    }

    pub async fn send(&self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if let Some(check) = &self.check {
            check(address.ip())?;
        }
        self.sockets
            .socket(address.ip())
            .ok_or(io::ErrorKind::InvalidInput)?
            .send_to(payload, address)
            .await?;
        Ok(())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        self.sockets.receive().await
    }
}

pub(super) fn deliver(inputs: &[IpPacketSender], packet: Vec<u8>) {
    let Some(version) = ip_version(&packet) else {
        return;
    };
    if let Some((_, input)) = inputs.iter().find(|(ipv4, _)| *ipv4 == (version == 4)) {
        let _ = input.try_send(packet);
    }
}

pub(super) fn ip_version(packet: &[u8]) -> Option<u8> {
    match (packet.first()? >> 4, packet.len()) {
        (4, 20..) => Some(4),
        (6, 40..) => Some(6),
        _ => None,
    }
}
