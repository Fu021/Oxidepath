//! Single-peer devices use a connected transport. A multi-peer device
//! owns one packet socket and routes received frames to its peer tasks.
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};

use super::{Dialing, MAX_PACKET, QUEUE_SIZE, WireGuard};
use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{
        Entry, Policy,
        datagram::DatagramTransport,
        encode_socks_address,
        shadowsocks::decode_datagram,
        socks5::{Socks5Controls, Socks5Datagrams},
    },
    tunnel::{Network, Target, inner, select_dialer, statistics::Guard},
};

type PreparedPeer<F> = (SocketAddr, oneshot::Sender<Transport>, Arc<AtomicBool>, F);

// None before startup, then a connected single peer or a shared bind.
// Endpoint refresh must never open a second socket during startup.
#[derive(Default)]
pub(super) struct Binding(OnceLock<Option<Arc<Bind>>>);

impl Binding {
    pub(super) fn opened(&self) -> Option<&Option<Arc<Bind>>> {
        self.0.get()
    }

    pub(super) fn start<F>(
        device: &WireGuard,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        peers: Vec<PreparedPeer<F>>,
    ) -> (Arc<Self>, JoinHandle<io::Result<()>>)
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        // Device-up is asynchronous. The inner UDP session can accept
        // packets while a SOCKS5 server is still negotiating the outer bind.
        let binding = Arc::new(Self::default());
        let published = Arc::clone(&binding);
        let dialer = device.dialer_proxy.clone();
        let dialing = device.dialing.clone();
        let config = Arc::clone(config);
        let resolver = resolver.cloned();
        let activate = async move {
            let (endpoints, mut starts): (Vec<_>, Vec<_>) = peers
                .into_iter()
                .map(|(address, offer, ready, start)| ((address, offer), (ready, start)))
                .unzip();
            let mut active = JoinSet::new();
            let mut start_peers = |tasks: &mut JoinSet<io::Result<()>>| {
                for (ready, start) in starts.drain(..) {
                    tasks.spawn(start);
                    ready.store(true, Ordering::Release);
                }
            };
            // Release the config after dialing. Holding it for the entire
            // lifetime of this task would keep the device alive on reload.
            let open = async move {
                let shared = if endpoints.len() > 1 {
                    Some(
                        Bind::open(
                            &dialer,
                            &dialing,
                            endpoints[0].0,
                            &config,
                            resolver.as_ref(),
                        )
                        .await?,
                    )
                } else {
                    None
                };
                for (address, offer) in endpoints {
                    let transport = Transport::open(
                        &dialer,
                        &dialing,
                        shared.as_ref().map(|(bind, _)| bind),
                        address,
                        &config,
                        resolver.as_ref(),
                    )
                    .await?;
                    offer
                        .send(transport)
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                Ok::<_, io::Error>(shared)
            };
            // Start the bind first. If the socket needs asynchronous I/O,
            // peers can already stage traffic while the dialer waits. The
            // device publishes readiness after spawning each peer, without
            // waiting for that particular task to be scheduled.
            let mut open = std::pin::pin!(tokio::time::timeout(Duration::from_secs(10), open));
            let opened = match futures_util::poll!(open.as_mut()) {
                Poll::Ready(result) => result??,
                Poll::Pending => {
                    start_peers(&mut active);
                    open.await??
                }
            };
            let bind = opened.map(|(bind, control)| {
                active.spawn(Arc::clone(&bind).run(control));
                bind
            });
            start_peers(&mut active);
            let _ = published.0.set(bind);
            // The device owns all its peer and receive tasks. A failure or
            // cancellation tears them down together.
            active
                .join_next()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?
        };
        let task = tokio::spawn(crate::tunnel::with_dialer_path(&device.name, activate));
        (binding, task)
    }
}

fn configure(socket: &UdpSocket) {
    // An entire handshake backlog can arrive before the next receive.
    const BUFFER_SIZE: usize = 7 << 20;
    let socket = socket2::SockRef::from(socket);
    let _ = socket.set_recv_buffer_size(BUFFER_SIZE);
    let _ = socket.set_send_buffer_size(BUFFER_SIZE);
}

enum Socket {
    Direct(UdpSocket),
    Socks5 {
        datagrams: Socks5Datagrams,
        guard: Option<Guard>,
    },
}

type Inbox = mpsc::Sender<Arc<[u8]>>;

pub(super) struct Bind {
    socket: Socket,
    // Multiple keys may be configured for the same address. Only the
    // matching tunnel can authenticate a frame.
    peers: Mutex<HashMap<SocketAddr, Vec<Inbox>>>,
}

impl Bind {
    async fn open(
        dialer: &str,
        dialing: &Dialing,
        first: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Arc<Self>, Option<Socks5Controls>)> {
        let mut selected = None;
        let target = Target {
            host: "0.0.0.0".into(),
            port: 0,
        };
        if !dialer.is_empty() {
            let selection = select_dialer(config, dialer, &target, Network::Udp)?;
            if !selection.udp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            selected = Some(selection);
        }
        let (socket, control) = match selected {
            Some(selection) if !selection.policy.is_direct() => {
                let Policy::Proxy(entry) = &selection.policy else {
                    return Err(io::ErrorKind::Unsupported.into());
                };
                let Entry::Socks5(proxy) = entry.as_ref() else {
                    return Err(io::ErrorKind::Unsupported.into());
                };
                let association = proxy.associate(config, resolver).await?;
                let remote = proxy.server.host.clone();
                let guard = inner::register(config, selection, &target, remote, "udp");
                (
                    Socket::Socks5 {
                        datagrams: association.datagrams,
                        guard,
                    },
                    Some(association.control),
                )
            }
            direct => {
                let options = match direct.as_ref().map(|s| &s.policy) {
                    Some(Policy::Proxy(entry)) => entry
                        .dialing()
                        .map(|d| d.socket_options())
                        .unwrap_or_default(),
                    Some(_) => Default::default(),
                    None => dialing.socket_options(),
                };
                let socket = egress::udp_dual_stack_with(first, options).await?;
                configure(&socket);
                (Socket::Direct(socket), None)
            }
        };
        Ok((
            Arc::new(Self {
                socket,
                peers: Mutex::default(),
            }),
            control,
        ))
    }

    fn register(self: &Arc<Self>, address: SocketAddr) -> io::Result<Endpoint> {
        let mut header = Vec::new();
        if matches!(self.socket, Socket::Socks5 { .. }) {
            header.extend_from_slice(&[0; 3]);
            encode_socks_address(
                &Target {
                    host: address.ip().to_string(),
                    port: address.port(),
                },
                &mut header,
            )?;
        }
        let (sender, packets) = mpsc::channel(QUEUE_SIZE);
        let address = canonical(address);
        self.peers
            .lock()
            .unwrap()
            .entry(address)
            .or_default()
            .push(sender);
        Ok(Endpoint {
            bind: Arc::clone(self),
            address,
            header,
            packets,
        })
    }

    async fn run(self: Arc<Self>, control: Option<Socks5Controls>) -> io::Result<()> {
        let result = if let Some(mut control) = control {
            let mut cancelled = match &self.socket {
                Socket::Socks5 {
                    guard: Some(guard), ..
                } => Some(guard.cancelled.clone()),
                _ => None,
            };
            tokio::select! {
                result = self.receive() => result,
                () = control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
                () = async {
                    if let Some(receiver) = &mut cancelled {
                        let _ = receiver.wait_for(|v| *v).await;
                    } else {
                        std::future::pending().await
                    }
                } => Err(io::ErrorKind::ConnectionAborted.into()),
            }
        } else {
            self.receive().await
        };
        self.peers.lock().unwrap().clear();
        result
    }

    async fn receive(&self) -> io::Result<()> {
        let mut frame = vec![0; MAX_PACKET];
        loop {
            let (source, payload) = match &self.socket {
                Socket::Direct(socket) => {
                    let (size, source) = socket.recv_from(&mut frame).await?;
                    (source, &frame[..size])
                }
                Socket::Socks5 { datagrams, guard } => {
                    let size = datagrams.recv(&mut frame).await?;
                    let Some((source, packet)) = frame[..size]
                        .strip_prefix(&[0, 0, 0])
                        .and_then(decode_datagram)
                    else {
                        continue;
                    };
                    if let Some(guard) = guard {
                        guard.downloaded(packet.len());
                    }
                    (source, packet)
                }
            };
            self.dispatch(source, payload);
        }
    }

    fn dispatch(&self, source: SocketAddr, payload: &[u8]) {
        if let Some(peers) = self.peers.lock().unwrap().get(&canonical(source)) {
            let packet = Arc::<[u8]>::from(payload);
            for peer in peers {
                let _ = peer.try_send(Arc::clone(&packet));
            }
        }
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

pub(super) struct Endpoint {
    bind: Arc<Bind>,
    address: SocketAddr,
    header: Vec<u8>,
    packets: mpsc::Receiver<Arc<[u8]>>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.packets.close();
        let mut routes = self.bind.peers.lock().unwrap();
        if let Some(peers) = routes.get_mut(&self.address) {
            peers.retain(|sender| !sender.is_closed());
            if peers.is_empty() {
                routes.remove(&self.address);
            }
        }
    }
}

pub(super) enum Transport {
    Connected(DatagramTransport),
    Shared(Endpoint),
}

impl Transport {
    pub(super) async fn open(
        dialer: &str,
        dialing: &Dialing,
        bind: Option<&Arc<Bind>>,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Self> {
        if let Some(bind) = bind {
            return Ok(Self::Shared(bind.register(address)?));
        }
        let transport = DatagramTransport::open_with(
            address,
            dialer,
            config,
            resolver,
            dialing.socket_options(),
        )
        .await?;
        if let DatagramTransport::Direct(socket) = &transport {
            configure(socket);
        }
        Ok(Self::Connected(transport))
    }

    pub(super) fn learns_mapped_ipv4(&self) -> bool {
        matches!(self, Self::Shared(peer) if matches!(peer.bind.socket, Socket::Direct(_)))
    }

    pub(super) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let peer = match self {
            Self::Connected(transport) => return transport.send(packet).await,
            Self::Shared(peer) => peer,
        };
        match &peer.bind.socket {
            Socket::Direct(socket) => {
                socket
                    .send_to(packet, egress::dual_stack_target(socket, peer.address))
                    .await?;
            }
            Socket::Socks5 { datagrams, guard } => {
                let mut frame = Vec::with_capacity(peer.header.len() + packet.len());
                frame.extend_from_slice(&peer.header);
                frame.extend_from_slice(packet);
                datagrams.send(&frame).await?;
                if let Some(guard) = guard {
                    guard.uploaded(packet.len());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn recv(&mut self, frame: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Connected(transport) => transport.recv(frame).await,
            Self::Shared(peer) => {
                let packet = peer.packets.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                frame[..packet.len()].copy_from_slice(&packet);
                Ok(packet.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_bind() -> Arc<Bind> {
        Arc::new(Bind {
            socket: Socket::Direct(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            peers: Mutex::default(),
        })
    }

    #[tokio::test]
    async fn mapped_source_reaches_only_registered_endpoints() {
        let bind = local_bind().await;
        let address = SocketAddr::from(([127, 0, 0, 1], 8080));
        let mapped = "[::ffff:127.0.0.1]:8080".parse().unwrap();
        let mut first = bind.register(address).unwrap();
        let mut second = bind.register(mapped).unwrap();
        let mut other = bind
            .register(SocketAddr::from(([127, 0, 0, 1], 8081)))
            .unwrap();
        bind.dispatch(mapped, b"before");
        assert_eq!(&*first.packets.try_recv().unwrap(), b"before");
        assert_eq!(&*second.packets.try_recv().unwrap(), b"before");
        assert!(other.packets.try_recv().is_err());
        drop(first);
        bind.dispatch(address, b"after");
        assert_eq!(&*second.packets.try_recv().unwrap(), b"after");
        assert_eq!(bind.peers.lock().unwrap()[&address].len(), 1);
        drop(second);
        drop(other);
        assert!(bind.peers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn saturated_peer_does_not_block_other_addresses() {
        let bind = local_bind().await;
        let a = SocketAddr::from(([127, 0, 0, 1], 8080));
        let b = SocketAddr::from(([127, 0, 0, 2], 8080));
        let full = bind.register(a).unwrap();
        let mut ready = bind.register(b).unwrap();
        for _ in 0..=QUEUE_SIZE {
            bind.dispatch(a, b"queued");
        }
        bind.dispatch(b, b"available");
        assert_eq!(full.packets.len(), QUEUE_SIZE);
        assert_eq!(&*ready.packets.try_recv().unwrap(), b"available");
    }

    #[tokio::test]
    async fn background_dial_retains_ancestors_only_in_its_scope() {
        use crate::tunnel::{check_dialer_cycle, with_dialer_path};
        with_dialer_path("outer", async {
            tokio::spawn(with_dialer_path("device", async {
                assert!(check_dialer_cycle("outer").is_err());
                assert!(check_dialer_cycle("device").is_err());
                assert!(check_dialer_cycle("relay").is_ok());
            }))
            .await
            .unwrap();
            assert!(check_dialer_cycle("device").is_ok());
        })
        .await;
        assert!(check_dialer_cycle("outer").is_ok());
    }
}
