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

use super::{
    Dialing, MAX_PACKET, QUEUE_SIZE, WireGuard,
    relay::{self, Destination, Relay},
};
use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{Policy, encode_socks_address},
    tunnel::{Network, Target, select_dialer},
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
                        shared.as_ref(),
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
            if let Some(bind) = &opened {
                active.spawn(Arc::clone(bind).run());
            }
            start_peers(&mut active);
            let _ = published.0.set(opened);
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

pub(super) enum Socket {
    Direct(UdpSocket),
    Socks5(Relay),
}

type Packet = (SocketAddr, Arc<[u8]>);
type Inbox = mpsc::Sender<Packet>;

#[derive(Default)]
struct Routes {
    next_id: u64,
    // Multiple keys may be configured for the same address. Only the
    // matching tunnel can authenticate a frame.
    by_address: HashMap<SocketAddr, Vec<(u64, Inbox)>>,
    // Fallback list used only when a frame arrives from an unknown address,
    // allowing authenticated peers to roam across NAT port changes.
    all: Vec<(u64, Inbox)>,
}

pub(super) struct Bind {
    socket: Socket,
    routes: Mutex<Routes>,
}

impl Bind {
    async fn open(
        dialer: &str,
        dialing: &Dialing,
        first: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Self>> {
        let mut selected = None;
        let target = relay::unspecified();
        if !dialer.is_empty() {
            let selection = select_dialer(config, dialer, &target, Network::Udp)?;
            if !selection.udp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            selected = Some(selection);
        }
        let socket = match selected {
            Some(selection) if !selection.policy.is_direct() => Socket::Socks5(
                Relay::open(dialer, Destination::Shared(selection), config, resolver).await?,
            ),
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
                Socket::Direct(socket)
            }
        };
        Ok(Arc::new(Self {
            socket,
            routes: Mutex::default(),
        }))
    }

    fn header_for(&self, address: SocketAddr) -> io::Result<Vec<u8>> {
        let mut header = Vec::new();
        if matches!(self.socket, Socket::Socks5(_)) {
            header.extend_from_slice(&[0; 3]);
            encode_socks_address(
                &Target {
                    host: address.ip().to_string(),
                    port: address.port(),
                },
                &mut header,
            )?;
        }
        Ok(header)
    }

    fn register(self: &Arc<Self>, address: SocketAddr) -> io::Result<Endpoint> {
        let address = canonical(address);
        let header = self.header_for(address)?;
        let (sender, packets) = mpsc::channel(QUEUE_SIZE);
        let id = {
            let mut routes = self.routes.lock().unwrap();
            let id = routes.next_id;
            routes.next_id += 1;
            routes
                .by_address
                .entry(address)
                .or_default()
                .push((id, sender.clone()));
            routes.all.push((id, sender));
            id
        };
        Ok(Endpoint {
            bind: Arc::clone(self),
            id,
            address,
            header,
            packets,
        })
    }

    fn move_peer(&self, id: u64, previous: SocketAddr, next: SocketAddr) {
        let mut routes = self.routes.lock().unwrap();
        if let Some(peers) = routes.by_address.get_mut(&previous) {
            peers.retain(|(entry_id, _)| *entry_id != id);
            if peers.is_empty() {
                routes.by_address.remove(&previous);
            }
        }
        if let Some((_, sender)) = routes.all.iter().find(|(entry_id, _)| *entry_id == id) {
            let sender = sender.clone();
            routes
                .by_address
                .entry(next)
                .or_default()
                .push((id, sender));
        }
    }

    async fn run(self: Arc<Self>) -> io::Result<()> {
        let result = self.receive().await;
        let mut routes = self.routes.lock().unwrap();
        routes.by_address.clear();
        routes.all.clear();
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
                Socket::Socks5(relay) => match relay.recv_from(&mut frame).await? {
                    Some(packet) => packet,
                    None => continue,
                },
            };
            self.dispatch(source, payload);
        }
    }

    fn dispatch(&self, source: SocketAddr, payload: &[u8]) {
        let source = canonical(source);
        let routes = self.routes.lock().unwrap();
        let targets = match routes.by_address.get(&source) {
            Some(peers) if !peers.is_empty() => peers.as_slice(),
            _ => routes.all.as_slice(),
        };
        if targets.is_empty() {
            return;
        }
        let packet = Arc::<[u8]>::from(payload);
        for (_, peer) in targets {
            let _ = peer.try_send((source, Arc::clone(&packet)));
        }
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

pub(super) struct Endpoint {
    bind: Arc<Bind>,
    id: u64,
    address: SocketAddr,
    header: Vec<u8>,
    packets: mpsc::Receiver<Packet>,
}

impl Endpoint {
    fn roam(&mut self, next: SocketAddr) -> io::Result<()> {
        let next = canonical(next);
        if next == self.address {
            return Ok(());
        }
        let header = self.bind.header_for(next)?;
        self.bind.move_peer(self.id, self.address, next);
        self.address = next;
        self.header = header;
        Ok(())
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.packets.close();
        let mut routes = self.bind.routes.lock().unwrap();
        if let Some(peers) = routes.by_address.get_mut(&self.address) {
            peers.retain(|(id, sender)| *id != self.id && !sender.is_closed());
            if peers.is_empty() {
                routes.by_address.remove(&self.address);
            }
        }
        routes
            .all
            .retain(|(id, sender)| *id != self.id && !sender.is_closed());
    }
}

pub(super) enum Transport {
    Connected(Socket),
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
        let transport = if dialer.is_empty() {
            let socket = egress::udp_with(address, dialing.socket_options()).await?;
            socket.connect(address).await?;
            configure(&socket);
            Socket::Direct(socket)
        } else {
            Socket::Socks5(
                Relay::open(dialer, Destination::Connected(address), config, resolver).await?,
            )
        };
        Ok(Self::Connected(transport))
    }

    pub(super) fn learns_mapped_ipv4(&self) -> bool {
        matches!(self, Self::Shared(peer) if matches!(peer.bind.socket, Socket::Direct(_)))
    }

    pub(super) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let peer = match self {
            Self::Connected(Socket::Direct(socket)) => {
                return socket.send(packet).await.map(|_| ());
            }
            Self::Connected(Socket::Socks5(relay)) => {
                return relay.send(packet, packet.len()).await;
            }
            Self::Shared(peer) => peer,
        };
        match &peer.bind.socket {
            Socket::Direct(socket) => {
                socket
                    .send_to(packet, egress::dual_stack_target(socket, peer.address))
                    .await?;
            }
            Socket::Socks5(relay) => {
                let mut frame = Vec::with_capacity(peer.header.len() + packet.len());
                frame.extend_from_slice(&peer.header);
                frame.extend_from_slice(packet);
                relay.send(&frame, packet.len()).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn recv(
        &mut self,
        frame: &mut [u8],
    ) -> io::Result<(Option<SocketAddr>, usize)> {
        match self {
            Self::Connected(Socket::Direct(socket)) => Ok((None, socket.recv(frame).await?)),
            Self::Connected(Socket::Socks5(relay)) => Ok((None, relay.recv(frame).await?)),
            Self::Shared(peer) => {
                let (source, packet) =
                    peer.packets.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                frame[..packet.len()].copy_from_slice(&packet);
                Ok((Some(source), packet.len()))
            }
        }
    }

    pub(super) fn roam(&mut self, next: SocketAddr) -> io::Result<bool> {
        let Self::Shared(peer) = self else {
            return Ok(false);
        };
        peer.roam(next)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_bind() -> Arc<Bind> {
        Arc::new(Bind {
            socket: Socket::Direct(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            routes: Mutex::default(),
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
        assert_eq!(
            first.packets.try_recv().unwrap(),
            (address, Arc::from(&b"before"[..]))
        );
        assert_eq!(
            second.packets.try_recv().unwrap(),
            (address, Arc::from(&b"before"[..]))
        );
        assert!(other.packets.try_recv().is_err());
        drop(first);
        bind.dispatch(address, b"after");
        assert_eq!(
            second.packets.try_recv().unwrap(),
            (address, Arc::from(&b"after"[..]))
        );
        assert_eq!(bind.routes.lock().unwrap().by_address[&address].len(), 1);
        drop(second);
        drop(other);
        let routes = bind.routes.lock().unwrap();
        assert!(routes.by_address.is_empty());
        assert!(routes.all.is_empty());
    }

    #[tokio::test]
    async fn unknown_source_fans_out_until_peer_roams() {
        let bind = local_bind().await;
        let first_addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let second_addr = SocketAddr::from(([127, 0, 0, 1], 8081));
        let roamed = SocketAddr::from(([127, 0, 0, 1], 9090));
        let mut first = bind.register(first_addr).unwrap();
        let mut second = bind.register(second_addr).unwrap();
        bind.dispatch(roamed, b"candidate");
        assert_eq!(
            first.packets.try_recv().unwrap(),
            (roamed, Arc::from(&b"candidate"[..]))
        );
        assert_eq!(
            second.packets.try_recv().unwrap(),
            (roamed, Arc::from(&b"candidate"[..]))
        );
        second.roam(roamed).unwrap();
        assert!(
            !bind
                .routes
                .lock()
                .unwrap()
                .by_address
                .contains_key(&second_addr)
        );
        bind.dispatch(roamed, b"pinned");
        assert!(first.packets.try_recv().is_err());
        assert_eq!(
            second.packets.try_recv().unwrap(),
            (roamed, Arc::from(&b"pinned"[..]))
        );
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
        assert_eq!(
            ready.packets.try_recv().unwrap(),
            (b, Arc::from(&b"available"[..]))
        );
    }

    #[tokio::test]
    async fn background_dial_retains_ancestors_only_in_its_scope() {
        use crate::tunnel::{check_dialer_cycle, with_dialer_path};
        with_dialer_path("outer", async {
            tokio::spawn(with_dialer_path("device", async {
                assert!(check_dialer_cycle("outer").is_err());
                assert!(check_dialer_cycle("device").is_err());
                assert!(check_dialer_cycle("relay").is_ok());
                tokio::spawn(crate::tunnel::inherit_dialer_path(async {
                    assert!(check_dialer_cycle("device").is_err());
                    assert!(check_dialer_cycle("outer").is_err());
                }))
                .await
                .unwrap();
            }))
            .await
            .unwrap();
            assert!(check_dialer_cycle("device").is_ok());
        })
        .await;
        assert!(check_dialer_cycle("outer").is_ok());
    }
}
