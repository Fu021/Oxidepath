//! Shared userspace IP stacks, TCP streams, UDP sockets and tunnel DNS.
use super::{
    Dialing,
    ip_dns::{RemoteDns, Stack, Tunnel},
};
use crate::{
    config::Config,
    dns::Resolver,
    egress::AddressFamily,
    tunnel::{BoxedProxyStream, Target, ip_device, ip_stream::TunnelStream},
};
use ipnet::IpNet;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};
use tokio_smoltcp::UdpSocket;
pub(super) type IpPacketSender = (bool, mpsc::Sender<Vec<u8>>);
pub(super) type IpPacketReceiver = mpsc::Receiver<Vec<u8>>;

pub(super) struct Session {
    stacks: Vec<Stack>,
    worker: JoinHandle<io::Result<()>>,
    remote: IpAddr,
}

impl Session {
    fn stack(&self, address: IpAddr) -> Option<&Stack> {
        self.stacks
            .iter()
            .find(|stack| stack.address.is_ipv4() == address.is_ipv4())
    }

    pub(super) fn running(&self) -> bool {
        !self.worker.is_finished()
    }

    pub(super) async fn start<F, Fut>(
        networks: &[IpNet],
        mtu: usize,
        remote: IpAddr,
        transfer: F,
    ) -> io::Result<Arc<Self>>
    where
        F: FnOnce(Vec<IpPacketSender>, IpPacketReceiver) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut stacks = Vec::with_capacity(networks.len());
        let mut input = Vec::with_capacity(networks.len());
        let mut sources = Vec::with_capacity(networks.len());
        for local in networks {
            let (net, to_stack, from_stack) = ip_device::stack(*local, mtu).await?;
            stacks.push(Stack {
                net,
                address: local.addr(),
            });
            input.push((local.addr().is_ipv4(), to_stack));
            sources.push(from_stack);
        }
        let worker = tokio::spawn(async move {
            let (output, packets) = mpsc::channel::<Vec<u8>>(128);
            let mut tasks = JoinSet::new();
            for mut source in sources {
                let output = output.clone();
                tasks.spawn(async move {
                    while let Some(packet) = source.recv().await {
                        if output.send(packet).await.is_err() {
                            break;
                        }
                    }
                });
            }
            drop(output);
            transfer(input, packets).await
        });
        Ok(Arc::new(Session {
            stacks,
            worker,
            remote,
        }))
    }
    pub(super) async fn connect(
        self: Arc<Self>,
        dialing: &Dialing,
        remote_dns: Option<&Arc<RemoteDns>>,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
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
        dialing.order_addresses(&mut addresses);
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let Some(stack) = session.stack(address.ip()) else {
                continue;
            };
            match stack.net.tcp_connect(address).await {
                Ok(stream) => {
                    let remote = session.remote;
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
        config: &Arc<Config>,
    ) -> io::Result<Association> {
        let session = self;
        let ipv4 = match session.stacks.iter().find(|stack| stack.address.is_ipv4()) {
            Some(stack) => Some(
                stack
                    .net
                    .udp_bind(SocketAddr::new(stack.address, 0))
                    .await?,
            ),
            None => None,
        };
        let port = ipv4
            .as_ref()
            .map(UdpSocket::local_addr)
            .transpose()?
            .map_or(0, |address| address.port());
        let ipv6 = match session.stacks.iter().find(|stack| stack.address.is_ipv6()) {
            Some(stack) => Some(
                stack
                    .net
                    .udp_bind(SocketAddr::new(stack.address, port))
                    .await?,
            ),
            None => None,
        };
        Ok(Association {
            ipv4,
            ipv6,
            remote_dns: remote_dns.cloned(),
            families: query_families(dialing, config),
            session,
        })
    }
}

fn query_families(dialing: &Dialing, config: &Config) -> (bool, bool) {
    match dialing.address_family() {
        Some(AddressFamily::Ipv4) => (true, false),
        Some(AddressFamily::Ipv6) => (false, config.settings().ipv6),
        None => (true, config.settings().ipv6),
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
        self.worker.abort();
    }
}

pub(crate) struct Association {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    remote_dns: Option<Arc<RemoteDns>>,
    families: (bool, bool),
    session: Arc<Session>,
}

impl Association {
    pub(crate) async fn resolve(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        resolve(
            self.remote_dns.as_deref(),
            target,
            &self.session,
            self.families,
            config,
            resolver,
        )
        .await
    }

    pub async fn send(&self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let socket = if address.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        socket
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .send_to(payload, address)
            .await?;
        Ok(())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        async fn receive(socket: Option<&UdpSocket>) -> io::Result<(SocketAddr, Vec<u8>)> {
            let Some(socket) = socket else {
                return std::future::pending().await;
            };
            let mut packet = vec![0; usize::from(u16::MAX)];
            let (length, address) = socket.recv_from(&mut packet).await?;
            packet.truncate(length);
            Ok((address, packet))
        }
        tokio::select! {
            packet = receive(self.ipv4.as_ref()) => packet,
            packet = receive(self.ipv6.as_ref()) => packet,
        }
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
