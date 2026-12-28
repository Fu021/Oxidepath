//! Host capabilities for easytier-core, mirroring mihomo
//! `component/easytier/platform.go`: underlay sockets go through the node's
//! dialer (interface, routing mark, dialer-proxy) and control-plane names use
//! the proxy-server resolver. The environment snapshot stays empty like the
//! one easytier-go passes to its WASI core.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll},
};

use async_trait::async_trait;
use easytier_core::{
    connectivity::{
        composite::{ConnectorEnvironment, ConnectorRuntime},
        transport::ConnectedByteStream,
    },
    gateway::dhcp::{DhcpAddresses, DhcpApplyOutcome, DhcpHost},
    host::{
        dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord},
        packet::{HostPacket, PacketSink},
    },
    instance::{CorePacketPlane, InstanceRuntimeHost},
    socket::{
        IpVersion, SocketContext,
        tcp::{
            TcpConnectOptions, TcpListenOptions, TcpListenPurpose, TcpSocketPurpose,
            VirtualTcpListener, VirtualTcpListenerFactory, VirtualTcpSocket,
            VirtualTcpSocketFactory,
        },
        udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};
use easytier_proto::peer_rpc::GetIpListResponse;
use hickory_proto::{
    op::ResponseCode,
    rr::{Name, RData, RecordType},
};
use socket2::{Domain, SockRef, Socket, Type};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, UdpSocket},
    sync::mpsc::{self, error::TrySendError},
};
use url::Url;

use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{
        Dialing,
        socks5::{SharedDatagrams, shared_datagrams},
    },
    tunnel::{BoxedProxyStream, Target, dial_via_proxy},
};

/// The dial context the instance borrows from the config that owns it.
/// Weak references keep a reloaded config from living on through the core.
pub(super) struct Underlay {
    pub name: String,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    context: Mutex<(Weak<Config>, Option<Weak<Resolver>>)>,
}

impl Underlay {
    pub(super) fn new(name: String, dialer_proxy: String, dialing: Dialing) -> Self {
        Self {
            name,
            dialer_proxy,
            dialing,
            context: Mutex::new((Weak::new(), None)),
        }
    }

    pub(super) fn update(&self, config: &Arc<Config>, resolver: Option<&Arc<Resolver>>) {
        *self.context.lock().unwrap() = (Arc::downgrade(config), resolver.map(Arc::downgrade));
    }

    pub(super) fn config(&self) -> Option<Arc<Config>> {
        self.context.lock().unwrap().0.upgrade()
    }

    fn current(&self) -> io::Result<(Arc<Config>, Option<Arc<Resolver>>)> {
        let context = self.context.lock().unwrap();
        let config = context
            .0
            .upgrade()
            .ok_or_else(|| io::Error::other("easytier: configuration was released"))?;
        Ok((config, context.1.as_ref().and_then(Weak::upgrade)))
    }

    fn bind_options(&self) -> egress::SocketOptions<'_> {
        self.dialing.socket_options()
    }
}

pub(super) struct Runtime(pub Arc<Underlay>);

/// Core holds sockets in `Sync` tasks; polling has `&mut` access, so the
/// lock never contends.
pub(super) struct Stream {
    io: Mutex<BoxedProxyStream>,
    local: SocketAddr,
    peer: SocketAddr,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.io.get_mut().unwrap()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut **self.io.get_mut().unwrap()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.io.get_mut().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.io.get_mut().unwrap()).poll_shutdown(cx)
    }
}

impl VirtualTcpSocket for Stream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for Runtime {
    type Socket = Stream;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        if options.purpose == TcpSocketPurpose::FakeTcp {
            anyhow::bail!("easytier: FakeTCP is not supported");
        }
        let remote = options.remote_addr;
        let underlay = &self.0;
        if underlay.dialer_proxy.is_empty() {
            let (stream, _) = egress::connect_with(&[remote], underlay.bind_options()).await?;
            stream.set_nodelay(true)?;
            let local = stream.local_addr()?;
            return Ok(Stream {
                io: Mutex::new(Box::new(stream)),
                local,
                peer: remote,
            });
        }
        let (config, resolver) = underlay.current()?;
        let target = Target {
            host: remote.ip().to_string(),
            port: remote.port(),
        };
        let (io, _) = dial_via_proxy(
            &underlay.name,
            &underlay.dialer_proxy,
            &target,
            &config,
            resolver.as_ref(),
        )
        .await?;
        let local = match remote {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        Ok(Stream {
            io: Mutex::new(io),
            local,
            peer: remote,
        })
    }
}

pub(super) struct Listener(TcpListener);

#[async_trait]
impl VirtualTcpListener for Listener {
    type Socket = Stream;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
        let (stream, peer) = self.0.accept().await?;
        let local = stream.local_addr()?;
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        Ok((
            Stream {
                io: Mutex::new(Box::new(stream)),
                local,
                peer,
            },
            peer,
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
    Dual,
}

fn family_for(
    local: Option<SocketAddr>,
    only_v6: bool,
    version: IpVersion,
) -> (Family, SocketAddr) {
    match local {
        Some(address) if address.ip().to_canonical().is_ipv4() => (
            Family::V4,
            SocketAddr::new(address.ip().to_canonical(), address.port()),
        ),
        Some(address) => (Family::V6, address),
        None if only_v6 || version == IpVersion::V6 => {
            (Family::V6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
        }
        None if version == IpVersion::V4 => {
            (Family::V4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        }
        None => (Family::Dual, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))),
    }
}

/// A unicast address of the socket's family, so interface binding applies
/// to wildcard binds the way mihomo's listen options do.
fn probe_address(family: Family) -> SocketAddr {
    match family {
        Family::V4 => SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 0)),
        Family::V6 | Family::Dual => {
            SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 0))
        }
    }
}

fn bound_socket(
    kind: Type,
    family: Family,
    address: SocketAddr,
    reuse: bool,
    options: egress::SocketOptions<'_>,
) -> io::Result<Socket> {
    let domain = match family {
        Family::V4 => Domain::IPV4,
        Family::V6 | Family::Dual => Domain::IPV6,
    };
    let socket = Socket::new(domain, kind, None)?;
    if family != Family::V4 {
        socket.set_only_v6(family == Family::V6)?;
    }
    if reuse {
        socket.set_reuse_address(true)?;
        #[cfg(unix)]
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    egress::configure_socket(SockRef::from(&socket), probe_address(family), options)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

#[async_trait]
impl VirtualTcpListenerFactory for Runtime {
    type Listener = Listener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        if options.bind.context.netns.is_some() {
            anyhow::bail!("easytier: network namespaces are not supported");
        }
        let underlay = &self.0;
        let proxied = !underlay.dialer_proxy.is_empty();
        if proxied
            && matches!(
                options.purpose,
                TcpListenPurpose::DirectConnect | TcpListenPurpose::ManualConnect
            )
        {
            anyhow::bail!(
                "easytier: TCP listeners are unavailable through a proxy or custom dialer"
            );
        }
        let bind = &options.bind;
        let (family, address) = family_for(bind.local_addr, bind.only_v6, bind.context.ip_version);
        let reuse = bind.reuse_port || bind.reuse_addr == Some(true);
        // Reservations bind on the host even when peer traffic uses dialer-proxy.
        let socket_options = if proxied {
            egress::SocketOptions::default()
        } else {
            underlay.bind_options()
        };
        let socket = bound_socket(Type::STREAM, family, address, reuse, socket_options)?;
        socket.listen(1024)?;
        Ok(Arc::new(Listener(TcpListener::from_std(socket.into())?)))
    }
}

pub(super) enum Datagram {
    Direct(UdpSocket),
    Proxied(ProxiedDatagram),
}

#[async_trait]
impl VirtualUdpSocket for Datagram {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Direct(socket) => {
                let address = socket.local_addr()?;
                Ok(SocketAddr::new(address.ip().to_canonical(), address.port()))
            }
            Self::Proxied(socket) => Ok(socket.local),
        }
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => {
                let target = egress::dual_stack_target(socket, addr);
                socket.send_to(data, target).await
            }
            Self::Proxied(socket) => {
                let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                // A full queue drops the datagram like a full socket buffer.
                match socket.outgoing.try_send((addr, data.to_vec())) {
                    Err(TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
                    _ => Ok(data.len()),
                }
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Direct(socket) => {
                let (size, source) = socket.recv_from(buf).await?;
                Ok((
                    size,
                    SocketAddr::new(source.ip().to_canonical(), source.port()),
                ))
            }
            Self::Proxied(socket) => {
                let received = socket.incoming.lock().await.recv().await;
                let (source, data) = received.ok_or(io::ErrorKind::BrokenPipe)?;
                let size = data.len().min(buf.len());
                buf[..size].copy_from_slice(&data[..size]);
                Ok((size, source))
            }
        }
    }
}

type Packet = (SocketAddr, Vec<u8>);

/// A socket whose datagrams all cross one association of the dialer proxy.
/// The association opens with the first datagram and again after it ends.
pub(super) struct ProxiedDatagram {
    local: SocketAddr,
    outgoing: mpsc::Sender<Packet>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
}

impl ProxiedDatagram {
    const QUEUE: usize = 128;

    fn open(underlay: Arc<Underlay>, family: Family) -> Self {
        // The proxy owns the real port. Core tells its sockets apart by local
        // port, so each one still needs a distinct value.
        static PORT: AtomicU16 = AtomicU16::new(0);
        let port = 49152 + PORT.fetch_add(1, Ordering::Relaxed) % 16384;
        let local = match family {
            Family::V4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            Family::V6 | Family::Dual => SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        };
        let (outgoing, requests) = mpsc::channel(Self::QUEUE);
        let (replies, incoming) = mpsc::channel(Self::QUEUE);
        tokio::spawn(relay_datagrams(underlay, requests, replies));
        Self {
            local,
            outgoing,
            incoming: tokio::sync::Mutex::new(incoming),
        }
    }
}

async fn relay_datagrams(
    underlay: Arc<Underlay>,
    mut requests: mpsc::Receiver<Packet>,
    replies: mpsc::Sender<Packet>,
) {
    let mut buffer = Vec::new();
    while let Some((address, data)) = requests.recv().await {
        let opened = tokio::select! {
            opened = underlay.open_datagrams(address) => opened,
            () = replies.closed() => return,
        };
        let Ok(mut association) = opened else {
            // Everything queued during the failed dial is stale by now.
            while requests.try_recv().is_ok() {}
            continue;
        };
        if association.send(address, &data).await.is_err() {
            continue;
        }
        loop {
            tokio::select! {
                request = requests.recv() => {
                    let Some((address, data)) = request else {
                        return;
                    };
                    if association.send(address, &data).await.is_err() {
                        break;
                    }
                }
                received = association.receive(&mut buffer) => {
                    let Ok(packet) = received else {
                        break;
                    };
                    if let Err(TrySendError::Closed(_)) = replies.try_send(packet) {
                        return;
                    }
                }
            }
        }
    }
}

impl Underlay {
    async fn open_datagrams(&self, first: SocketAddr) -> io::Result<SharedDatagrams> {
        let (config, resolver) = self.current()?;
        shared_datagrams(
            &config,
            resolver.as_ref(),
            first,
            &self.dialer_proxy,
            &self.name,
        )
        .await
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for Runtime {
    type Socket = Datagram;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let underlay = &self.0;
        let (family, address) = family_for(
            options.local_addr,
            options.only_v6,
            options.context.ip_version,
        );
        if !underlay.dialer_proxy.is_empty() {
            let socket = ProxiedDatagram::open(Arc::clone(underlay), family);
            return Ok(Arc::new(Datagram::Proxied(socket)));
        }
        let socket = bound_socket(Type::DGRAM, family, address, false, underlay.bind_options())?;
        Ok(Arc::new(Datagram::Direct(UdpSocket::from_std(
            socket.into(),
        )?)))
    }
}

#[async_trait]
impl ConnectorRuntime for Runtime {
    async fn connect_byte_stream(&self, url: &Url) -> anyhow::Result<ConnectedByteStream<Stream>> {
        anyhow::bail!("unsupported runtime byte stream: {url}")
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        let socket = egress::udp_with(remote_addr, self.0.bind_options()).await?;
        socket.connect(remote_addr).await?;
        Ok(socket.local_addr()?)
    }

    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }

    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}

#[async_trait]
impl DnsResolver for Runtime {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        if let Ok(ip) = query.host.parse::<IpAddr>() {
            return Ok(vec![ip.to_canonical()]);
        }
        let (config, resolver) = self.0.current()?;
        let mut addresses = config
            .lookup_proxy(&query.host, 0, resolver.as_deref())
            .await?
            .into_iter()
            .map(|address| address.ip())
            .collect::<Vec<_>>();
        match query.context.ip_version {
            IpVersion::V4 => addresses.retain(IpAddr::is_ipv4),
            IpVersion::V6 => addresses.retain(IpAddr::is_ipv6),
            IpVersion::Both => {}
        }
        if addresses.is_empty() {
            anyhow::bail!("easytier: resolve {:?}: no address", query.host);
        }
        Ok(addresses)
    }
}

impl Runtime {
    async fn exchange(&self, host: &str, kind: RecordType) -> anyhow::Result<Vec<RData>> {
        let (_, resolver) = self.0.current()?;
        let resolver =
            resolver.ok_or_else(|| anyhow::anyhow!("easytier: DNS resolver is unavailable"))?;
        let name = Name::from_ascii(host)?;
        let mut name = name;
        name.set_fqdn(true);
        let reply = resolver.query(name, kind).await?;
        if reply.metadata.response_code != ResponseCode::NoError {
            anyhow::bail!(
                "easytier: DNS query for {host:?} returned {}",
                reply.metadata.response_code
            );
        }
        Ok(reply
            .answers
            .into_iter()
            .map(|record| record.data)
            .collect())
    }
}

#[async_trait]
impl DnsRecordResolver for Runtime {
    async fn resolve_txt(&self, query: DnsQuery) -> anyhow::Result<String> {
        for data in self.exchange(&query.host, RecordType::TXT).await? {
            if let RData::TXT(txt) = data {
                return Ok(txt
                    .txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part))
                    .collect());
            }
        }
        anyhow::bail!(
            "easytier: DNS TXT query for {:?} returned no records",
            query.host
        )
    }

    async fn resolve_srv(&self, query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        let records = self
            .exchange(&query.host, RecordType::SRV)
            .await?
            .into_iter()
            .filter_map(|data| match data {
                RData::SRV(srv) => Some(DnsSrvRecord {
                    priority: srv.priority,
                    weight: srv.weight,
                    port: srv.port,
                    target: srv.target.to_ascii(),
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        if records.is_empty() {
            anyhow::bail!(
                "easytier: DNS SRV query for {:?} returned no records",
                query.host
            );
        }
        Ok(records)
    }
}

/// easytier-go's WASI connector environment: an empty host snapshot.
pub(super) struct Environment;

impl ConnectorEnvironment for Environment {
    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    fn mapped_listeners(&self) -> Vec<Url> {
        Vec::new()
    }

    fn is_local_ip(&self, _ip: &IpAddr) -> bool {
        false
    }
}

/// The outbound uses the core's user-space stack, not a host TUN device.
/// Raw packets addressed to the host are dropped.
pub(super) struct Discard;

#[async_trait]
impl PacketSink for Discard {
    async fn write_packet(&self, _packet: HostPacket) -> anyhow::Result<()> {
        Ok(())
    }
}

/// easytier-core's WASI instance host: DHCP results apply without a device.
pub(super) struct Instance;

#[async_trait]
impl DhcpHost for Instance {
    fn take_interface_closed(&self) -> bool {
        false
    }

    async fn apply_dhcp(&self, next: DhcpAddresses) -> DhcpApplyOutcome {
        DhcpApplyOutcome::applied(next)
    }
}

#[async_trait]
impl InstanceRuntimeHost for Instance {
    async fn prepare(
        &self,
        _packet_plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
        Ok(Some(Arc::new(Instance)))
    }

    async fn shutdown(&self) {}
}
