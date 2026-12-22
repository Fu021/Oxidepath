use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    sync::Arc,
};

use futures_util::future::BoxFuture;
use hickory_proto::op::Message;
use tokio_smoltcp::Net;
use url::Url;

use crate::{
    config::Config,
    dns::{
        DohServer, DoqServer, DotServer, QueryCache, Resolver, UpstreamWrapper, exchange_frame,
        first_response, lookup_addresses_for, parse_datagram,
    },
    egress::AddressFamily,
    tunnel::{BoxedProxyStream, Target, quic},
};

use super::{
    Dialing,
    group::invalid,
    ip_udp::{UdpPort, UdpPorts},
};

const MAX_PACKET: usize = u16::MAX as usize;
// mihomo gives each tunnel's nameservers their own resolver with the default
// 4096-entry stale-serving LRU cache.
const CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

pub(super) struct Stack {
    pub(super) address: IpAddr,
    pub(super) net: Net,
    pub(super) udp_ports: UdpPorts,
}

pub(super) trait Tunnel: Send + Sync + 'static {
    fn dns_stack(&self, address: IpAddr) -> Option<&Stack>;

    fn reaches(&self, address: IpAddr) -> bool {
        self.dns_stack(address).is_some()
    }

    /// Opens a TCP stream to a nameserver for tunnels without an IP stack.
    fn dns_stream(
        &self,
        _address: SocketAddr,
    ) -> Option<BoxFuture<'_, io::Result<BoxedProxyStream>>> {
        None
    }
}

/// Address families queried through tunnel nameservers. Like mihomo, this
/// follows `ip-version` and the global `ipv6` switch, not the tunnel addresses.
pub(super) fn query_families(dialing: &Dialing, config: &Config) -> (bool, bool) {
    match dialing.address_family() {
        Some(AddressFamily::Ipv4) => (true, false),
        Some(AddressFamily::Ipv6) => (false, config.settings().ipv6),
        None => (true, config.settings().ipv6),
    }
}

/// Applies mihomo's dialer to resolved targets. It filters and orders domain
/// targets by `ip-version` and the global `ipv6` switch. TCP also passes IP
/// targets through it once tunnel DNS is configured; other IP targets are sent
/// as given.
pub(super) fn dial_order(
    addresses: &mut Vec<SocketAddr>,
    target: &Target,
    dialing: &Dialing,
    config: &Config,
    stream_via_dns: bool,
) {
    if target.host.parse::<IpAddr>().is_ok() && !stream_via_dns {
        return;
    }
    let (ipv4, ipv6) = query_families(dialing, config);
    addresses.retain(|address| if address.is_ipv4() { ipv4 } else { ipv6 });
    dialing.order_addresses(addresses);
}

pub(super) struct RemoteDns {
    servers: Vec<NameServer>,
    cache: QueryCache,
}

struct NameServer {
    target: Target,
    transport: Transport,
    wrapper: UpstreamWrapper,
}

#[derive(Clone)]
enum Transport {
    Udp,
    Tcp,
    Tls(Arc<DotServer>),
    Http(Arc<DohServer>),
    Quic(Arc<DoqServer>),
}

impl RemoteDns {
    pub(super) fn new(servers: &[String]) -> io::Result<Self> {
        servers
            .iter()
            .enumerate()
            .map(|(index, server)| NameServer::parse(index, server))
            .collect::<io::Result<Vec<_>>>()
            .map(|servers| Self {
                servers: servers.into_iter().flatten().collect(),
                cache: QueryCache::new(CACHE_SIZE),
            })
    }

    pub(super) async fn resolve(
        &self,
        target: &Target,
        session: &Arc<impl Tunnel>,
        families: (bool, bool),
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), target.port)]);
        }
        if let Some(addresses) = config.hosts.addresses(&target.host) {
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), target.port))
                .collect());
        }
        let mut servers = Vec::new();
        for server in &self.servers {
            let target = &server.target;
            if let Ok(addresses) = config
                .lookup_proxy(&target.host, target.port, resolver.map(Arc::as_ref))
                .await
            {
                let usable = addresses
                    .into_iter()
                    .filter(|address| session.reaches(address.ip()));
                servers.extend(usable.map(|address| Endpoint {
                    address,
                    transport: server.transport.clone(),
                    wrapper: server.wrapper.clone(),
                }));
            }
        }
        let servers: Arc<[Endpoint]> = servers.into();
        let results = lookup_addresses_for(&target.host, families, |request| {
            let servers = Arc::clone(&servers);
            let session = Arc::clone(session);
            async move {
                self.cache
                    .query(&request, move |request| {
                        let servers = Arc::clone(&servers);
                        let session = Arc::clone(&session);
                        async move {
                            first_response(&servers, &request, |server, packet, request| {
                                    let session = Arc::clone(&session);
                                    async move {
                                        server.exchange(session.as_ref(), &packet, &request).await
                                    }
                                })
                                .await
                        }
                    })
                    .await
            }
        })
        .await?;
        Ok(results
            .into_iter()
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect())
    }
}

impl NameServer {
    fn parse(index: usize, server: &str) -> io::Result<Option<Self>> {
        let (address, fragment) = server.split_once('#').unwrap_or((server, ""));
        let wrapper = UpstreamWrapper::parse(fragment)?;
        let (scheme, input) = address.split_once("://").unwrap_or(("udp", address));
        let transport = match scheme {
            "udp" => Transport::Udp,
            "tcp" => Transport::Tcp,
            "tls" => {
                let upstream = DotServer::parse(server)?;
                return Ok(Some(Self {
                    target: upstream.target(),
                    transport: Transport::Tls(Arc::new(upstream)),
                    wrapper,
                }));
            }
            "http" | "https" => {
                let upstream = DohServer::parse(server)?;
                return Ok(Some(Self {
                    target: upstream.target()?,
                    transport: Transport::Http(Arc::new(upstream)),
                    wrapper,
                }));
            }
            "quic" => {
                let upstream = DoqServer::parse(server)?;
                return Ok(Some(Self {
                    target: upstream.target(),
                    transport: Transport::Quic(Arc::new(upstream)),
                    wrapper,
                }));
            }
            "dhcp" | "rcode" | "system" => {
                Url::parse(server).map_err(invalid)?;
                return Ok(None);
            }
            _ => {
                return Err(invalid(format!(
                    "DNS NameServer[{index}] unsupport scheme: {scheme}"
                )));
            }
        };
        if input == "system" && scheme == "udp" {
            return Ok(None);
        }
        let endpoint = if let Ok(address) = input.parse::<IpAddr>() {
            Target {
                host: address.to_string(),
                port: 53,
            }
        } else {
            let url = Url::parse(&format!("dns://{input}")).map_err(invalid)?;
            let host = match url
                .host()
                .ok_or_else(|| invalid("missing tunnel DNS nameserver host"))?
            {
                url::Host::Ipv6(address) => address.to_string(),
                host => host.to_string(),
            };
            Target {
                host,
                port: url.port().unwrap_or(53),
            }
        };
        Ok(Some(Self {
            target: endpoint,
            transport,
            wrapper,
        }))
    }
}

#[derive(Clone)]
struct Endpoint {
    address: SocketAddr,
    transport: Transport,
    wrapper: UpstreamWrapper,
}

impl Endpoint {
    async fn exchange(
        self,
        session: &impl Tunnel,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if self.wrapper.blocks_request(request) {
            return Ok(UpstreamWrapper::empty_answer(request));
        }
        let modified_request = self.wrapper.apply_ecs(request);
        let modified_packet = match &modified_request {
            Some(msg) => Some(msg.to_vec().map_err(io::Error::other)?),
            None => None,
        };
        let request = modified_request.as_ref().unwrap_or(request);
        let packet = modified_packet.as_deref().unwrap_or(packet);
        let mut response = self.exchange_raw(session, packet, request).await?;
        self.wrapper.filter_response(&mut response);
        Ok(response)
    }

    async fn exchange_raw(
        &self,
        session: &impl Tunnel,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let address = self.address;
        let Some(stack) = session.dns_stack(address.ip()) else {
            // Stream-only tunnels such as MASQUE L4 cannot carry UDP upstreams.
            let stream_based = match &self.transport {
                Transport::Tcp | Transport::Tls(_) => true,
                Transport::Http(server) => !server.uses_http3(),
                Transport::Udp | Transport::Quic(_) => false,
            };
            if !stream_based {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let stream = session
                .dns_stream(address)
                .ok_or(io::ErrorKind::AddrNotAvailable)?
                .await?;
            return match &self.transport {
                Transport::Tcp => exchange_frame(stream, packet, request).await,
                Transport::Tls(server) => server.exchange_on(stream, packet, request).await,
                Transport::Http(server) => server.exchange_on(stream, request).await,
                Transport::Udp | Transport::Quic(_) => unreachable!(),
            };
        };
        match &self.transport {
            Transport::Quic(server) => {
                return server
                    .exchange_over(address, request, async || {
                        VirtualDatagram::open(stack, address).await
                    })
                    .await;
            }
            Transport::Http(server) if server.uses_http3() => {
                return server
                    .exchange_over(address, request, async || {
                        VirtualDatagram::open(stack, address).await
                    })
                    .await;
            }
            _ => {}
        }
        if matches!(self.transport, Transport::Udp) {
            let port = stack.udp_ports.reserve()?;
            let socket = port.bind(stack).await?;
            socket.send_to(packet, address).await?;
            let mut buffer = vec![0; MAX_PACKET];
            loop {
                let (len, from) = socket.recv_from(&mut buffer).await?;
                if from == address
                    && let Some(response) = parse_datagram(&buffer[..len], request)?
                {
                    if !response.metadata.truncation {
                        return Ok(response);
                    }
                    break;
                }
            }
        }
        let stream = stack.net.tcp_connect(address).await?;
        match &self.transport {
            Transport::Udp | Transport::Tcp => exchange_frame(stream, packet, request).await,
            Transport::Tls(server) => server.exchange_on(stream, packet, request).await,
            Transport::Http(server) => server.exchange_on(stream, request).await,
            Transport::Quic(_) => unreachable!(),
        }
    }
}

struct VirtualDatagram {
    socket: tokio_smoltcp::UdpSocket,
    _port: UdpPort,
    address: SocketAddr,
    buffer: Vec<u8>,
}

impl VirtualDatagram {
    async fn open(stack: &Stack, address: SocketAddr) -> io::Result<Self> {
        let port = stack.udp_ports.reserve()?;
        Ok(Self {
            socket: port.bind(stack).await?,
            _port: port,
            address,
            buffer: vec![0; MAX_PACKET],
        })
    }
}

impl quic::Datagram for VirtualDatagram {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.socket.send_to(data, self.address).await?;
        Ok(())
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (len, source) = self.socket.recv_from(&mut self.buffer).await?;
            if source == self.address {
                return Ok(self.buffer[..len].to_vec());
            }
        }
    }
}
