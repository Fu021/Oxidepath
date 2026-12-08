use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use hickory_proto::op::Message;
use url::Url;

use crate::{
    config::Config,
    dns::{
        DohServer, DotServer, Resolver, exchange_frame, first_response, lookup_addresses,
        parse_response,
    },
    tunnel::Target,
};

use super::{MAX_PACKET, Session, invalid};

pub(super) struct RemoteDns(Vec<NameServer>);

struct NameServer {
    target: Target,
    transport: Transport,
}

#[derive(Clone)]
enum Transport {
    Udp,
    Tcp,
    Tls(Arc<DotServer>),
    Http(Arc<DohServer>),
}

impl RemoteDns {
    pub(super) fn new(servers: &[String]) -> io::Result<Self> {
        servers
            .iter()
            .map(|server| NameServer::parse(server))
            .collect::<io::Result<Vec<_>>>()
            .map(|servers| Self(servers.into_iter().flatten().collect()))
    }

    pub(super) async fn resolve(
        &self,
        target: &Target,
        session: &Arc<Session>,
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
        for server in &self.0 {
            let target = &server.target;
            if let Ok(addresses) = config
                .lookup_proxy(&target.host, target.port, resolver.map(Arc::as_ref))
                .await
            {
                let usable = addresses.into_iter().filter(|address| {
                    session.routes.peer(address.ip()).is_some()
                        && session.stacks.for_ip(address.ip()).is_some()
                });
                servers.extend(usable.map(|address| Endpoint {
                    address,
                    transport: server.transport.clone(),
                }));
            }
        }
        let servers = &servers;
        let results = lookup_addresses(
            &target.host,
            session.stacks.ipv6.is_some(),
            |request| async move {
                first_response(servers, &request, |server, packet, request| {
                    let session = Arc::clone(session);
                    async move { server.exchange(&session, &packet, &request).await }
                })
                .await
            },
        )
        .await;
        Ok(results
            .into_iter()
            .map(|ip| SocketAddr::new(ip, target.port))
            .collect())
    }
}

impl NameServer {
    fn parse(server: &str) -> io::Result<Option<Self>> {
        let address = server
            .split_once('#')
            .map_or(server, |(address, _)| address);
        let (scheme, input) = address.split_once("://").unwrap_or(("udp", address));
        let transport = match scheme {
            "udp" => Transport::Udp,
            "tcp" => Transport::Tcp,
            "tls" => {
                let upstream = DotServer::parse(server)?;
                return Ok(Some(Self {
                    target: upstream.target(),
                    transport: Transport::Tls(Arc::new(upstream)),
                }));
            }
            "http" | "https" => {
                let upstream = DohServer::parse(server)?;
                return Ok(Some(Self {
                    target: upstream.target()?,
                    transport: Transport::Http(Arc::new(upstream)),
                }));
            }
            "quic" | "dhcp" | "rcode" | "system" => {
                Url::parse(server).map_err(invalid)?;
                return Ok(None);
            }
            _ => return Err(invalid("unsupported WireGuard DNS nameserver scheme")),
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
                .ok_or_else(|| invalid("missing WireGuard DNS nameserver host"))?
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
        }))
    }
}

#[derive(Clone)]
struct Endpoint {
    address: SocketAddr,
    transport: Transport,
}

impl Endpoint {
    async fn exchange(
        self,
        session: &Session,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let address = self.address;
        let stack = session
            .stacks
            .for_ip(address.ip())
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        if matches!(self.transport, Transport::Udp) {
            let local = SocketAddr::new(stack.address, 0);
            let socket = stack.net.udp_bind(local).await?;
            socket.send_to(packet, address).await?;
            let mut buffer = vec![0; MAX_PACKET];
            loop {
                let (len, from) = socket.recv_from(&mut buffer).await?;
                if from == address
                    && let Ok(response) = parse_response(&buffer[..len], request)
                {
                    if !response.metadata.truncation {
                        return Ok(response);
                    }
                    break;
                }
            }
        }
        let stream = stack.net.tcp_connect(address).await?;
        match self.transport {
            Transport::Udp | Transport::Tcp => exchange_frame(stream, packet, request).await,
            Transport::Tls(server) => server.exchange_on(stream, packet, request).await,
            Transport::Http(server) => server.exchange_on(stream, request).await,
        }
    }
}
