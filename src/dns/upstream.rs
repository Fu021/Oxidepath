use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{Arc, OnceLock},
};

use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{DNSClass, RecordType},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::rustls::pki_types::ServerName;

use super::{
    DNS_TIMEOUT, MAX_DNS_PACKET, QueryCache, RawDnsConfig, lookup_addresses, read_frame,
    write_frame,
};
use crate::{outbound::connect_origin, rules::provider::RuleProvider};

mod fallback;
mod http;
mod policy;

use fallback::Fallback;
pub(super) use fallback::RawFallbackFilter;
use http::HttpServer;
use policy::Policy;
pub(super) use policy::RawPolicy;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Tls,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NumericServer {
    address: SocketAddr,
    transport: Transport,
}

#[derive(Clone, PartialEq, Eq)]
enum Server {
    Numeric(NumericServer),
    NamedTls { host: Arc<str>, port: u16 },
    Http(Arc<HttpServer>),
}

impl Server {
    fn parse(value: &str) -> Result<Self, Box<dyn Error>> {
        let (transport, address) = value.split_once("://").unwrap_or(("udp", value));
        let (transport, default_port) = match transport {
            "udp" => (Transport::Udp, 53),
            "tcp" => (Transport::Tcp, 53),
            "tls" => (Transport::Tls, 853),
            "http" | "https" => return Ok(Self::Http(Arc::new(HttpServer::parse(value)?))),
            _ => return Err(format!("unsupported DNS upstream transport {transport:?}").into()),
        };
        let bare = address
            .strip_prefix('[')
            .and_then(|address| address.strip_suffix(']'))
            .unwrap_or(address);
        let numeric = address
            .parse::<SocketAddr>()
            .or_else(|_| bare.parse::<IpAddr>().map(|ip| (ip, default_port).into()));
        if let Ok(address) = numeric {
            return Ok(Self::Numeric(NumericServer { address, transport }));
        }
        if transport != Transport::Tls {
            return Err(format!("DNS upstream requires a numeric address: {value:?}").into());
        }
        let (host, port) = match address.split_once(':') {
            Some((host, port)) => (host, port.parse()?),
            None => (address, default_port),
        };
        if !matches!(ServerName::try_from(host), Ok(ServerName::DnsName(_))) {
            return Err(format!("invalid DNS-over-TLS server name: {host:?}").into());
        }
        Ok(Self::NamedTls {
            host: Arc::from(host),
            port,
        })
    }

    fn check_listen(&self, listen: Option<SocketAddr>, field: &str) -> Result<(), Box<dyn Error>> {
        let address = match self {
            Self::Numeric(server) => Some(server.address),
            Self::Http(server) => server.address(),
            Self::NamedTls { .. } => None,
        };
        if address.is_some() && address == listen {
            return Err(format!("dns.{field} points to dns.listen").into());
        }
        Ok(())
    }

    async fn exchange(
        self,
        bootstrap: &Arc<Bootstrap>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        match self {
            Self::Numeric(server) => server.exchange(packet, request).await,
            Self::Http(server) => server.exchange(Some(bootstrap), request).await,
            Self::NamedTls { host, port } => {
                let addresses = bootstrap.addresses(&host, port).await;
                if addresses.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "DNS-over-TLS server could not be resolved",
                    ));
                }
                let stream = TcpStream::connect(addresses.as_slice()).await?;
                exchange_frame(connect_origin(stream, &host).await?, packet, request).await
            }
        }
    }
}

pub(super) struct Upstreams {
    primary: Vec<Server>,
    proxy: Vec<Server>,
    bootstrap: Arc<Bootstrap>,
    policy: Option<Policy>,
    proxy_policy: Option<Policy>,
    fallback: Option<Fallback>,
}

struct Bootstrap {
    servers: Vec<BootstrapServer>,
    listen: Option<SocketAddr>,
    ipv6: bool,
    cache: OnceLock<QueryCache>,
    cache_size: NonZeroUsize,
}

#[derive(Clone)]
enum BootstrapServer {
    Numeric(NumericServer),
    Http(Arc<HttpServer>),
}

impl BootstrapServer {
    async fn exchange(self, packet: &[u8], request: &Message) -> io::Result<Message> {
        match self {
            Self::Numeric(server) => server.exchange(packet, request).await,
            Self::Http(server) => server.exchange(None, request).await,
        }
    }
}

impl Upstreams {
    pub(super) fn parse(
        config: &mut RawDnsConfig,
        providers: &HashMap<String, RuleProvider>,
        listen: Option<SocketAddr>,
        ipv6: bool,
    ) -> Result<Self, Box<dyn Error>> {
        if config.nameserver.is_empty() {
            return Err(
                "dns.nameserver requires at least one explicit UDP, TCP, TLS, or HTTP(S) server"
                    .into(),
            );
        }
        if config.default_nameserver.is_empty() {
            return Err("dns.default-nameserver requires at least one server".into());
        }
        let servers = parse_servers(&config.nameserver, listen, "nameserver")?;
        let mut bootstrap_servers = Vec::new();
        for server in parse_servers(&config.default_nameserver, listen, "default-nameserver")? {
            let server = match server {
                Server::Numeric(server) => BootstrapServer::Numeric(server),
                Server::Http(server) if server.address().is_some() => BootstrapServer::Http(server),
                _ => return Err("dns.default-nameserver requires numeric addresses".into()),
            };
            bootstrap_servers.push(server);
        }
        let proxy = parse_servers(
            &config.proxy_server_nameserver,
            listen,
            "proxy-server-nameserver",
        )?;
        let proxy_policy = config
            .proxy_server_nameserver_policy
            .take()
            .unwrap_or_default()
            .compile(listen, providers)?;
        if proxy_policy.is_some() && proxy.is_empty() {
            return Err(
                "dns.proxy-server-nameserver-policy requires proxy-server-nameserver".into(),
            );
        }
        Ok(Self {
            primary: servers,
            proxy,
            proxy_policy,
            policy: config
                .nameserver_policy
                .take()
                .unwrap_or_default()
                .compile(listen, providers)?,
            fallback: Fallback::parse(config, listen)?,
            bootstrap: Arc::new(Bootstrap {
                servers: bootstrap_servers,
                listen,
                ipv6,
                cache: OnceLock::new(),
                cache_size: config.cache_max_size,
            }),
        })
    }

    pub(super) fn has_proxy_servers(&self) -> bool {
        !self.proxy.is_empty()
    }

    pub(super) fn clear_cache(&self) {
        if let Some(cache) = self.bootstrap.cache.get() {
            cache.clear();
        }
    }

    pub(super) async fn query_proxy(
        &self,
        request: &Message,
        providers: &HashMap<String, RuleProvider>,
    ) -> Option<Message> {
        if let Some(servers) = self
            .proxy_policy
            .as_ref()
            .and_then(|policy| policy.servers(&request.queries[0].name, providers))
        {
            return self.exchange(servers, request).await;
        }
        self.exchange(&self.proxy, request).await
    }

    pub(super) async fn query(
        &self,
        request: &Message,
        providers: &HashMap<String, RuleProvider>,
    ) -> Option<Message> {
        let question = &request.queries[0];
        if let Some(servers) = self
            .policy
            .as_ref()
            .and_then(|policy| policy.servers(&question.name, providers))
        {
            return self.exchange(servers, request).await;
        }
        if let Some(fallback) = &self.fallback
            && question.query_class == DNSClass::IN
            && matches!(
                question.query_type,
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            if fallback.matches_domain(&question.name) {
                return self.exchange(&fallback.servers, request).await;
            }
            return self.exchange_with_fallback(fallback, request).await;
        }
        self.exchange(&self.primary, request).await
    }

    async fn exchange_with_fallback(
        &self,
        fallback: &Fallback,
        request: &Message,
    ) -> Option<Message> {
        let deadline = Instant::now() + DNS_TIMEOUT;
        let primary = self.exchange(&self.primary, request);
        let backup = self.exchange(&fallback.servers, request);
        tokio::pin!(primary, backup);
        let (primary_response, backup_response) = if fallback.lazy_query {
            (primary.await, None)
        } else {
            tokio::select! {
                biased;
                response = &mut backup => (primary.await, Some(response)),
                response = &mut primary => (response, None),
            }
        };
        if primary_response
            .as_ref()
            .is_some_and(|response| fallback.accepts_primary(response))
        {
            return primary_response;
        }
        match backup_response {
            Some(response) => response,
            None if Instant::now() < deadline => timeout_at(deadline, backup).await.ok().flatten(),
            None => None,
        }
    }

    async fn exchange(&self, servers: &[Server], request: &Message) -> Option<Message> {
        first_response(servers, request, |server, packet, request| {
            let bootstrap = Arc::clone(&self.bootstrap);
            async move { server.exchange(&bootstrap, &packet, &request).await }
        })
        .await
    }
}

pub(super) async fn system_query(request: &Message) -> Option<Message> {
    let config = tokio::fs::read_to_string("/etc/resolv.conf").await.ok()?;
    let servers = config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            let ip = fields.next()?.parse::<IpAddr>().ok()?;
            Some(NumericServer {
                address: SocketAddr::new(ip, 53),
                transport: Transport::Udp,
            })
        })
        .collect::<Vec<_>>();
    first_response(&servers, request, |server, packet, request| async move {
        server.exchange(&packet, &request).await
    })
    .await
}

fn parse_servers(
    values: &[String],
    listen: Option<SocketAddr>,
    field: &str,
) -> Result<Vec<Server>, Box<dyn Error>> {
    let mut servers = Vec::new();
    for value in values {
        let server = Server::parse(value)?;
        server.check_listen(listen, field)?;
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    Ok(servers)
}

impl Bootstrap {
    async fn addresses(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        let cache = self.cache.get_or_init(|| QueryCache::new(self.cache_size));
        lookup_addresses(host, self.ipv6, |request| async move {
            let upstream = first_response(
                &self.servers,
                &request,
                |server, packet, request| async move { server.exchange(&packet, &request).await },
            );
            cache.query(&request, upstream).await
        })
        .await
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .filter(|address| Some(*address) != self.listen)
        .collect()
    }
}

async fn first_response<Endpoint, Exchange>(
    servers: &[Endpoint],
    request: &Message,
    exchange: impl Fn(Endpoint, Arc<[u8]>, Message) -> Exchange,
) -> Option<Message>
where
    Endpoint: Clone,
    Exchange: Future<Output = io::Result<Message>> + Send + 'static,
{
    let mut request = request.clone();
    request.metadata.id = rand::random();
    let packet: Arc<[u8]> = request.to_vec().ok()?.into();
    let mut exchanges = JoinSet::new();
    for server in servers {
        let response = exchange(server.clone(), Arc::clone(&packet), request.clone());
        exchanges.spawn(timeout(DNS_TIMEOUT, response));
    }
    while let Some(result) = exchanges.join_next().await {
        if let Ok(Ok(Ok(response))) = result
            && !matches!(
                response.metadata.response_code,
                ResponseCode::ServFail | ResponseCode::Refused
            )
        {
            return Some(response);
        }
    }
    None
}

impl NumericServer {
    async fn exchange(self, packet: &[u8], request: &Message) -> io::Result<Message> {
        if self.transport == Transport::Udp {
            let local = if self.address.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            };
            let socket = UdpSocket::bind(local).await?;
            socket.connect(self.address).await?;
            socket.send(packet).await?;
            let mut buffer = vec![0; MAX_DNS_PACKET];
            loop {
                let size = socket.recv(&mut buffer).await?;
                if let Ok(response) = parse_response(&buffer[..size], request) {
                    if !response.metadata.truncation {
                        return Ok(response);
                    }
                    break;
                }
            }
        }
        let stream = TcpStream::connect(self.address).await?;
        if self.transport == Transport::Tls {
            let stream = connect_origin(stream, &self.address.ip().to_string()).await?;
            exchange_frame(stream, packet, request).await
        } else {
            exchange_frame(stream, packet, request).await
        }
    }
}

async fn exchange_frame(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    packet: &[u8],
    request: &Message,
) -> io::Result<Message> {
    write_frame(&mut stream, packet).await?;
    stream.flush().await?;
    parse_response(&read_frame(&mut stream).await?, request)
}

fn parse_response(packet: &[u8], request: &Message) -> io::Result<Message> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid upstream DNS response");
    let response = Message::from_vec(packet).map_err(|_| invalid())?;
    if response.metadata.id != request.metadata.id
        || response.metadata.op_code != request.metadata.op_code
        || response.metadata.message_type != MessageType::Response
        || response.queries != request.queries
    {
        return Err(invalid());
    }
    Ok(response)
}
