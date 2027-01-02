use std::{
    error::Error,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, OnceLock, Weak},
};

use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{DNSClass, RecordType},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout, timeout_at},
};

use super::{
    DNS_TIMEOUT, MAX_DNS_PACKET, PROXY_LOOKUPS, QueryCache, RESPONSE_EDNS_SIZE, RawDnsConfig,
    Resolver, deadline_exceeded, hosts::Hosts, ip_not_found, lookup_addresses_with, read_frame,
    write_frame,
};
use crate::{egress, rules::RuleSources, tunnel::Target};

mod dhcp;
mod encrypted;
mod fallback;
mod http;
mod policy;
mod quic;
#[cfg(target_os = "linux")]
mod resolved;
mod route;
mod tls;
mod wrapper;

use fallback::Fallback;
pub(super) use fallback::{RawFallbackFilter, fake_ip_seed};
pub(crate) use http::HttpServer;
use policy::Policy;
pub(super) use policy::RawPolicy;
pub(crate) use quic::QuicServer;
use route::{Dialer, Selector, Udp, datagram::Datagram};
pub(crate) use tls::TlsServer;
pub(crate) use wrapper::UpstreamWrapper;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NumericServer {
    address: SocketAddr,
    transport: Transport,
}

/// URL 中的 IPv6 区域标识。网卡可能在加载配置后才出现，或重连时换了编号。
#[derive(Clone, PartialEq, Eq)]
struct ScopedServer {
    ip: Ipv6Addr,
    zone: Box<str>,
    port: Option<u16>,
    transport: Transport,
}

impl ScopedServer {
    fn parse(address: &str, transport: Transport) -> Result<Self, Box<dyn Error>> {
        // DNS URL 使用 %25 分隔网卡名，resolv.conf 中的 % 则无需转义。
        let url = crate::go_url::Url::parse(&format!("udp://{address}"))
            .ok_or("invalid scoped IPv6 address")?;
        let (ip, zone) = url.hostname().split_once('%').ok_or("missing IPv6 zone")?;
        if zone.is_empty() || zone.contains(['[', ']', '\0']) {
            return Err("invalid IPv6 zone".into());
        }
        // 只有省略端口才使用 53。固定版接受空端口或越界的十进制端口，但查询会失败。
        let port = if url.host.ends_with(']') {
            Some(53)
        } else {
            url.port().parse().ok().filter(|port| *port != 0)
        };
        Ok(Self {
            ip: ip.parse()?,
            zone: zone.into(),
            port,
            transport,
        })
    }

    fn address(&self) -> io::Result<SocketAddr> {
        let port = self.port.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS upstream port")
        })?;
        // 不能把找不到的网卡名截为数字前缀，否则可能把查询发给另一张网卡。
        let index = if self.zone.bytes().all(|byte| byte.is_ascii_digit()) {
            self.zone.parse::<u32>().unwrap_or(0)
        } else {
            #[cfg(unix)]
            {
                let name = std::ffi::CString::new(self.zone.as_ref()).map_err(io::Error::other)?;
                // SAFETY: 名称以 NUL 结尾，调用期间有效。
                unsafe { libc::if_nametoindex(name.as_ptr()) }
            }
            #[cfg(windows)]
            {
                egress::interface_index(&self.zone)?
            }
        };
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown IPv6 zone {}", self.zone),
            ));
        }
        Ok(SocketAddrV6::new(self.ip, port, 0, index).into())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct NamedServer {
    host: String,
    port: u16,
    transport: Transport,
}

#[derive(Clone, PartialEq, Eq)]
enum Endpoint {
    Numeric(NumericServer),
    Scoped(Box<ScopedServer>),
    /// A UDP or TCP upstream named by host, resolved through the bootstrap servers.
    Named(NamedServer),
    Tls(Arc<TlsServer>),
    Http(Arc<HttpServer>),
    Quic(Arc<QuicServer>),
    Rcode(ResponseCode),
    System,
    /// The overlay DNS of the named EasyTier outbound.
    EasyTier(String),
    /// MagicDNS of the named Tailscale outbound.
    Tailscale(String),
    /// DNS servers offered by DHCP on the named interface.
    Dhcp(Arc<dhcp::DhcpServer>),
}

#[derive(PartialEq, Eq)]
struct Server {
    endpoint: Endpoint,
    selector: Selector,
    wrapper: UpstreamWrapper,
    /// mihomo's `dnsClient.Address()`, shown in debug logs.
    address: String,
}

impl Endpoint {
    fn parse(value: &str, prefer_h3: bool) -> Result<Self, Box<dyn Error>> {
        let address_only = value.split_once('#').map_or(value, |(address, _)| address);
        if matches!(address_only, "system" | "system://" | "dhcp://system") {
            return Ok(Self::System);
        }
        // mihomo 把 `dhcp://` 之后的全部文本（含 `#` 片段）作为网卡名。
        if let Some(interface) = value.strip_prefix("dhcp://") {
            url::Url::parse(value)?;
            return Ok(Self::Dhcp(Arc::new(dhcp::DhcpServer::new(interface))));
        }
        let (transport, address) = address_only
            .split_once("://")
            .unwrap_or(("udp", address_only));
        let transport = match transport {
            "udp" => Transport::Udp,
            "tcp" => Transport::Tcp,
            "tls" => return Ok(Self::Tls(Arc::new(TlsServer::parse(value)?))),
            "http" | "https" => {
                return Ok(Self::Http(Arc::new(HttpServer::parse_with(
                    value, prefer_h3,
                )?)));
            }
            "quic" => return Ok(Self::Quic(Arc::new(QuicServer::parse(value)?))),
            "et" | "easytier" => {
                let endpoint = url::Url::parse(address_only)?;
                let name = endpoint.host_str().unwrap_or_default();
                if name.is_empty() {
                    return Err("missing EasyTier proxy name".into());
                }
                return Ok(Self::EasyTier(name.to_owned()));
            }
            "ts" | "tailscale" => {
                let endpoint = url::Url::parse(address_only)?;
                let name = endpoint.host_str().unwrap_or_default();
                if name.is_empty() {
                    return Err("missing Tailscale proxy name".into());
                }
                return Ok(Self::Tailscale(name.to_owned()));
            }
            "rcode" => {
                let endpoint = url::Url::parse(value)?;
                let code = match endpoint.host_str() {
                    Some("success") => ResponseCode::NoError,
                    Some("format_error") => ResponseCode::FormErr,
                    Some("server_failure") => ResponseCode::ServFail,
                    Some("name_error") => ResponseCode::NXDomain,
                    Some("not_implemented") => ResponseCode::NotImp,
                    Some("refused") => ResponseCode::Refused,
                    _ => return Err(format!("invalid DNS response code in {value:?}").into()),
                };
                if endpoint.port().is_some() {
                    return Err(format!("DNS response-code upstream has a port: {value:?}").into());
                }
                return Ok(Self::Rcode(code));
            }
            _ => return Err(UnsupportedScheme(transport.to_owned()).into()),
        };
        if let Some((host, _)) = address.strip_prefix('[').and_then(|s| s.split_once(']'))
            && host.contains('%')
        {
            // 必须先于 SocketAddr 解析，否则 %252 会被错当成网卡 252 而非 2。
            let scoped = ScopedServer::parse(address, transport)?;
            return Ok(Self::Scoped(Box::new(scoped)));
        }
        let bare = address
            .strip_prefix('[')
            .and_then(|address| address.strip_suffix(']'))
            .unwrap_or(address);
        if let Ok(numeric) = address
            .parse::<SocketAddr>()
            .or_else(|_| bare.parse::<IpAddr>().map(|ip| (ip, 53).into()))
        {
            return Ok(Self::Numeric(NumericServer {
                address: numeric,
                transport,
            }));
        }
        // 与 mihomo 相同，主机名上游在查询时经 default-nameserver 解析。
        let endpoint = url::Url::parse(&format!("udp://{address}"))?;
        let host = match endpoint.host() {
            Some(url::Host::Domain(host)) if !host.is_empty() => host.to_owned(),
            _ => return Err(format!("DNS upstream requires a host: {value:?}").into()),
        };
        Ok(Self::Named(NamedServer {
            host,
            port: endpoint.port().unwrap_or(53),
            transport,
        }))
    }

    fn check_listen(&self, listen: Option<SocketAddr>, field: &str) -> Result<(), Box<dyn Error>> {
        let address = match self {
            Self::Numeric(server) => Some(server.address),
            Self::Scoped(server) => server.address().ok(),
            Self::Tls(server) => server.address(),
            Self::Http(server) => server.address(),
            Self::Quic(server) => server.address(),
            Self::Named(_)
            | Self::Rcode(_)
            | Self::System
            | Self::EasyTier(_)
            | Self::Tailscale(_)
            | Self::Dhcp(_) => None,
        };
        if address.is_some() && address == listen {
            return Err(format!("dns.{field} points to dns.listen").into());
        }
        Ok(())
    }
}

impl Server {
    /// Exchanges with this upstream, logging like mihomo's `batchExchange`.
    async fn exchange(
        &self,
        bootstrap: Arc<Bootstrap>,
        resolver: Arc<Resolver>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if matches!(self.endpoint, Endpoint::Rcode(_)) {
            return self
                .exchange_quietly(bootstrap, resolver, packet, request)
                .await;
        }
        crate::logging::log(crate::config::LogLevel::Debug, || {
            format!(
                "[DNS] resolve {} {} from {}",
                super::trace::domain(request),
                super::trace::qtype(request),
                self.go_address()
            )
        });
        let response = self
            .exchange_quietly(bootstrap, resolver, packet, request)
            .await?;
        if !matches!(
            response.metadata.response_code,
            ResponseCode::ServFail | ResponseCode::Refused
        ) {
            crate::logging::log(crate::config::LogLevel::Debug, || {
                format!(
                    "[DNS] {} --> {} from {}",
                    super::trace::domain(request),
                    super::trace::summary(&response),
                    self.go_address()
                )
            });
        }
        Ok(response)
    }

    fn go_address(&self) -> String {
        match &self.endpoint {
            Endpoint::System => {
                let servers = system_servers()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|address| format!("udp://{address}"))
                    .collect::<Vec<_>>();
                format!("system({})", servers.join(","))
            }
            _ => self.address.clone(),
        }
    }

    async fn exchange_quietly(
        &self,
        bootstrap: Arc<Bootstrap>,
        resolver: Arc<Resolver>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if self.wrapper.blocks_request(request) {
            return Ok(UpstreamWrapper::empty_answer(request));
        }
        let modified_request = self.wrapper.apply_ecs(request);
        let modified_packet = match &modified_request {
            Some(msg) => Some(super::payload::encode_query(msg).map_err(io::Error::other)?),
            None => None,
        };
        let req = modified_request.as_ref().unwrap_or(request);
        let pkt = modified_packet.as_deref().unwrap_or(packet);
        let dialer = Dialer {
            selector: &self.selector,
            bootstrap: &bootstrap,
            resolver: &resolver,
        };
        let mut response = match &self.endpoint {
            Endpoint::Numeric(server) => Box::pin(server.exchange(&dialer, pkt, req)).await?,
            Endpoint::Scoped(server) => {
                let numeric = NumericServer {
                    address: server.address()?,
                    transport: server.transport,
                };
                Box::pin(numeric.exchange(&dialer, pkt, req)).await?
            }
            Endpoint::Named(server) => Box::pin(server.exchange(&dialer, pkt, req)).await?,
            Endpoint::Tls(server) => Box::pin(server.exchange(&dialer, pkt, req)).await?,
            Endpoint::Http(server) => Box::pin(server.exchange(&dialer, req)).await?,
            Endpoint::Quic(server) => Box::pin(server.exchange(&dialer, req)).await?,
            Endpoint::Rcode(code) => rcode_response(req, *code),
            Endpoint::EasyTier(name) => {
                Box::pin(crate::outbound::easytier_dns(
                    name,
                    req,
                    &resolver.config,
                    Some(&resolver),
                ))
                .await?
            }
            Endpoint::Tailscale(name) => {
                Box::pin(crate::outbound::tailscale_dns(
                    name,
                    req,
                    &resolver.config,
                    Some(&resolver),
                ))
                .await?
            }
            Endpoint::System => {
                let mut servers = system_servers()?;
                #[cfg(target_os = "linux")]
                resolved::route(&mut servers, req).await?;
                servers.retain(|address| Some(*address) != bootstrap.listen);
                exchange_plainly(servers, req).await?
            }
            Endpoint::Dhcp(server) => {
                let addresses = server.servers().await?;
                // 与 mihomo 相同，以网卡名作为出站名：存在同名出站时走该出站，否则绑定网卡。
                let selector = Selector::Named(server.interface.clone());
                let dialer = Dialer {
                    selector: &selector,
                    bootstrap: &bootstrap,
                    resolver: &resolver,
                };
                let mut exchanges = addresses
                    .into_iter()
                    .map(|address| {
                        NumericServer {
                            address,
                            transport: Transport::Udp,
                        }
                        .exchange(&dialer, pkt, req)
                    })
                    .collect::<FuturesUnordered<_>>();
                let mut last_error = io::Error::from(io::ErrorKind::NotFound);
                loop {
                    match exchanges.next().await {
                        Some(Ok(response))
                            if !matches!(
                                response.metadata.response_code,
                                ResponseCode::ServFail | ResponseCode::Refused
                            ) =>
                        {
                            break response;
                        }
                        Some(Ok(_)) => {}
                        Some(Err(error)) => last_error = error,
                        None => return Err(last_error),
                    }
                }
            }
        };
        self.wrapper.filter_response(&mut response);
        Ok(response)
    }
}

pub(super) struct Upstreams {
    primary: Vec<Arc<Server>>,
    direct: Vec<Arc<Server>>,
    direct_follow_policy: bool,
    proxy: Vec<Arc<Server>>,
    bootstrap: Arc<Bootstrap>,
    policy: Option<Policy>,
    proxy_policy: Option<Policy>,
    fallback: Option<Fallback>,
    /// Fallback servers awaiting their filter, which mihomo parses after the rest of `dns`.
    pending_fallback: Vec<Arc<Server>>,
    /// Logged whenever a resolver is built from this configuration.
    client_logs: Vec<(crate::config::LogLevel, String)>,
}

struct Bootstrap {
    weak: Weak<Bootstrap>,
    resolver: OnceLock<Weak<Resolver>>,
    servers: Arc<[Arc<Server>]>,
    hosts: Arc<Hosts>,
    listen: Option<SocketAddr>,
    ipv6: bool,
    ipv6_timeout: std::time::Duration,
    cache: OnceLock<Arc<QueryCache>>,
    cache_size: NonZeroUsize,
}

impl Upstreams {
    pub(super) fn parse(
        config: &mut RawDnsConfig,
        sources: RuleSources<'_>,
        listen: Option<SocketAddr>,
        ipv6: bool,
        hosts: Arc<Hosts>,
    ) -> Result<Self, Box<dyn Error>> {
        CLIENT_LOGS.with_borrow_mut(Vec::clear);
        // 检查次序与 mihomo `parseDNS` 相同，多处出错时报告同一条。
        if config.nameserver.is_empty() {
            return Err("if DNS configuration is turned on, NameServer cannot be empty".into());
        }
        if config.respect_rules && config.proxy_server_nameserver.is_empty() {
            return Err(
                "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty".into(),
            );
        }
        let (respect_rules, prefer_h3) = (config.respect_rules, config.prefer_h3);
        let servers = parse_servers(
            &config.nameserver,
            listen,
            "nameserver",
            respect_rules,
            prefer_h3,
        )?;
        let fallback_servers = parse_servers(
            &config.fallback,
            listen,
            "fallback",
            respect_rules,
            prefer_h3,
        )?;
        let policy = config
            .nameserver_policy
            .take()
            .unwrap_or_default()
            .compile(
                "dns.nameserver-policy",
                listen,
                sources,
                respect_rules,
                prefer_h3,
            )?;
        let proxy = parse_servers(
            &config.proxy_server_nameserver,
            listen,
            "proxy-server-nameserver",
            false,
            prefer_h3,
        )?;
        let proxy_policy = config
            .proxy_server_nameserver_policy
            .take()
            .unwrap_or_default()
            .compile(
                "dns.proxy-server-nameserver-policy",
                listen,
                sources,
                false,
                prefer_h3,
            )?;
        if proxy_policy.is_some() && proxy.is_empty() {
            return Err("disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set".into());
        }
        let direct = parse_servers(
            &config.direct_nameserver,
            listen,
            "direct-nameserver",
            false,
            prefer_h3,
        )?;
        if config.default_nameserver.is_empty() {
            return Err("default nameserver should have at least one nameserver".into());
        }
        let mut bootstrap_servers = Vec::new();
        for server in parse_servers(
            &config.default_nameserver,
            listen,
            "default-nameserver",
            false,
            prefer_h3,
        )? {
            let valid = match &server.endpoint {
                Endpoint::Numeric(_) | Endpoint::Scoped(_) | Endpoint::System => true,
                Endpoint::Tls(tls) => tls.address().is_some(),
                Endpoint::Http(http) => http.address().is_some(),
                Endpoint::Quic(quic) => quic.address().is_some(),
                Endpoint::Named(_)
                | Endpoint::Rcode(_)
                | Endpoint::EasyTier(_)
                | Endpoint::Tailscale(_)
                | Endpoint::Dhcp(_) => false,
            };
            if !valid {
                return Err("default nameserver should be pure IP".into());
            }
            bootstrap_servers.push(server);
        }
        Ok(Self {
            primary: servers,
            direct,
            direct_follow_policy: config.direct_nameserver_follow_policy,
            proxy,
            proxy_policy,
            policy,
            fallback: None,
            pending_fallback: fallback_servers,
            client_logs: CLIENT_LOGS.with_borrow_mut(std::mem::take),
            bootstrap: Arc::new_cyclic(|weak| Bootstrap {
                weak: weak.clone(),
                resolver: OnceLock::new(),
                servers: bootstrap_servers.into(),
                hosts,
                listen,
                ipv6,
                ipv6_timeout: config.resolved_ipv6_timeout(),
                cache: OnceLock::new(),
                cache_size: config.resolved_cache_max_size(),
            }),
        })
    }

    pub(super) fn parse_fallback(
        &mut self,
        config: &mut RawDnsConfig,
        geodata: &crate::rules::geodata::Geodata,
    ) -> Result<(), Box<dyn Error>> {
        let servers = std::mem::take(&mut self.pending_fallback);
        self.fallback = Fallback::parse(servers, config, geodata)?;
        Ok(())
    }

    pub(super) fn log_clients(&self) {
        for (level, line) in &self.client_logs {
            crate::logging::print(*level, line);
        }
    }

    pub(super) fn bind_resolver(&self, resolver: Weak<Resolver>) {
        let _ = self.bootstrap.resolver.set(resolver);
    }

    pub(super) fn has_proxy_servers(&self) -> bool {
        !self.proxy.is_empty()
    }

    pub(super) fn has_direct_servers(&self) -> bool {
        !self.direct.is_empty()
    }

    pub(super) fn clear_cache(&self) {
        if let Some(cache) = self.bootstrap.cache.get() {
            cache.clear();
        }
    }

    pub(super) async fn query_proxy(
        &self,
        request: &Message,
        resolver: &Arc<Resolver>,
    ) -> io::Result<Message> {
        if let Some(servers) = self.proxy_policy.as_ref().and_then(|policy| {
            policy.servers(&request.queries[0].name, &resolver.config.rule_providers)
        }) {
            return self.exchange(servers, request, resolver).await;
        }
        self.exchange(&self.proxy, request, resolver).await
    }

    pub(super) async fn query_direct(
        &self,
        request: &Message,
        resolver: &Arc<Resolver>,
    ) -> io::Result<Message> {
        let servers = if self.direct_follow_policy {
            self.policy
                .as_ref()
                .and_then(|policy| {
                    policy.servers(&request.queries[0].name, &resolver.config.rule_providers)
                })
                .unwrap_or(&self.direct)
        } else {
            &self.direct
        };
        self.exchange(servers, request, resolver).await
    }

    pub(super) async fn query(
        &self,
        request: &Message,
        resolver: &Arc<Resolver>,
    ) -> io::Result<Message> {
        let question = &request.queries[0];
        if let Some(servers) = self
            .policy
            .as_ref()
            .and_then(|policy| policy.servers(&question.name, &resolver.config.rule_providers))
        {
            return self.exchange(servers, request, resolver).await;
        }
        if let Some(fallback) = &self.fallback
            && question.query_class == DNSClass::IN
            && matches!(
                question.query_type,
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            if fallback.matches_domain(&question.name) {
                return self.exchange(&fallback.servers, request, resolver).await;
            }
            return self
                .exchange_with_fallback(fallback, request, resolver)
                .await;
        }
        self.exchange(&self.primary, request, resolver).await
    }

    async fn exchange_with_fallback(
        &self,
        fallback: &Fallback,
        request: &Message,
        resolver: &Arc<Resolver>,
    ) -> io::Result<Message> {
        let deadline = Instant::now() + DNS_TIMEOUT;
        let primary = self.exchange(&self.primary, request, resolver);
        let backup = self.exchange(&fallback.servers, request, resolver);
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
            .is_ok_and(|response| fallback.accepts_primary(response))
        {
            return primary_response;
        }
        match backup_response {
            Some(response) => response,
            None => timeout_at(deadline, backup)
                .await
                .unwrap_or_else(|_| Err(deadline_exceeded())),
        }
    }

    async fn exchange(
        &self,
        servers: &[Arc<Server>],
        request: &Message,
        resolver: &Arc<Resolver>,
    ) -> io::Result<Message> {
        for server in servers {
            if let Endpoint::Rcode(code) = server.endpoint {
                if server.wrapper.blocks_request(request) {
                    return Ok(UpstreamWrapper::empty_answer(request));
                }
                return Ok(rcode_response(request, code));
            }
        }
        first_response(servers, request, |server, packet, request| {
            let bootstrap = Arc::clone(&self.bootstrap);
            let resolver = Arc::clone(resolver);
            let chain = PROXY_LOOKUPS.try_with(Clone::clone).unwrap_or_default();
            PROXY_LOOKUPS.scope(chain, async move {
                server
                    .exchange(bootstrap, resolver, &packet, &request)
                    .await
            })
        })
        .await
    }
}

/// Queries the system servers, or mihomo's default ones when none are configured.
pub(super) async fn system_query(request: &Message) -> io::Result<Message> {
    let mut servers = system_servers().unwrap_or_default();
    #[cfg(target_os = "linux")]
    resolved::route(&mut servers, request).await?;
    if servers.is_empty() {
        // The system does have servers, only behind the TUN. Asking public ones instead would
        // silently break names that only the servers of the local network know.
        if cfg!(target_os = "macos") && !EXCLUDED_SERVERS.read().unwrap().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no system DNS server besides the TUN",
            ));
        }
        servers.extend(
            [[114, 114, 114, 114], [8, 8, 8, 8]].map(|address| SocketAddr::from((address, 53))),
        );
    }
    exchange_plainly(servers, request).await
}

async fn exchange_plainly(servers: Vec<SocketAddr>, request: &Message) -> io::Result<Message> {
    let servers = servers
        .into_iter()
        .map(|address| NumericServer {
            address,
            transport: Transport::Udp,
        })
        .collect::<Vec<_>>();
    first_response(&servers, request, |server, packet, request| async move {
        server.exchange_direct(&packet, &request).await
    })
    .await
}

/// Servers behind active TUNs, which would only ask this program again. Keep one entry per
/// registration so that stopping a named TUN cannot undo another TUN's exclusion.
static EXCLUDED_SERVERS: std::sync::RwLock<Vec<IpAddr>> = std::sync::RwLock::new(Vec::new());

#[must_use]
pub(crate) struct ExcludedSystemServers(Vec<IpAddr>);

pub(crate) fn exclude_system_servers(servers: Vec<IpAddr>) -> ExcludedSystemServers {
    EXCLUDED_SERVERS
        .write()
        .unwrap()
        .extend_from_slice(&servers);
    ExcludedSystemServers(servers)
}

impl Drop for ExcludedSystemServers {
    fn drop(&mut self) {
        let mut excluded = EXCLUDED_SERVERS.write().unwrap();
        for server in &self.0 {
            if let Some(index) = excluded.iter().position(|address| address == server) {
                excluded.swap_remove(index);
            }
        }
        #[cfg(target_os = "linux")]
        if excluded.is_empty() {
            resolved::clear();
        }
    }
}

fn system_servers() -> io::Result<Vec<SocketAddr>> {
    let servers = configured_servers().map(without_excluded);
    #[cfg(target_os = "macos")]
    if !servers.as_ref().is_ok_and(|servers| !servers.is_empty()) {
        let primary = primary_servers();
        if !primary.is_empty() {
            return Ok(primary);
        }
    }
    servers
}

fn without_excluded(mut servers: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let excluded = EXCLUDED_SERVERS.read().unwrap();
    servers.retain(|server| !excluded.contains(&server.ip()));
    servers
}

/// The servers of the primary network service. While a TUN provides the resolver, the system
/// may write only that one to `/etc/resolv.conf`.
#[cfg(target_os = "macos")]
fn primary_servers() -> Vec<SocketAddr> {
    use system_configuration::{
        core_foundation::{
            array::CFArray,
            base::{CFType, TCFType},
            dictionary::CFDictionary,
            propertylist::CFPropertyList,
            string::CFString,
        },
        dynamic_store::SCDynamicStoreBuilder,
    };
    let Some(store) = SCDynamicStoreBuilder::<()>::new("oxidepath").build() else {
        return Vec::new();
    };
    let value = |key: String, name: &str| {
        let settings = store
            .get(key.as_str())
            .and_then(CFPropertyList::downcast_into::<CFDictionary>)?;
        let name = CFString::new(name);
        let value = settings.find(name.as_CFTypeRef())?;
        // SAFETY: property lists only hold Core Foundation objects, and the wrapper takes its
        // own reference.
        Some(unsafe { CFType::wrap_under_get_rule(*value) })
    };
    for family in ["IPv4", "IPv6"] {
        let Some(service) = value(format!("State:/Network/Global/{family}"), "PrimaryService")
            .and_then(|service| service.downcast::<CFString>())
        else {
            continue;
        };
        // Servers entered by hand take the place of those from the network.
        for origin in ["Setup", "State"] {
            let key = format!("{origin}:/Network/Service/{service}/DNS");
            let Some(list) =
                value(key, "ServerAddresses").and_then(|list| list.downcast::<CFArray>())
            else {
                continue;
            };
            let servers = list
                .iter()
                .filter_map(|server| {
                    // SAFETY: as above.
                    let server = unsafe { CFType::wrap_under_get_rule(*server) };
                    parse_zoned(&server.downcast::<CFString>()?.to_string())
                })
                .collect();
            let servers = without_excluded(servers);
            if !servers.is_empty() {
                return servers;
            }
        }
    }
    Vec::new()
}

/// The servers of all connected adapters that lead somewhere.
#[cfg(windows)]
fn configured_servers() -> io::Result<Vec<SocketAddr>> {
    use windows_sys::Win32::NetworkManagement::{
        IpHelper::{
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
            GAA_FLAG_SKIP_UNICAST,
        },
        Ndis::IfOperStatusUp,
    };
    let mut servers = Vec::new();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_UNICAST;
    crate::egress::adapters(flags, |adapter| {
        if adapter.OperStatus != IfOperStatusUp || adapter.FirstGatewayAddress.is_null() {
            return;
        }
        let mut current = adapter.FirstDnsServerAddress;
        // SAFETY: the addresses are linked inside the adapter list. A socket address has the
        // size that its family requires.
        while let Some(entry) = unsafe { current.as_ref() } {
            current = entry.Next;
            let Some(address) =
                (unsafe { crate::egress::socket_address(entry.Address.lpSockaddr.cast()) })
            else {
                continue;
            };
            // Windows fills in site-local servers that do not exist.
            let placeholder =
                matches!(address, IpAddr::V6(address) if address.segments()[0] & 0xffc0 == 0xfec0);
            let server = match address {
                IpAddr::V6(address) if address.is_unicast_link_local() => {
                    std::net::SocketAddrV6::new(address, 53, 0, adapter.Ipv6IfIndex).into()
                }
                address => SocketAddr::new(address, 53),
            };
            if !placeholder && !servers.contains(&server) {
                servers.push(server);
            }
        }
    })?;
    Ok(servers)
}

#[cfg(not(windows))]
fn configured_servers() -> io::Result<Vec<SocketAddr>> {
    read_servers("/etc/resolv.conf")
}

#[cfg(not(windows))]
fn read_servers(path: &str) -> io::Result<Vec<SocketAddr>> {
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            parse_zoned(fields.next()?)
        })
        .collect())
}

/// Link-local servers carry their interface, as in `fe80::1%eth0`.
#[cfg(not(windows))]
fn parse_zoned(address: &str) -> Option<SocketAddr> {
    use std::net::ToSocketAddrs;

    let Some((ip, _)) = address.split_once('%') else {
        return Some(SocketAddr::new(address.parse().ok()?, 53));
    };
    let ip = ip.parse::<Ipv6Addr>().ok()?;
    // The host part is numeric, so the C library only looks up the interface. Without that
    // interface the server stays listed and fails to connect, as in mihomo.
    let resolved = (address, 53).to_socket_addrs().ok();
    Some(
        resolved
            .and_then(|mut addresses| addresses.next())
            .unwrap_or(SocketAddr::new(ip.into(), 53)),
    )
}

#[derive(Debug)]
struct UnsupportedScheme(String);

impl std::fmt::Display for UnsupportedScheme {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "unsupport scheme: {}", self.0)
    }
}

impl Error for UnsupportedScheme {}

thread_local! {
    /// Lines mihomo logs while building upstream clients, collected during parsing.
    static CLIENT_LOGS: std::cell::RefCell<Vec<(crate::config::LogLevel, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn parse_servers(
    values: &[String],
    listen: Option<SocketAddr>,
    field: &str,
    respect_rules: bool,
    prefer_h3: bool,
) -> Result<Vec<Arc<Server>>, Box<dyn Error>> {
    let mut servers = Vec::new();
    for (index, value) in values.iter().enumerate() {
        let fragment = value.split_once('#').map_or("", |(_, fragment)| fragment);
        let selector = Selector::parse(fragment, respect_rules)?;
        let wrapper = UpstreamWrapper::parse(fragment)?;
        // mihomo 给每一项的解析错误加上序号。
        let endpoint = Endpoint::parse(value, prefer_h3).map_err(|error| {
            if error.is::<UnsupportedScheme>() {
                format!("DNS NameServer[{index}] {error}")
            } else {
                format!("DNS NameServer[{index}] format error: {error}")
            }
        })?;
        endpoint.check_listen(listen, field)?;
        let address = fallback::go_client_address(value);
        if let Some(line) = wrapper.ecs_log(&address) {
            CLIENT_LOGS.with_borrow_mut(|logs| logs.push(line));
        }
        let server = Arc::new(Server {
            endpoint,
            selector,
            wrapper,
            address,
        });
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    Ok(servers)
}

impl Bootstrap {
    fn addresses<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let usable = |addresses: Vec<IpAddr>| {
                let addresses = addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .filter(|address| Some(*address) != self.listen)
                    .collect::<Vec<_>>();
                if addresses.is_empty() {
                    Err(ip_not_found())
                } else {
                    Ok(addresses)
                }
            };
            if let Some(addresses) = self.hosts.addresses(host) {
                return usable(addresses);
            }
            let bootstrap = self.weak.upgrade().ok_or_else(ip_not_found)?;
            let resolver = self
                .resolver
                .get()
                .and_then(Weak::upgrade)
                .ok_or_else(ip_not_found)?;
            let cache = Arc::clone(
                self.cache
                    .get_or_init(|| Arc::new(QueryCache::new(self.cache_size))),
            );
            let servers = Arc::clone(&self.servers);
            let chain = PROXY_LOOKUPS.try_with(Clone::clone).unwrap_or_default();
            let addresses =
                lookup_addresses_with(host, self.ipv6, self.ipv6_timeout, move |request| {
                    let cache = Arc::clone(&cache);
                    let servers = Arc::clone(&servers);
                    let bootstrap = Arc::clone(&bootstrap);
                    let resolver = Arc::clone(&resolver);
                    let chain = chain.clone();
                    async move {
                        cache
                            .query(&request, move |request| {
                                let servers = Arc::clone(&servers);
                                let bootstrap = Arc::clone(&bootstrap);
                                let resolver = Arc::clone(&resolver);
                                let chain = chain.clone();
                                async move {
                                    first_response(&servers, &request, |server, packet, request| {
                                        let bootstrap = Arc::clone(&bootstrap);
                                        let resolver = Arc::clone(&resolver);
                                        let chain = chain.clone();
                                        PROXY_LOOKUPS.scope(chain, async move {
                                            server
                                                .exchange(bootstrap, resolver, &packet, &request)
                                                .await
                                        })
                                    })
                                    .await
                                }
                            })
                            .await
                    }
                })
                .await?;
            usable(addresses)
        })
    }
}

/// Returns the first usable answer. When every upstream fails, the error names the first
/// failure like mihomo's `batchExchange`; it is a timeout if any upstream ran out of time.
pub(crate) async fn first_response<Endpoint, Exchange>(
    servers: &[Endpoint],
    request: &Message,
    exchange: impl Fn(Endpoint, Arc<[u8]>, Message) -> Exchange,
) -> io::Result<Message>
where
    Endpoint: Clone,
    Exchange: Future<Output = io::Result<Message>> + Send,
{
    let mut request = request.clone();
    request.metadata.id = rand::random();
    let packet: Arc<[u8]> = super::payload::encode_query(&request)
        .map_err(io::Error::other)?
        .into();
    // 在同一任务中推进，首次轮询时发出查询。
    // 最后一个上游直接接收原查询，单上游无需再复制问题和 EDNS 数据。
    let requests = std::iter::repeat_n((packet, request), servers.len());
    let mut exchanges = servers
        .iter()
        .zip(requests)
        .map(|(server, (packet, request))| {
            let response = exchange(server.clone(), packet, request);
            timeout(DNS_TIMEOUT, response)
        })
        .collect::<FuturesUnordered<_>>();
    let mut first = None;
    let mut timed_out = false;
    while let Some(result) = exchanges.next().await {
        let error = match result {
            Ok(Ok(mut response)) => match response.metadata.response_code {
                ResponseCode::ServFail => io::Error::other("server failure: SERVFAIL"),
                ResponseCode::Refused => io::Error::other("server failure: REFUSED"),
                _ => {
                    response.signature = None;
                    // 本机的应答可能在首次轮询时就已到达，其余服务器的查询仍要发出。
                    while let Some(Some(_)) = exchanges.next().now_or_never() {}
                    return Ok(response);
                }
            },
            Ok(Err(error)) => error,
            Err(_) => deadline_exceeded(),
        };
        timed_out |= error.kind() == io::ErrorKind::TimedOut;
        first.get_or_insert(error);
    }
    let kind = if timed_out {
        io::ErrorKind::TimedOut
    } else {
        io::ErrorKind::Other
    };
    let message = match first {
        Some(error) => format!("all DNS requests failed, first error: {error}"),
        None => "all DNS requests failed".to_owned(),
    };
    Err(io::Error::new(kind, message))
}

fn rcode_response(request: &Message, code: ResponseCode) -> Message {
    let mut response = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    response.queries.clone_from(&request.queries);
    response.edns.clone_from(&request.edns);
    if code == ResponseCode::ServFail
        && let Some(edns) = response.edns.as_mut()
    {
        edns.set_max_payload(RESPONSE_EDNS_SIZE);
    }
    response
}

impl NamedServer {
    async fn exchange(
        &self,
        dialer: &Dialer<'_>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let target = Target {
            host: self.host.clone(),
            port: self.port,
        };
        if self.transport == Transport::Udp {
            // mihomo 的 UDP 上游先经 default-nameserver 解析出一个地址。
            let address = *dialer
                .bootstrap
                .addresses(&self.host, self.port)
                .await?
                .first()
                .ok_or_else(ip_not_found)?;
            let server = NumericServer {
                address,
                transport: Transport::Udp,
            };
            let response = match dialer.udp(&target, address).await? {
                Udp::Direct(interface) => server.exchange_udp(interface, packet, request).await?,
                Udp::Proxy(entry) => {
                    Box::pin(Datagram::open(dialer, &entry, address))
                        .await?
                        .exchange(packet, request)
                        .await?
                }
            };
            if !response.metadata.truncation {
                return Ok(response);
            }
            super::trace::log_truncated(&self.host, self.port, request);
        }
        exchange_frame(dialer.tcp(&target).await?, packet, request).await
    }
}

impl NumericServer {
    async fn exchange(
        self,
        dialer: &Dialer<'_>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let target = Target {
            host: self.address.ip().to_string(),
            port: self.address.port(),
        };
        if self.transport == Transport::Udp {
            let response = match dialer.udp(&target, self.address).await? {
                Udp::Direct(interface) => self.exchange_udp(interface, packet, request).await?,
                Udp::Proxy(entry) => {
                    Box::pin(Datagram::open(dialer, &entry, self.address))
                        .await?
                        .exchange(packet, request)
                        .await?
                }
            };
            if !response.metadata.truncation {
                return Ok(response);
            }
            super::trace::log_truncated(&target.host, target.port, request);
        }
        exchange_frame(
            dialer.tcp_to(&target, Some(self.address)).await?,
            packet,
            request,
        )
        .await
    }

    async fn exchange_direct(self, packet: &[u8], request: &Message) -> io::Result<Message> {
        if self.transport == Transport::Udp {
            let response = self.exchange_udp(None, packet, request).await?;
            if !response.metadata.truncation {
                return Ok(response);
            }
            super::trace::log_truncated(
                &self.address.ip().to_string(),
                self.address.port(),
                request,
            );
        }
        exchange_frame(
            route::connect(&[self.address], None).await?,
            packet,
            request,
        )
        .await
    }

    async fn exchange_udp(
        self,
        interface: Option<&str>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let socket = egress::udp(self.address, interface).await?;
        socket.connect(self.address).await?;
        // 新套接字要经过一次事件循环才会被 tokio 视为可写。直接发送，使首次轮询就发出查询。
        match socket2::SockRef::from(&socket).send(packet) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => socket.send(packet).await?,
            result => result?,
        };
        let mut buffer = vec![0; MAX_DNS_PACKET];
        loop {
            let size = match socket.recv(&mut buffer).await {
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "read udp {}->{}: read: connection refused",
                            socket.local_addr()?,
                            self.address
                        ),
                    ));
                }
                Err(error) => return Err(error),
            };
            if let Some(response) = parse_datagram(&buffer[..size], request)? {
                return Ok(response);
            }
        }
    }
}

/// Sends one datagram to `address` through `entry` and returns the first
/// reply from that address.
pub(crate) async fn proxy_datagram_exchange(
    config: &Arc<crate::config::Config>,
    resolver: Option<&Arc<Resolver>>,
    entry: &crate::outbound::Entry,
    address: SocketAddr,
    packet: &[u8],
) -> io::Result<Vec<u8>> {
    let mut datagram = Box::pin(Datagram::open_with(config, resolver, entry, address)).await?;
    datagram.send(packet).await?;
    datagram.receive().await
}

pub(crate) async fn exchange_frame(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    packet: &[u8],
    request: &Message,
) -> io::Result<Message> {
    write_frame(&mut stream, packet).await?;
    stream.flush().await?;
    let packet = read_frame(&mut stream, MAX_DNS_PACKET)
        .await
        .map_err(|error| {
            // Go 读到流结尾时的文案。
            if error.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(error.kind(), "EOF")
            } else {
                error
            }
        })?;
    parse_response(&packet, request)
}

fn decode(packet: &[u8]) -> io::Result<Message> {
    if packet.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns: short read",
        ));
    }
    super::legacy::decode(packet)
}

/// Like the miekg/dns client used by mihomo, only the message ID ties a reply to its query.
pub(crate) fn parse_response(packet: &[u8], request: &Message) -> io::Result<Message> {
    parse_datagram(packet, request)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "dns: id mismatch"))
}

/// A datagram with another ID may answer an earlier query and is skipped, while an
/// undecodable one fails the exchange.
pub(crate) fn parse_datagram(packet: &[u8], request: &Message) -> io::Result<Option<Message>> {
    let response = decode(packet)?;
    Ok((response.metadata.id == request.metadata.id).then_some(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scoped(value: &str) -> Box<ScopedServer> {
        let Endpoint::Scoped(server) = Endpoint::parse(value, false).unwrap() else {
            panic!("expected a scoped DNS address: {value}");
        };
        server
    }

    #[test]
    fn scoped_nameservers_decode_the_url_delimiter_once() {
        let server = scoped("tcp://[fe80::53%252]:1053#RULES");
        assert!(server.transport == Transport::Tcp);
        assert_eq!(
            server.address().unwrap(),
            "[fe80::53%2]:1053".parse::<SocketAddr>().unwrap()
        );
        let named = scoped("[fe80::53%25w%61n0]");
        assert!(named.transport == Transport::Udp);
        assert_eq!(named.zone.as_ref(), "wan0");
        assert_eq!(named.port, Some(53));
        assert_eq!(scoped("udp://[fe80::53%25252]").zone.as_ref(), "252");
    }

    #[test]
    fn invalid_scopes_and_ports_never_fall_back_to_another_endpoint() {
        for address in [
            "[fe80::53%2]:53",
            "[fe80::53%wan0]:53",
            "[fe80::53%25]",
            "[fe80::53%25wan0%00]",
            "[fe80::53%25wan0%2F]",
            "[fe80::53%252]:+53",
            "[fe80::53%252]:53:54",
        ] {
            assert!(Endpoint::parse(address, false).is_err(), "{address}");
        }
        for address in [
            "[fe80::53%250]",
            "[fe80::53%254294967296]",
            "[fe80::53%252]:",
            "[fe80::53%252]:0",
            "[fe80::53%252]:65536",
        ] {
            assert!(scoped(address).address().is_err(), "{address}");
        }
    }

    #[test]
    fn system_dns_exclusions_end_with_the_last_tun_using_each_address() {
        let ipv4: SocketAddr = "203.0.113.241:53".parse().unwrap();
        let ipv6: SocketAddr = "[2001:db8::241]:53".parse().unwrap();
        let remaining = || without_excluded(vec![ipv4, ipv6]);
        let first = exclude_system_servers(vec![ipv4.ip(), ipv6.ip()]);
        let second = exclude_system_servers(vec![ipv6.ip()]);
        assert!(remaining().is_empty());
        drop(first);
        assert_eq!(remaining(), [ipv4]);
        drop(second);
        assert_eq!(remaining(), [ipv4, ipv6]);
    }
}
