use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME, svcb::SvcParamValue},
    },
};
use ipnet::IpNet;
use lru::LruCache;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

pub(crate) mod domain;
pub(crate) mod hosts;
mod upstream;

use crate::{config::Config, rules::provider::RuleProvider};
use hosts::{DomainSet, HostValue, Hosts};
use upstream::{RawFallbackFilter, RawPolicy, Upstreams};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DNS_PACKET: usize = u16::MAX as usize;
const RESPONSE_EDNS_SIZE: u16 = 1232;
const HOSTS_TTL: u32 = 10;
const MAX_CONCURRENT: usize = 128;

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EnhancedMode {
    Normal,
    #[default]
    RedirHost,
    FakeIp,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FilterMode {
    #[default]
    Blacklist,
    Whitelist,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RawDnsConfig {
    enable: bool,
    listen: String,
    ipv6: bool,
    use_hosts: bool,
    use_system_hosts: bool,
    enhanced_mode: EnhancedMode,
    nameserver: Vec<String>,
    proxy_server_nameserver: Vec<String>,
    default_nameserver: Vec<String>,
    nameserver_policy: Option<RawPolicy>,
    proxy_server_nameserver_policy: Option<RawPolicy>,
    fallback: Vec<String>,
    fallback_filter: RawFallbackFilter,
    fallback_lazy_query: bool,
    cache_max_size: NonZeroUsize,
    fake_ip_range: String,
    fake_ip_range6: String,
    fake_ip_filter: Vec<String>,
    fake_ip_filter_mode: FilterMode,
    fake_ip_ttl: i32,
}

impl Default for RawDnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            ipv6: false,
            use_hosts: true,
            use_system_hosts: false,
            enhanced_mode: EnhancedMode::default(),
            nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            default_nameserver: ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            nameserver_policy: None,
            proxy_server_nameserver_policy: None,
            fallback: Vec::new(),
            fallback_filter: RawFallbackFilter::default(),
            fallback_lazy_query: false,
            cache_max_size: NonZeroUsize::new(4096).unwrap(),
            fake_ip_range: "198.18.0.1/16".to_owned(),
            fake_ip_range6: String::new(),
            fake_ip_filter: [
                "dns.msftnsci.com",
                "www.msftnsci.com",
                "www.msftconnecttest.com",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            fake_ip_filter_mode: FilterMode::default(),
            fake_ip_ttl: 1,
        }
    }
}

pub struct DnsConfig {
    pub listen: Option<SocketAddr>,
    ipv6: bool,
    use_hosts: bool,
    upstreams: Upstreams,
    cache_max_size: NonZeroUsize,
    map_hosts: bool,
    fake_ip: Option<FakeIpConfig>,
}

struct FakeIpConfig {
    ipv4: Option<IpNet>,
    ipv6: Option<IpNet>,
    filter: DomainSet,
    filter_mode: FilterMode,
    ttl: u32,
}

impl RawDnsConfig {
    pub fn parse(
        mut self,
        ipv6: bool,
        providers: &HashMap<String, RuleProvider>,
    ) -> Result<Option<DnsConfig>, Box<dyn Error>> {
        if !self.enable {
            return Ok(None);
        }
        if self.use_system_hosts {
            return Err("dns.use-system-hosts: true is unavailable in this alpha".into());
        }
        let listen = if self.listen.is_empty() {
            None
        } else {
            let address = self.listen.parse::<SocketAddr>()?;
            if !address.ip().is_loopback() {
                return Err("dns.listen must be a loopback address in this alpha".into());
            }
            (address.port() != 0).then_some(address)
        };
        let upstreams = Upstreams::parse(&mut self, providers, listen, ipv6)?;
        let fake_ip = if matches!(self.enhanced_mode, EnhancedMode::FakeIp) {
            let ipv4 = parse_fake_range(&self.fake_ip_range, true)?;
            let ipv6 = parse_fake_range(&self.fake_ip_range6, false)?;
            if ipv4.is_none() && ipv6.is_none() {
                return Err("fake-ip mode requires at least one address range".into());
            }
            Some(FakeIpConfig {
                ipv4,
                ipv6,
                filter: DomainSet::parse(self.fake_ip_filter)?,
                filter_mode: self.fake_ip_filter_mode,
                ttl: self.fake_ip_ttl.max(1) as u32,
            })
        } else {
            None
        };
        Ok(Some(DnsConfig {
            listen,
            ipv6: self.ipv6 && ipv6,
            use_hosts: self.use_hosts,
            upstreams,
            cache_max_size: self.cache_max_size,
            map_hosts: !matches!(self.enhanced_mode, EnhancedMode::Normal),
            fake_ip,
        }))
    }
}

fn parse_fake_range(value: &str, ipv4: bool) -> Result<Option<IpNet>, Box<dyn Error>> {
    if value.is_empty() {
        return Ok(None);
    }
    let network: IpNet = value.parse()?;
    if matches!(network, IpNet::V4(_)) != ipv4 {
        return Err("fake-ip range has the wrong address family".into());
    }
    let bits = if ipv4 { 32 } else { 128 };
    if network.prefix_len() > bits - 3 {
        return Err("fake-ip range has no usable addresses".into());
    }
    Ok(Some(network.trunc()))
}

#[derive(Clone)]
struct FakePool {
    network: IpNet,
    first: u128,
    last: u128,
    next: u128,
    hosts: LruCache<String, IpAddr>,
    reverse: HashMap<IpAddr, String>,
}

impl FakePool {
    fn new(network: IpNet) -> Self {
        let first = ip_number(network.network()) + 4;
        let last = match network {
            IpNet::V4(network) => u128::from(u32::from(network.broadcast())),
            IpNet::V6(network) => u128::from(network.broadcast()),
        };
        Self {
            network,
            first,
            last,
            next: first,
            hosts: LruCache::new(NonZeroUsize::new(1000).unwrap()),
            reverse: HashMap::new(),
        }
    }

    fn address(&mut self, name: &str) -> IpAddr {
        let name = name.to_ascii_lowercase();
        if let Some(ip) = self.hosts.get(&name) {
            return *ip;
        }
        let ip = match self.network {
            IpNet::V4(_) => IpAddr::V4(Ipv4Addr::from(self.next as u32)),
            IpNet::V6(_) => IpAddr::V6(Ipv6Addr::from(self.next)),
        };
        self.next = if self.next == self.last - 1 {
            self.first
        } else {
            self.next + 1
        };
        if let Some(previous) = self.reverse.remove(&ip) {
            self.hosts.pop(&previous);
        }
        if let Some((_, old_ip)) = self.hosts.push(name.clone(), ip) {
            self.reverse.remove(&old_ip);
        }
        self.reverse.insert(ip, name);
        ip
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.network.contains(&ip)
            && ip_number(ip) != ip_number(self.network.network()) + 1
            && ip_number(ip) != self.last
    }
}

fn ip_number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    question: Query,
    checking_disabled: bool,
    dnssec_ok: bool,
}

struct QueryCache(Mutex<LruCache<CacheKey, Cached>>);

impl QueryCache {
    fn new(capacity: NonZeroUsize) -> Self {
        Self(Mutex::new(LruCache::new(capacity)))
    }

    async fn query(
        &self,
        request: &Message,
        exchange: impl Future<Output = Option<Message>>,
    ) -> Option<Message> {
        let key = CacheKey {
            question: request.queries[0].clone(),
            checking_disabled: request.metadata.checking_disabled,
            dnssec_ok: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
        };
        let cacheable = request
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().as_ref().is_empty())
            && !(key.question.query_type == RecordType::TXT
                && key.question.name.to_ascii().starts_with("_acme-challenge."));
        if cacheable
            && let Some(cached) = self.0.lock().unwrap().get(&key).and_then(Cached::response)
        {
            return Some(cached);
        }

        let mut response = exchange.await?;
        response.edns = None;
        response.signature = None;
        if cacheable
            && !response.metadata.truncation
            && let Some(ttl) = response.all_sections().map(|record| record.ttl).min()
            && ttl > 0
        {
            self.0.lock().unwrap().put(
                key,
                Cached {
                    response: response.clone(),
                    stored: Instant::now(),
                    lifetime: Duration::from_secs(u64::from(ttl)),
                },
            );
        }
        Some(response)
    }
}

struct Cached {
    response: Message,
    stored: Instant,
    lifetime: Duration,
}

impl Cached {
    fn response(&self) -> Option<Message> {
        let elapsed = self.stored.elapsed();
        if elapsed >= self.lifetime {
            return None;
        }
        let elapsed = (self.lifetime.as_secs() - (self.lifetime - elapsed).as_secs()) as u32;
        let mut response = self.response.clone();
        for record in response
            .answers
            .iter_mut()
            .chain(&mut response.authorities)
            .chain(&mut response.additionals)
        {
            record.ttl = record.ttl.saturating_sub(elapsed).max(1);
        }
        Some(response)
    }
}

pub struct Resolver {
    cache: QueryCache,
    proxy_cache: Option<QueryCache>,
    mapping: Option<Mutex<LruCache<IpAddr, HostMapping>>>,
    fake_ipv4: Option<Mutex<FakePool>>,
    fake_ipv6: Option<Mutex<FakePool>>,
}

#[derive(Clone)]
struct HostMapping {
    name: String,
    expires: Instant,
}

pub enum MappedHost {
    Real(String),
    Fake(String),
}

impl Resolver {
    pub fn new(config: &DnsConfig) -> Self {
        Self {
            cache: QueryCache::new(config.cache_max_size),
            proxy_cache: config
                .upstreams
                .has_proxy_servers()
                .then(|| QueryCache::new(config.cache_max_size)),
            mapping: config
                .map_hosts
                .then(|| Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap()))),
            fake_ipv4: config
                .fake_ip
                .as_ref()
                .and_then(|fake| fake.ipv4)
                .map(FakePool::new)
                .map(Mutex::new),
            fake_ipv6: config
                .fake_ip
                .as_ref()
                .and_then(|fake| fake.ipv6)
                .filter(|_| config.ipv6)
                .map(FakePool::new)
                .map(Mutex::new),
        }
    }

    pub fn inherit(&self, previous: &Resolver) {
        if let (Some(current), Some(previous)) = (&self.mapping, &previous.mapping) {
            *current.lock().unwrap() = previous.lock().unwrap().clone();
        }
        for (current, previous) in [
            (&self.fake_ipv4, &previous.fake_ipv4),
            (&self.fake_ipv6, &previous.fake_ipv6),
        ] {
            if let (Some(current), Some(previous)) = (current, previous) {
                let mut current = current.lock().unwrap();
                let previous = previous.lock().unwrap();
                if current.network == previous.network {
                    *current = previous.clone();
                }
            }
        }
    }

    pub fn recover_host(&self, ip: IpAddr) -> io::Result<Option<MappedHost>> {
        let pool = if ip.is_ipv4() {
            self.fake_ipv4.as_ref()
        } else {
            self.fake_ipv6.as_ref()
        };
        if let Some(pool) = pool {
            let mut pool = pool.lock().unwrap();
            if pool.contains(ip) {
                let name = pool.reverse.get(&ip).cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "fake DNS record is missing")
                })?;
                pool.hosts.get(&name);
                return Ok(Some(MappedHost::Fake(name)));
            }
        }
        let Some(mapping) = &self.mapping else {
            return Ok(None);
        };
        let mut mapping = mapping.lock().unwrap();
        if let Some(record) = mapping.get(&ip)
            && Instant::now() < record.expires
        {
            return Ok(Some(MappedHost::Real(record.name.clone())));
        }
        mapping.pop(&ip);
        Ok(None)
    }

    fn remember(&self, name: &str, records: &[Record], static_hosts: bool) {
        let Some(mapping) = &self.mapping else {
            return;
        };
        let mut mapping = mapping.lock().unwrap();
        for record in records {
            let Some(ip) = record_ip(record) else {
                continue;
            };
            if static_hosts || is_unicast(ip) {
                mapping.put(
                    ip,
                    HostMapping {
                        name: name.to_owned(),
                        expires: Instant::now() + Duration::from_secs(u64::from(record.ttl.max(1))),
                    },
                );
            }
        }
    }

    pub async fn lookup(
        &self,
        host: &str,
        config: &DnsConfig,
        providers: &HashMap<String, RuleProvider>,
        ipv6: bool,
        proxy: bool,
    ) -> Vec<IpAddr> {
        lookup_addresses(host, ipv6, |request| async move {
            if proxy {
                self.forward_proxy(&request, config, providers).await
            } else {
                self.forward(&request, config, providers).await
            }
        })
        .await
    }

    async fn forward_proxy(
        &self,
        request: &Message,
        config: &DnsConfig,
        providers: &HashMap<String, RuleProvider>,
    ) -> Option<Message> {
        match &self.proxy_cache {
            Some(cache) => {
                cache
                    .query(request, config.upstreams.query_proxy(request, providers))
                    .await
            }
            None => self.forward(request, config, providers).await,
        }
    }

    async fn forward(
        &self,
        request: &Message,
        config: &DnsConfig,
        providers: &HashMap<String, RuleProvider>,
    ) -> Option<Message> {
        self.cache
            .query(request, config.upstreams.query(request, providers))
            .await
    }

    async fn respond(&self, packet: &[u8], config: &Config, udp: bool) -> Option<Vec<u8>> {
        let request = Message::from_vec(packet).ok()?;
        if request.metadata.message_type != MessageType::Query {
            return None;
        }
        let dns = config.dns.as_ref()?;
        let mut response = if request.metadata.op_code != OpCode::Query {
            empty_response(&request, ResponseCode::NotImp)
        } else if request.queries.len() != 1 {
            empty_response(&request, ResponseCode::FormErr)
        } else {
            self.answer(&request, dns, &config.hosts, &config.rule_providers)
                .await
        };
        set_request_metadata(&request, &mut response);
        if let Some(edns) = &request.edns
            && response.edns.is_none()
            && response.metadata.response_code != ResponseCode::ServFail
        {
            let mut reply_edns = Edns::new();
            reply_edns
                .set_max_payload(RESPONSE_EDNS_SIZE)
                .set_dnssec_ok(edns.flags().dnssec_ok);
            response.edns = Some(reply_edns);
        }
        let payload = response.to_vec().ok()?;
        let limit = request
            .edns
            .as_ref()
            .map_or(512, |edns| edns.max_payload().clamp(512, 65507));
        if udp && payload.len() > usize::from(limit) {
            return response.truncate().to_vec().ok();
        }
        Some(payload)
    }

    async fn answer(
        &self,
        request: &Message,
        config: &DnsConfig,
        hosts: &Hosts,
        providers: &HashMap<String, RuleProvider>,
    ) -> Message {
        let question = &request.queries[0];
        let name = question.name.to_ascii();
        let mut rewritten = None;
        let mut alias = None;
        if config.use_hosts
            && question.query_class == DNSClass::IN
            && matches!(
                question.query_type,
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            let mut value = hosts.find(name.trim_end_matches('.'));
            if question.query_type != RecordType::CNAME {
                while let Some(HostValue::Alias(target)) = value {
                    let Some(next) = hosts.find(target) else {
                        break;
                    };
                    value = Some(next);
                }
            }
            match value {
                Some(HostValue::Addresses(addresses))
                    if question.query_type != RecordType::CNAME =>
                {
                    let records = addresses.iter().filter_map(|address| {
                        let data = match (question.query_type, address) {
                            (RecordType::A, IpAddr::V4(ip)) => RData::A(A(*ip)),
                            (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA(AAAA(*ip)),
                            _ => return None,
                        };
                        Some(Record::from_rdata(question.name.clone(), HOSTS_TTL, data))
                    });
                    let response = hosts_response(request, records);
                    self.remember(name.trim_end_matches('.'), &response.answers, true);
                    return response;
                }
                Some(HostValue::Alias(target)) => {
                    let Ok(canonical) = Name::from_ascii(format!("{target}.")) else {
                        return empty_response(request, ResponseCode::ServFail);
                    };
                    let record = Record::from_rdata(
                        question.name.clone(),
                        HOSTS_TTL,
                        RData::CNAME(CNAME(canonical.clone())),
                    );
                    if question.query_type == RecordType::CNAME {
                        return hosts_response(request, [record]);
                    }
                    let mut message = request.clone();
                    message.queries[0].name = canonical;
                    rewritten = Some(message);
                    alias = Some(record);
                }
                _ => {}
            }
        }

        let effective = rewritten.as_ref().unwrap_or(request);
        let effective_question = &effective.queries[0];
        let effective_name = if rewritten.is_some() {
            effective_question.name.to_ascii()
        } else {
            name
        };
        let host = effective_name.trim_end_matches('.');
        let fake = config.fake_ip.as_ref().filter(|fake| {
            let matched = fake.filter.contains(host);
            match fake.filter_mode {
                FilterMode::Blacklist => !matched,
                FilterMode::Whitelist => matched,
            }
        });
        let synthetic = if let Some(fake) = fake {
            let pool = match question.query_type {
                RecordType::A => Some(&self.fake_ipv4),
                RecordType::AAAA => Some(&self.fake_ipv6),
                RecordType::SVCB | RecordType::HTTPS => {
                    return empty_response(request, ResponseCode::NoError);
                }
                _ => None,
            };
            pool.map(|pool| {
                let Some(pool) = pool else {
                    return empty_response(request, ResponseCode::NoError);
                };
                let address = pool.lock().unwrap().address(host);
                let data = match address {
                    IpAddr::V4(address) => RData::A(A(address)),
                    IpAddr::V6(address) => RData::AAAA(AAAA(address)),
                };
                hosts_response(
                    request,
                    [Record::from_rdata(
                        effective_question.name.clone(),
                        fake.ttl,
                        data,
                    )],
                )
            })
        } else {
            None
        };

        let mut response = if let Some(response) = synthetic {
            response
        } else if !config.ipv6 && question.query_type == RecordType::AAAA {
            empty_response(request, ResponseCode::NoError)
        } else if let Some(response) = self.forward(effective, config, providers).await {
            if effective_question.query_class == DNSClass::IN
                && matches!(
                    effective_question.query_type,
                    RecordType::A | RecordType::AAAA | RecordType::CNAME
                )
            {
                self.remember(host, &response.answers, false);
            }
            response
        } else {
            return empty_response(request, ResponseCode::ServFail);
        };
        response.metadata.authoritative = true;
        if let Some(record) = alias {
            response.answers.insert(0, record);
        }
        response
    }
}

fn record_ip(record: &Record) -> Option<IpAddr> {
    match record.data {
        RData::A(A(address)) => Some(IpAddr::V4(address)),
        RData::AAAA(AAAA(address)) => Some(IpAddr::V6(address).to_canonical()),
        _ => None,
    }
}

pub(crate) async fn resolve_ech(
    host: &str,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<Vec<u8>> {
    let name = Name::from_ascii(host).map_err(io::Error::other)?;
    let request = lookup_query(name, RecordType::HTTPS);
    let response = match (config.dns.as_ref(), resolver) {
        (Some(dns), Some(resolver)) => {
            resolver
                .forward_proxy(&request, dns, &config.rule_providers)
                .await
        }
        _ => upstream::system_query(&request).await,
    };
    response
        .filter(|response| response.metadata.response_code == ResponseCode::NoError)
        .into_iter()
        .flat_map(|response| response.answers)
        .find_map(|record| match record.data {
            RData::HTTPS(binding) => {
                binding
                    .0
                    .svc_params
                    .into_iter()
                    .find_map(|(_, value)| match value {
                        SvcParamValue::EchConfigList(list) => Some(list.0),
                        _ => None,
                    })
            }
            _ => None,
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no ECH configuration in DNS"))
}

fn lookup_query(mut name: Name, kind: RecordType) -> Message {
    name.set_fqdn(true);
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name, kind));
    request
}

async fn lookup_addresses<Fut: Future<Output = Option<Message>>>(
    host: &str,
    ipv6: bool,
    exchange: impl Fn(Message) -> Fut,
) -> Vec<IpAddr> {
    let Ok(name) = Name::from_ascii(host) else {
        return Vec::new();
    };
    let query = |kind| {
        let response = exchange(lookup_query(name.clone(), kind));
        async move {
            response
                .await
                .filter(|response| response.metadata.response_code == ResponseCode::NoError)
                .into_iter()
                .flat_map(|response| response.answers)
                .filter_map(|record| record_ip(&record))
                .collect::<Vec<_>>()
        }
    };
    let ipv4 = query(RecordType::A);
    if !ipv6 {
        return ipv4.await;
    }
    let ipv6 = query(RecordType::AAAA);
    tokio::pin!(ipv4, ipv6);
    let mut addresses = tokio::select! {
        other = &mut ipv6 => {
            let mut addresses = ipv4.await;
            addresses.extend(other);
            return addresses;
        }
        addresses = &mut ipv4 => addresses,
    };
    if let Ok(other) = timeout(Duration::from_millis(100), ipv6).await {
        addresses.extend(other);
    }
    addresses
}

fn is_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

fn set_request_metadata(request: &Message, response: &mut Message) {
    response.metadata.id = request.metadata.id;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.queries.clone_from(&request.queries);
}

fn empty_response(request: &Message, code: ResponseCode) -> Message {
    let mut message = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    message.metadata.authoritative = code == ResponseCode::NoError;
    message.metadata.recursion_available = code == ResponseCode::NoError;
    message
}

fn hosts_response(request: &Message, records: impl IntoIterator<Item = Record>) -> Message {
    let mut response = empty_response(request, ResponseCode::NoError);
    response.edns.clone_from(&request.edns);
    response.answers.extend(records);
    response
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = usize::from(stream.read_u16().await?);
    let mut packet = vec![0; size];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    let size = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    stream.write_u16(size).await?;
    stream.write_all(packet).await
}

pub async fn bind(address: SocketAddr) -> io::Result<(TcpListener, UdpSocket)> {
    let tcp = TcpListener::bind(address).await?;
    let udp = UdpSocket::bind(tcp.local_addr()?).await?;
    Ok((tcp, udp))
}

pub async fn serve_tcp(tcp: TcpListener, runtime: Arc<crate::runtime::Runtime>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT));
    loop {
        let slot = Arc::clone(&slots).acquire_owned().await.unwrap();
        let (mut stream, _) = tcp.accept().await?;
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            let _slot = slot;
            while let Ok(Ok(request)) = timeout(DNS_TIMEOUT, read_frame(&mut stream)).await {
                let snapshot = runtime.snapshot();
                let Some(resolver) = &snapshot.resolver else {
                    break;
                };
                let Some(response) = resolver.respond(&request, &snapshot.config, false).await
                else {
                    break;
                };
                if !matches!(
                    timeout(DNS_TIMEOUT, write_frame(&mut stream, &response)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        });
    }
}

pub async fn serve_udp(udp: UdpSocket, runtime: Arc<crate::runtime::Runtime>) -> io::Result<()> {
    let socket = Arc::new(udp);
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let mut buffer = vec![0; MAX_DNS_PACKET];
    loop {
        let slot = Arc::clone(&slots).acquire_owned().await.unwrap();
        let (size, peer) = socket.recv_from(&mut buffer).await?;
        let request = buffer[..size].to_vec();
        let socket = Arc::clone(&socket);
        let snapshot = runtime.snapshot();
        tokio::spawn(async move {
            let _slot = slot;
            if let Some(resolver) = &snapshot.resolver
                && let Some(response) = resolver.respond(&request, &snapshot.config, true).await
            {
                let _ = socket.send_to(&response, peer).await;
            }
        });
    }
}
