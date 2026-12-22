mod quic;

use std::{
    collections::HashMap,
    error::Error,
    io::{self, Cursor},
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::FutureExt;
use ipnet::IpNet;
use lru::LruCache;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf, join, sink},
    time::{Instant, timeout_at},
};
use tokio_rustls::rustls::server::Acceptor;

use crate::{
    config::Config,
    dns::{MappedHost, Resolver, domain::lower_simple, hosts::DomainSet},
    ranges::U16Ranges,
    rules::{
        RuleSources,
        geodata::{GeoIp, GeoSite},
    },
};

use super::Target;

const LIMIT: usize = 64 * 1024;
const READ_WINDOW: Duration = Duration::from_secs(1);
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// mihomo stops sniffing a TCP destination after more than this many failures in a row.
const FAILURE_LIMIT: u8 = 5;
const FAILURE_CAPACITY: NonZeroUsize = NonZeroUsize::new(128).unwrap();
const FAILURE_AGE: Duration = Duration::from_secs(600);

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct RawSniffer {
    enable: bool,
    override_destination: bool,
    sniff: HashMap<String, RawProtocol>,
    sniffing: Vec<String>,
    port_whitelist: Vec<Port>,
    force_dns_mapping: bool,
    parse_pure_ip: bool,
    force_domain: Vec<String>,
    skip_domain: Vec<String>,
    skip_src_address: Vec<String>,
    skip_dst_address: Vec<String>,
}

impl Default for RawSniffer {
    fn default() -> Self {
        Self {
            enable: false,
            override_destination: true,
            sniff: HashMap::new(),
            sniffing: Vec::new(),
            port_whitelist: Vec::new(),
            force_dns_mapping: true,
            parse_pure_ip: true,
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src_address: Vec::new(),
            skip_dst_address: Vec::new(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct RawProtocol {
    ports: Vec<Port>,
    override_destination: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Port {
    Number(u64),
    Range(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Http,
    Tls,
    Quic,
}

struct Probe {
    protocol: Protocol,
    ports: Vec<U16Ranges>,
    override_destination: bool,
}

pub(crate) struct Sniffer {
    pub enabled: bool,
    probes: Vec<Probe>,
    force_dns_mapping: bool,
    parse_pure_ip: bool,
    force_domain: Domains,
    skip_domain: Domains,
    skip_source: Addresses,
    skip_destination: Addresses,
    /// Failed TCP sniffs per destination and when the count expires. Like mihomo's LRU, a
    /// failure refreshes the age and a lookup does not.
    failures: Mutex<LruCache<SocketAddr, (u8, Instant)>>,
}

enum Sniffed {
    Found(Detected),
    /// A host in `skip-domain`, which neither counts as a failure nor clears one.
    Skipped,
    Failed,
    /// The client closed before sending a byte, which says nothing about the destination.
    Closed,
}

pub(crate) struct Detected {
    pub host: String,
    pub override_destination: bool,
}

pub(crate) struct UdpProbe<'a> {
    initial: quic::Initial,
    skip_domain: &'a Domains,
    override_destination: bool,
}

impl UdpProbe<'_> {
    pub fn sniff(&mut self, payload: &[u8], config: &Config) -> Result<Option<Detected>, ()> {
        let Some(host) = self.initial.sniff(payload)? else {
            return Ok(None);
        };
        let host = lower_simple(host.trim_end_matches('.'));
        if !valid_host(&host) || self.skip_domain.matches(&host, config) {
            return Err(());
        }
        Ok(Some(Detected {
            host,
            override_destination: self.override_destination,
        }))
    }
}

#[derive(Default)]
struct Domains {
    patterns: DomainSet,
    sites: Vec<GeoSite>,
    rule_sets: Vec<String>,
}

#[derive(Default)]
struct Addresses {
    networks: Vec<IpNet>,
    regions: Vec<GeoIp>,
    rule_sets: Vec<String>,
}

impl RawSniffer {
    pub fn parse(self, sources: RuleSources<'_>) -> Result<Sniffer, Box<dyn Error>> {
        let probes = if self.sniff.is_empty() {
            if self.enable && !self.sniffing.is_empty() {
                crate::logging::print(
                    crate::config::LogLevel::Warning,
                    "Deprecated: Use Sniff instead",
                );
            }
            let ports = ranges(&self.port_whitelist)?;
            self.sniffing
                .into_iter()
                .map(|name| Probe::new(&name, ports.clone(), self.override_destination))
                .collect::<io::Result<Vec<_>>>()?
        } else {
            self.sniff
                .into_iter()
                .map(|(name, probe)| {
                    Probe::new(
                        &name,
                        ranges(&probe.ports)?,
                        probe
                            .override_destination
                            .unwrap_or(self.override_destination),
                    )
                })
                .collect::<io::Result<Vec<_>>>()?
        };
        Ok(Sniffer {
            enabled: self.enable,
            probes,
            force_dns_mapping: self.force_dns_mapping,
            parse_pure_ip: self.parse_pure_ip,
            force_domain: Domains::parse(self.force_domain, sources, "sniffer.force-domain")?,
            skip_domain: Domains::parse(self.skip_domain, sources, "sniffer.skip-domain")?,
            skip_source: Addresses::parse(
                self.skip_src_address,
                sources,
                "sniffer.skip-src-address",
            )?,
            skip_destination: Addresses::parse(
                self.skip_dst_address,
                sources,
                "sniffer.skip-dst-address",
            )?,
            failures: Mutex::new(LruCache::new(FAILURE_CAPACITY)),
        })
    }
}

fn ranges(ports: &[Port]) -> io::Result<Vec<U16Ranges>> {
    ports
        .iter()
        .map(|value| match value {
            Port::Number(port) => U16Ranges::parse(&port.to_string()),
            Port::Range(range) => U16Ranges::parse(range),
        })
        .collect()
}

impl Probe {
    fn new(name: &str, ports: Vec<U16Ranges>, override_destination: bool) -> io::Result<Self> {
        let protocol = match name.to_ascii_uppercase().as_str() {
            "HTTP" => Protocol::Http,
            "TLS" => Protocol::Tls,
            "QUIC" => Protocol::Quic,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("not find the sniffer[{name}]"),
                ));
            }
        };
        Ok(Self {
            protocol,
            ports,
            override_destination,
        })
    }

    fn supports(&self, port: u16) -> bool {
        if self.ports.is_empty() {
            return port
                == match self.protocol {
                    Protocol::Http => 80,
                    Protocol::Tls | Protocol::Quic => 443,
                };
        }
        self.ports.iter().any(|range| range.contains(port))
    }
}

impl Domains {
    fn parse(
        values: Vec<String>,
        sources: RuleSources<'_>,
        adapter: &str,
    ) -> Result<Self, Box<dyn Error>> {
        let mut result = Self::default();
        for value in values {
            match value.split_once(':') {
                Some((kind, names)) if kind.eq_ignore_ascii_case("geosite") => {
                    for name in names.split(',') {
                        let site = sources.geodata.site(name)?;
                        crate::rules::log_geosite(&site, name, adapter);
                        result.sites.push(site);
                    }
                }
                Some((kind, names)) if kind.eq_ignore_ascii_case("rule-set") => {
                    result.rule_sets.extend(rule_sets(names, sources, true)?);
                }
                _ if !result.patterns.insert(&value) => {
                    return Err(format!("invalid sniffer domain pattern {value:?}").into());
                }
                _ => {}
            }
        }
        Ok(result)
    }

    fn matches(&self, host: &str, config: &Config) -> bool {
        !host.is_empty()
            && (self.patterns.contains(host)
                || self.sites.iter().any(|site| site.matches(host))
                || self
                    .rule_sets
                    .iter()
                    .any(|name| config.rule_providers[name].matches_domain(host)))
    }
}

impl Addresses {
    fn parse(
        values: Vec<String>,
        sources: RuleSources<'_>,
        adapter: &str,
    ) -> Result<Self, Box<dyn Error>> {
        let mut result = Self::default();
        for value in values {
            match value.split_once(':') {
                Some((kind, names)) if kind.eq_ignore_ascii_case("geoip") => {
                    for name in names.split(',') {
                        let region = sources.geodata.ip(name)?;
                        crate::rules::log_geoip(&region, adapter);
                        result.regions.push(region);
                    }
                }
                Some((kind, names)) if kind.eq_ignore_ascii_case("rule-set") => {
                    result.rule_sets.extend(rule_sets(names, sources, false)?);
                }
                _ => result.networks.push(value.parse()?),
            }
        }
        result.networks = IpNet::aggregate(&result.networks);
        Ok(result)
    }

    fn matches(&self, ip: IpAddr, config: &Config) -> bool {
        self.networks.iter().any(|network| network.contains(&ip))
            || self.regions.iter().any(|region| region.matches(ip))
            || self
                .rule_sets
                .iter()
                .any(|name| config.rule_providers[name].matches_ip(ip))
    }
}

fn rule_sets(
    names: &str,
    sources: RuleSources<'_>,
    domains: bool,
) -> Result<Vec<String>, Box<dyn Error>> {
    names
        .split(',')
        .map(|name| {
            let provider = sources
                .providers
                .get(name)
                .ok_or_else(|| format!("unknown sniffer rule set {name:?}"))?;
            let supported = if domains {
                provider.supports_domain_matching()
            } else {
                provider.supports_ip_matching()
            };
            if !supported {
                return Err(format!("incompatible sniffer rule set {name:?}").into());
            }
            provider.warn_partial(if domains { "domain" } else { "ip" });
            Ok(name.to_owned())
        })
        .collect()
}

impl Sniffer {
    pub fn probe_udp(
        &self,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> Option<UdpProbe<'_>> {
        if !self.should_sniff(target, source, config, resolver) {
            return None;
        }
        let probe = self
            .probes
            .iter()
            .find(|probe| probe.protocol == Protocol::Quic && probe.supports(target.port))?;
        Some(UdpProbe {
            initial: quic::Initial::default(),
            skip_domain: &self.skip_domain,
            override_destination: probe.override_destination,
        })
    }

    pub async fn sniff_tcp(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        prefix: &mut Vec<u8>,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> Option<Detected> {
        if !self.should_sniff(target, source, config, resolver) {
            return None;
        }
        let http = self
            .probes
            .iter()
            .find(|probe| probe.protocol == Protocol::Http && probe.supports(target.port));
        let tls = self
            .probes
            .iter()
            .find(|probe| probe.protocol == Protocol::Tls && probe.supports(target.port));
        if http.is_none() && tls.is_none() {
            return None;
        }

        let destination = target
            .host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip.to_canonical(), target.port));
        // `force-domain` hosts are always sniffed and never counted.
        let counted = destination.filter(|_| !self.forced(target, config, resolver));
        if let Some(destination) = counted {
            let mut failures = self
                .failures
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match failures.peek(&destination) {
                Some(&(_, expires)) if expires <= Instant::now() => {
                    failures.pop(&destination);
                }
                Some(&(count, _)) => {
                    failures.promote(&destination);
                    if count > FAILURE_LIMIT {
                        return None;
                    }
                }
                None => {}
            }
        }
        let sniffed = Self::detect(stream, prefix, http, tls, &self.skip_domain, config).await;
        if let Some(destination) = counted {
            let mut failures = self
                .failures
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match &sniffed {
                Sniffed::Found(_) => {
                    failures.pop(&destination);
                }
                Sniffed::Failed => {
                    let now = Instant::now();
                    let count = failures
                        .peek(&destination)
                        .filter(|(_, expires)| *expires > now)
                        .map_or(0, |(count, _)| *count);
                    failures.put(
                        destination,
                        (
                            count.saturating_add(1).min(FAILURE_LIMIT + 1),
                            now + FAILURE_AGE,
                        ),
                    );
                }
                Sniffed::Skipped | Sniffed::Closed => {}
            }
        }
        match sniffed {
            Sniffed::Found(detected) => Some(detected),
            Sniffed::Skipped | Sniffed::Failed | Sniffed::Closed => None,
        }
    }

    async fn detect(
        stream: &mut (impl AsyncRead + Unpin),
        prefix: &mut Vec<u8>,
        http: Option<&Probe>,
        tls: Option<&Probe>,
        skip_domain: &Domains,
        config: &Config,
    ) -> Sniffed {
        if prefix.is_empty() {
            match read_more(stream, prefix, Instant::now() + READ_WINDOW).await {
                Read::Data => {}
                Read::Closed => return Sniffed::Closed,
                Read::Failed => return Sniffed::Failed,
            }
        }
        let Some(protocol) = (if prefix[0] == 22 { tls } else { http }) else {
            return Sniffed::Failed;
        };
        let deadline = Instant::now() + READ_WINDOW;
        loop {
            let result = match protocol.protocol {
                Protocol::Http => http_host(prefix),
                Protocol::Tls => tls_host(prefix),
                Protocol::Quic => unreachable!(),
            };
            match result {
                Ok(Some(host)) => {
                    let host = lower_simple(host.trim_end_matches('.'));
                    if !valid_host(&host) || skip_domain.matches(&host, config) {
                        return Sniffed::Skipped;
                    }
                    return Sniffed::Found(Detected {
                        host,
                        override_destination: protocol.override_destination,
                    });
                }
                Ok(None) if matches!(read_more(stream, prefix, deadline).await, Read::Data) => {}
                _ => return Sniffed::Failed,
            }
        }
    }

    /// Whether `force-domain` matches the target host or the host recovered from its address.
    fn forced(&self, target: &Target, config: &Config, resolver: Option<&Resolver>) -> bool {
        let Ok(address) = target.host.parse::<IpAddr>() else {
            return self.force_domain.matches(&target.host, config);
        };
        match resolver
            .and_then(|resolver| resolver.recover_host(address.to_canonical()).ok())
            .flatten()
        {
            Some(MappedHost::Real(host) | MappedHost::Fake(host)) => {
                self.force_domain.matches(&host, config)
            }
            None => false,
        }
    }

    fn should_sniff(
        &self,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> bool {
        config.settings().sniffing
            && self.enabled
            && !self.skip_source.matches(source.to_canonical(), config)
            && self.should_probe(target, config, resolver)
    }

    fn should_probe(&self, target: &Target, config: &Config, resolver: Option<&Resolver>) -> bool {
        let Ok(address) = target.host.parse::<IpAddr>() else {
            return config
                .hosts
                .resolve(&target.host)
                .1
                .is_none_or(|address| !self.skip_destination.matches(address, config))
                && self.force_domain.matches(&target.host, config);
        };
        let address = address.to_canonical();
        if self.skip_destination.matches(address, config) {
            return false;
        }
        match resolver
            .and_then(|resolver| resolver.recover_host(address).ok())
            .flatten()
        {
            Some(MappedHost::Real(host)) => {
                self.force_dns_mapping || self.force_domain.matches(&host, config)
            }
            Some(MappedHost::Fake(host)) => self.force_domain.matches(&host, config),
            None => self.parse_pure_ip,
        }
    }
}

enum Read {
    Data,
    /// End of stream or one of the errors sing's `IsClosed` treats as a closed connection.
    Closed,
    Failed,
}

async fn read_more(
    stream: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
    deadline: Instant,
) -> Read {
    let mut chunk = [0; 4096];
    let limit = chunk.len().min(LIMIT.saturating_sub(prefix.len()));
    if limit == 0 {
        return Read::Failed;
    }
    match timeout_at(deadline, stream.read(&mut chunk[..limit])).await {
        Ok(Ok(0)) => Read::Closed,
        Ok(Ok(count)) => {
            prefix.extend_from_slice(&chunk[..count]);
            Read::Data
        }
        Ok(Err(error))
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
            ) =>
        {
            Read::Closed
        }
        _ => Read::Failed,
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() < 254
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn http_host(prefix: &[u8]) -> Result<Option<String>, ()> {
    if prefix.starts_with(HTTP2_PREFACE) {
        return http2_host(prefix);
    }
    if HTTP2_PREFACE.starts_with(prefix) {
        return Ok(None);
    }
    const METHODS: &[&[u8]] = &[
        b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE",
    ];

    let Some(method_end) = prefix.iter().position(|&byte| byte == b' ') else {
        return METHODS
            .iter()
            .any(|method| {
                method
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            })
            .then_some(None)
            .ok_or(());
    };
    if !METHODS
        .iter()
        .any(|method| method.eq_ignore_ascii_case(&prefix[..method_end]))
    {
        return Err(());
    }
    let Some(line_end) = crlf(prefix) else {
        return Ok(None);
    };
    let mut parts = prefix[method_end + 1..line_end].splitn(2, |&byte| byte == b' ');
    let uri = parts.next().filter(|uri| !uri.is_empty()).ok_or(())?;
    if parts.next().is_none() {
        return Err(());
    }
    if !matches!(uri[0], b'/' | b'*') {
        let uri = std::str::from_utf8(uri).map_err(|_| ())?;
        let authority = uri.split_once("://").map_or(uri, |(_, tail)| tail);
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = authority
            .split_once('@')
            .map_or(authority, |(_, tail)| tail);
        if let Some(host) = authority_host(authority) {
            return Ok(Some(host));
        }
    }

    let mut rest = &prefix[line_end + 2..];
    while let Some(end) = crlf(rest) {
        if end == 0 {
            return Err(());
        }
        let line = &rest[..end];
        rest = &rest[end + 2..];
        if let Some(colon) = line.iter().position(|&byte| byte == b':')
            && line[..colon].eq_ignore_ascii_case(b"host")
        {
            let value = std::str::from_utf8(&line[colon + 1..]).map_err(|_| ())?;
            return authority_host(value.trim()).map(Some).ok_or(());
        }
    }
    Ok(None)
}

fn crlf(input: &[u8]) -> Option<usize> {
    input.windows(2).position(|window| window == b"\r\n")
}

fn authority_host(authority: &str) -> Option<String> {
    let authority = authority.parse::<axum::http::uri::Authority>().ok()?;
    let host = authority.host();
    valid_host(host.trim_end_matches('.')).then(|| host.to_owned())
}

struct ReadPrefix<'a>(&'a [u8]);

impl AsyncRead for ReadPrefix<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.is_empty() && output.remaining() != 0 {
            // The parser is polled once. Pending means it needs more bytes
            // from the real connection. Its SETTINGS go only to the sink.
            return Poll::Pending;
        }
        let count = output.remaining().min(self.0.len());
        output.put_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Poll::Ready(Ok(()))
    }
}

fn http2_host(prefix: &[u8]) -> Result<Option<String>, ()> {
    let parse = async {
        let mut connection = h2::server::Builder::new()
            .max_header_list_size(LIMIT as u32)
            .handshake::<_, axum::body::Bytes>(join(ReadPrefix(prefix), sink()))
            .await
            .map_err(|_| ())?;
        let (request, _) = connection.accept().await.ok_or(())?.map_err(|_| ())?;
        let authority = request
            .uri()
            .authority()
            .map(|authority| authority.as_str());
        let host = request
            .headers()
            .get("host")
            .and_then(|value| value.to_str().ok());
        authority
            .and_then(authority_host)
            .or_else(|| host.and_then(authority_host))
            .ok_or(())
    };
    parse.now_or_never().transpose()
}

pub(crate) fn tls_host(prefix: &[u8]) -> Result<Option<String>, ()> {
    let mut acceptor = Acceptor::default();
    let mut input = Cursor::new(prefix);
    while input.position() < prefix.len() as u64 {
        if acceptor.read_tls(&mut input).map_err(|_| ())? == 0 {
            return Err(());
        }
        if let Some(connection) = acceptor.accept().map_err(|_| ())? {
            return Ok(Some(
                connection
                    .client_hello()
                    .server_name()
                    .ok_or(())?
                    .to_owned(),
            ));
        }
    }
    Ok(None)
}
