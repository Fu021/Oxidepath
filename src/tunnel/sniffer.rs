pub(crate) mod hpack;
mod http;
mod quic;
mod tls;

use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    sync::Mutex,
    time::Duration,
};

use lru::LruCache;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Instant, timeout_at},
};

use crate::{
    config::Config,
    dns::{MappedHost, Resolver, domain::lower_simple, domain_set::DomainSet},
    ranges::U16Ranges,
    rules::{
        RuleSources,
        lists::{AddressList, DomainList},
    },
};

use super::{Network, Target};

const LIMIT: usize = 64 * 1024;
const READ_WINDOW: Duration = Duration::from_secs(1);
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
    force_domain: DomainList,
    skip_domain: DomainList,
    skip_source: AddressList,
    skip_destination: AddressList,
    /// Failed TCP sniffs per destination and when the count expires. Like mihomo's LRU, a
    /// failure refreshes the age and a lookup does not.
    failures: Mutex<LruCache<SocketAddr, (u8, Instant)>>,
}

/// 探测器对已收到数据的判定。
enum Verdict {
    Host(String),
    /// 至少收到这么多字节后才值得再试。
    Need(usize),
    Reject,
}

pub(crate) struct Detected {
    pub host: String,
    pub override_destination: bool,
}

pub(crate) struct UdpProbe<'a> {
    initial: quic::Initial,
    skip_domain: &'a DomainList,
    override_destination: bool,
}

impl UdpProbe<'_> {
    pub fn sniff(&mut self, payload: &[u8], config: &Config) -> Result<Option<Detected>, ()> {
        let Some(host) = self.initial.sniff(payload)? else {
            return Ok(None);
        };
        if !valid_host(&host) || skipped(self.skip_domain, &host, config) {
            debug(|| format!("[Sniffer] Skip sni[{host}]"));
            return Err(());
        }
        Ok(Some(Detected {
            host,
            override_destination: self.override_destination,
        }))
    }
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
        // 与 mihomo 相同的解析次序，多处出错时报告同一条。
        let force_domain = DomainList::parse(
            &self.force_domain,
            DomainSet::default(),
            "sniffer.force-domain",
            sources,
        )?;
        let skip_source =
            AddressList::parse(&self.skip_src_address, "sniffer.skip-src-address", sources)
                .map_err(|error| format!("error in skip-src-address, error:{error}"))?;
        let skip_destination =
            AddressList::parse(&self.skip_dst_address, "sniffer.skip-dst-address", sources)
                .map_err(|error| format!("error in skip-dst-address, error:{error}"))?;
        let skip_domain = DomainList::parse(
            &self.skip_domain,
            DomainSet::default(),
            "sniffer.skip-domain",
            sources,
        )?;
        Ok(Sniffer {
            enabled: self.enable,
            probes,
            force_dns_mapping: self.force_dns_mapping,
            parse_pure_ip: self.parse_pure_ip,
            force_domain,
            skip_domain,
            skip_source,
            skip_destination,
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

impl Sniffer {
    pub fn probe_udp(
        &self,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> Option<UdpProbe<'_>> {
        if !self.should_sniff(Network::Udp, target, source, config, resolver) {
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

    /// `sniff_tcp` 是否会先等客户端发来数据。
    pub fn awaits_client(
        &self,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> bool {
        self.probes
            .iter()
            .any(|probe| probe.protocol != Protocol::Quic && probe.supports(target.port))
            && self.should_sniff(Network::Tcp, target, source, config, resolver)
    }

    pub async fn sniff_tcp(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        prefix: &mut Vec<u8>,
        target: &Target,
        (local, client): (SocketAddr, SocketAddr),
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> Option<Detected> {
        let source = client.ip();
        if !self.should_sniff(Network::Tcp, target, source, config, resolver) {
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
                        debug(|| {
                            format!(
                                "[Sniffer] Skip sniffing[{destination}] due to multiple failures"
                            )
                        });
                        return None;
                    }
                }
                None => {}
            }
        }
        let sniffed = Self::detect(stream, prefix, http, tls).await;
        let skip = matches!(&sniffed, Ok((host, _)) if skipped(&self.skip_domain, host, config));
        if let Some(destination) = counted {
            let mut failures = self
                .failures
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match &sniffed {
                // `skip-domain` 中的域名既不算失败，也不清零。
                Ok(_) if skip => {}
                Ok(_) => {
                    failures.pop(&destination);
                }
                // 客户端一字节未发就关闭，说明不了目标的情况。
                Err(Failure::Read(error)) if prefix.is_empty() && closed(error) => {}
                Err(_) => {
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
            }
        }
        // mihomo `TCPSniff` 与 `replaceDomain` 的调试日志。目标为 IP 时 `Host` 为空。
        let ip_target = target.host.parse::<IpAddr>().ok();
        match sniffed {
            Ok((sniffed, _)) if skip => {
                debug(|| format!("[Sniffer] Skip sni[{sniffed}]"));
                None
            }
            Ok((sniffed, override_destination)) => {
                if override_destination {
                    debug(|| {
                        let host = if ip_target.is_some() {
                            ""
                        } else {
                            &target.host
                        };
                        format!(
                            "[Sniffer] Sniff tcp [{client}]-->[{}] success, replace domain [{host}]-->[{sniffed}]",
                            join_host_port(&target.host, target.port),
                        )
                    });
                }
                Some(Detected {
                    host: sniffed,
                    override_destination,
                })
            }
            Err(failure) => {
                if let Failure::Read(error) = failure {
                    debug(|| {
                        let address =
                            ip_target.map_or("invalid IP".to_owned(), |ip| ip.to_string());
                        format!(
                            "[Sniffer] [{address}] the data length not enough, error: {}",
                            read_error(&error, local, client)
                        )
                    });
                }
                debug(|| {
                    format!(
                        "[Sniffer] All sniffing sniff failed with from [{}:{}] to [{}:{}]",
                        client.ip(),
                        client.port(),
                        target.host,
                        target.port
                    )
                });
                None
            }
        }
    }

    /// 各探测器按 TLS、HTTP 的次序判定，要求更多数据的继续等待，其余失败即退出。
    async fn detect(
        stream: &mut (impl AsyncRead + Unpin),
        prefix: &mut Vec<u8>,
        http: Option<&Probe>,
        tls: Option<&Probe>,
    ) -> Result<(String, bool), Failure> {
        // 首字节单独等待一秒，之后的读取共用另外一秒。
        fill(stream, prefix, 1, Instant::now() + READ_WINDOW).await?;
        let deadline = Instant::now() + READ_WINDOW;
        let mut candidates = [(tls, 1), (http, 1)];
        while let Some(want) = candidates
            .iter()
            .filter_map(|(probe, want)| probe.is_some().then_some(*want))
            .min()
        {
            if want > LIMIT {
                break;
            }
            fill(stream, prefix, want, deadline).await?;
            for (slot, want) in &mut candidates {
                let Some(probe) = slot.filter(|_| *want <= prefix.len()) else {
                    continue;
                };
                let verdict = match probe.protocol {
                    Protocol::Http => http::sniff(prefix),
                    Protocol::Tls => tls::sniff(prefix),
                    Protocol::Quic => unreachable!(),
                };
                match verdict {
                    Verdict::Host(host) if valid_host(&host) => {
                        return Ok((host, probe.override_destination));
                    }
                    Verdict::Need(length) if length > prefix.len() => *want = length,
                    _ => *slot = None,
                }
            }
        }
        Err(Failure::Unknown)
    }

    /// Whether `force-domain` matches the target host or the host recovered from its address.
    fn forced(&self, target: &Target, config: &Config, resolver: Option<&Resolver>) -> bool {
        let Ok(address) = target.host.parse::<IpAddr>() else {
            return self
                .force_domain
                .matches(&target.host, &config.rule_providers);
        };
        match resolver
            .and_then(|resolver| resolver.recover_host(address.to_canonical()).ok())
            .flatten()
        {
            Some(MappedHost::Real(host) | MappedHost::Fake(host)) => {
                self.force_domain.matches(&host, &config.rule_providers)
            }
            None => false,
        }
    }

    fn should_sniff(
        &self,
        network: Network,
        target: &Target,
        source: IpAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> bool {
        config.settings().sniffing
            && self.enabled
            && !self
                .skip_source
                .matches(source.to_canonical(), &config.rule_providers)
            && self.should_probe(network, target, config, resolver)
    }

    fn should_probe(
        &self,
        network: Network,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> bool {
        let Ok(address) = target.host.parse::<IpAddr>() else {
            return config.hosts.resolve(&target.host).1.is_none_or(|address| {
                !self
                    .skip_destination
                    .matches(address, &config.rule_providers)
            }) && self
                .force_domain
                .matches(&target.host, &config.rule_providers);
        };
        let address = address.to_canonical();
        let skipped = || {
            self.skip_destination
                .matches(address, &config.rule_providers)
        };
        if network == Network::Udp {
            // UDP 在应用 DNS 映射前按报文的原始 IP 判断。未分配的 fake-IP
            // 不能借由探测出的域名转发，保留原目标让路由阶段正常丢弃。
            return self.parse_pure_ip
                && !skipped()
                && resolver.is_none_or(|resolver| resolver.recover_host(address).is_ok());
        }
        // TCP 先恢复域名，已分配的 fake-IP 不再参与目标地址过滤。
        // 缺失映射时仍可从请求中恢复域名。
        match resolver
            .and_then(|resolver| resolver.recover_host(address).ok())
            .flatten()
        {
            Some(MappedHost::Fake(host)) => {
                self.force_domain.matches(&host, &config.rule_providers)
            }
            Some(MappedHost::Real(host)) => {
                !skipped()
                    && (self.force_dns_mapping
                        || self.force_domain.matches(&host, &config.rule_providers))
            }
            None => !skipped() && self.parse_pure_ip,
        }
    }
}

enum Failure {
    /// 数据已收到，但没有探测器认得出。
    Unknown,
    Read(io::Error),
}

/// 读到至少 `want` 字节为止。
async fn fill(
    stream: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
    want: usize,
    deadline: Instant,
) -> Result<(), Failure> {
    while prefix.len() < want {
        let limit = LIMIT - prefix.len();
        prefix.reserve(limit.min(4096));
        let mut stream = (&mut *stream).take(limit as u64);
        let count = timeout_at(deadline, stream.read_buf(prefix))
            .await
            .map_err(|_| Failure::Read(io::ErrorKind::TimedOut.into()))?
            .map_err(Failure::Read)?;
        if count == 0 {
            return Err(Failure::Read(io::ErrorKind::UnexpectedEof.into()));
        }
    }
    Ok(())
}

/// Go `Peek` 读取失败时的错误文本。`OpError` 写明本地与对端地址，正常结束为 `EOF`。
fn read_error(error: &io::Error, local: SocketAddr, client: SocketAddr) -> String {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => "EOF".to_owned(),
        io::ErrorKind::TimedOut if error.raw_os_error().is_none() => {
            format!("read tcp {local}->{client}: i/o timeout")
        }
        _ if error.raw_os_error().is_some() => format!(
            "read tcp {local}->{client}: read: {}",
            crate::logging::go_errno(error)
        ),
        _ => error.to_string(),
    }
}

/// Go `net.isDomainName`：标签由字母、数字、`-` 与 `_` 组成，不以 `-` 开头或结尾，且不能全是数字。
fn valid_host(host: &str) -> bool {
    host.len() < 254
        && host.bytes().any(|byte| !matches!(byte, b'0'..=b'9' | b'.'))
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

/// 从完整的首条 TLS 记录中取出 SNI。
pub(crate) fn tls_host(record: &[u8]) -> Option<String> {
    match tls::sniff(record) {
        Verdict::Host(host) => Some(host),
        _ => None,
    }
}

fn skipped(list: &DomainList, host: &str, config: &Config) -> bool {
    list.matches(&lower_simple(host), &config.rule_providers)
}

/// sing `IsClosed` 视为已关闭的读取错误。
fn closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn debug(message: impl FnOnce() -> String) {
    crate::logging::log(crate::config::LogLevel::Debug, message);
}

/// Go `net.JoinHostPort`：含冒号的主机加方括号。
pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
