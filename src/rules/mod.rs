pub(crate) mod geodata;
pub(crate) mod lists;
mod logical;
pub(crate) mod provider;

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use ipnet::IpNet;
use tokio::{task, time::timeout};

use crate::{
    config::{Config, Mode},
    dns::{Resolver, domain::lower_simple},
    outbound::{Entry, Outbounds, Policy, Selection, SelectionContext},
    process::{self, FindMode, Owner},
    ranges::{U8Ranges, U16Ranges, U32Ranges},
    regexp2::{self, Regex},
    tunnel::{Network, RouteSource},
};

use geodata::{Asn, GeoIp, GeoSite, Geodata};
use logical::{Logical, Operator, parse_children};
use provider::{ClassicalEntry, RuleProvider, Rules};

#[derive(Clone, Copy)]
pub(crate) struct RuleSources<'a> {
    pub(crate) providers: &'a HashMap<String, RuleProvider>,
    pub(crate) geodata: &'a Geodata,
}

pub struct Decision {
    pub selection: Selection,
    pub rule: Option<(&'static str, String)>,
    pub destination: Option<IpAddr>,
    pub source_asn: String,
    pub destination_asn: String,
    pub(crate) process: Option<Arc<Owner>>,
    pub(crate) rematch_name: String,
    pub(crate) special_rules: String,
}

pub enum Condition {
    Any,
    Port {
        kind: PortKind,
        ranges: U16Ranges,
        payload: String,
    },
    Network(Network),
    Dscp {
        ranges: U8Ranges,
        payload: String,
    },
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Box<Regex>),
    DomainWildcard(String),
    GeoSite(GeoSite),
    Inbound {
        kind: InboundKind,
        values: Vec<String>,
        payload: String,
    },
    Ip {
        matcher: IpMatcher,
        source: bool,
        no_resolve: bool,
    },
    GeoIp {
        region: GeoIp,
        source: bool,
        no_resolve: bool,
    },
    Asn {
        matcher: Asn,
        source: bool,
        no_resolve: bool,
    },
    Process {
        path: bool,
        matcher: ProcessMatcher,
        payload: String,
    },
    Uid {
        ranges: U32Ranges,
        payload: String,
    },
}

pub enum ProcessMatcher {
    Exact,
    Wildcard(String),
    Regex(Box<Regex>),
}

impl ProcessMatcher {
    fn matches(&self, payload: &str, target: &str) -> bool {
        match self {
            Self::Exact => payload.to_lowercase() == target.to_lowercase(),
            Self::Wildcard(pattern) => wildcard_matches(pattern, &target.to_lowercase()),
            Self::Regex(regex) => regex.is_match(target),
        }
    }
}

pub enum PortKind {
    Destination,
    Source,
    Inbound,
}

const INBOUND_TYPES: &[&str] = &[
    "HTTP",
    "HTTPS",
    "SOCKS",
    "SOCKS4",
    "SOCKS5",
    "SHADOWSOCKS",
    "SNELL",
    "VMESS",
    "VLESS",
    "REDIR",
    "TPROXY",
    "TROJAN",
    "TUNNEL",
    "TUN",
    "TUIC",
    "HYSTERIA2",
    "ANYTLS",
    "MIERU",
    "SUDOKU",
    "TRUSTTUNNEL",
    "SHADOWQUIC",
    "INNER",
];

pub enum InboundKind {
    Name,
    Type,
    User,
    RematchName,
}

impl InboundKind {
    fn description(&self) -> &'static str {
        match self {
            Self::Name => "InName",
            Self::Type => "InType",
            Self::User => "InUser",
            Self::RematchName => "RematchName",
        }
    }

    fn matches(&self, value: &str, flow: &RuleContext<'_>) -> bool {
        match self {
            Self::Name => value == flow.source.name,
            Self::User => value == flow.source.user,
            Self::RematchName => value == flow.rematch_name,
            Self::Type if value == "SOCKS" => {
                matches!(flow.source.inbound_type, "Socks4" | "Socks5")
            }
            Self::Type => value.eq_ignore_ascii_case(flow.source.inbound_type),
        }
    }
}

pub enum IpMatcher {
    Cidr(IpNet),
    Suffix { network: IpNet, payload: String },
}

impl IpMatcher {
    fn description(&self, source: bool) -> (&'static str, String) {
        match self {
            Self::Cidr(network) => (
                if source { "SrcIPCIDR" } else { "IPCIDR" },
                network.to_string(),
            ),
            Self::Suffix { payload, .. } => (
                if source { "SrcIPSuffix" } else { "IPSuffix" },
                payload.clone(),
            ),
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Cidr(network) => network.contains(&ip),
            Self::Suffix { network, .. } => match (network, ip) {
                (IpNet::V4(network), IpAddr::V4(ip)) => {
                    (u32::from(network.addr()) ^ u32::from(ip)).trailing_zeros()
                        >= u32::from(network.prefix_len())
                }
                (IpNet::V6(network), IpAddr::V6(ip)) => {
                    (u128::from(network.addr()) ^ u128::from(ip)).trailing_zeros()
                        >= u32::from(network.prefix_len())
                }
                _ => false,
            },
        }
    }
}

pub(crate) enum Match {
    Condition(Condition),
    RuleSet {
        name: String,
        source: bool,
        no_resolve: bool,
    },
    Logical(Logical),
    SubRule {
        condition: Box<Match>,
        payload: String,
    },
}

struct Rule {
    condition: Match,
    policy: String,
    stats: Mutex<RuleStats>,
}

#[derive(Default)]
struct RuleStats {
    disabled: bool,
    hit_count: u64,
    miss_count: u64,
    hit_at: Option<SystemTime>,
    miss_at: Option<SystemTime>,
}

/// mihomo 载入 GeoSite 条件时的提示；`adapter` 是规则目标或配置项名称，如 `dns.fake-ip-filter`。
pub(crate) fn log_geosite(site: &geodata::GeoSite, name: &str, adapter: &str) {
    crate::logging::print(
        crate::config::LogLevel::Info,
        &format!(
            "Finished initial GeoSite rule {name} => {adapter}, records: {}",
            site.records()
        ),
    );
}

/// mihomo 只在 dat 模式下记载入 GeoIP 条件的提示。
pub(crate) fn log_geoip(region: &geodata::GeoIp, adapter: &str) {
    if let Some(records) = region.records() {
        crate::logging::print(
            crate::config::LogLevel::Info,
            &format!(
                "Finished initial GeoIP rule {} => {adapter}, records: {records}",
                region.country
            ),
        );
    }
}

impl Condition {
    /// mihomo logs every GEOSITE rule, and every dat-mode GEOIP rule, once it
    /// is built; logical sub-rules and rule-set entries have no adapter.
    pub(crate) fn log_initial(&self, payload: &str, adapter: &str) {
        match self {
            Self::GeoSite(site) => log_geosite(site, payload, adapter),
            Self::GeoIp { region, .. } => log_geoip(region, adapter),
            _ => {}
        }
    }

    fn description(&self) -> (&'static str, String) {
        match self {
            Self::Any => ("Match", String::new()),
            Self::Port { kind, payload, .. } => (
                match kind {
                    PortKind::Destination => "DstPort",
                    PortKind::Source => "SrcPort",
                    PortKind::Inbound => "InPort",
                },
                payload.clone(),
            ),
            Self::Network(network) => (
                "Network",
                match network {
                    Network::Tcp => "tcp",
                    Network::Udp => "udp",
                }
                .into(),
            ),
            Self::Dscp { payload, .. } => ("DSCP", payload.clone()),
            Self::Domain(domain) => ("Domain", domain.clone()),
            Self::DomainSuffix(domain) => ("DomainSuffix", domain.clone()),
            Self::DomainKeyword(domain) => ("DomainKeyword", domain.clone()),
            Self::DomainRegex(pattern) => ("DomainRegex", pattern.as_str().to_owned()),
            Self::DomainWildcard(pattern) => ("DomainWildcard", pattern.clone()),
            Self::GeoSite(site) => ("GeoSite", site.payload.clone()),
            Self::Inbound { kind, payload, .. } => (kind.description(), payload.clone()),
            Self::Ip {
                matcher, source, ..
            } => matcher.description(*source),
            Self::GeoIp { region, source, .. } => (
                if *source { "SrcGeoIP" } else { "GeoIP" },
                region.country.clone(),
            ),
            Self::Asn {
                matcher, source, ..
            } => (
                if *source { "SrcIPASN" } else { "IPASN" },
                matcher.number.clone(),
            ),
            Self::Process {
                path,
                matcher,
                payload,
            } => (
                match (path, matcher) {
                    (false, ProcessMatcher::Exact) => "ProcessName",
                    (false, ProcessMatcher::Wildcard(_)) => "ProcessNameWildcard",
                    (false, ProcessMatcher::Regex(_)) => "ProcessNameRegex",
                    (true, ProcessMatcher::Exact) => "ProcessPath",
                    (true, ProcessMatcher::Wildcard(_)) => "ProcessPathWildcard",
                    (true, ProcessMatcher::Regex(_)) => "ProcessPathRegex",
                },
                payload.clone(),
            ),
            Self::Uid { payload, .. } => ("Uid", payload.clone()),
        }
    }

    fn parse(
        kind: &str,
        payload: &str,
        parameters: &[&str],
        geodata: &Geodata,
    ) -> Result<Self, Box<dyn Error>> {
        if payload.is_empty() {
            return Err(format!("missing subsequent parameters: {kind}").into());
        }
        Ok(match kind {
            "DST-PORT" | "SRC-PORT" | "IN-PORT" => {
                let ranges = U16Ranges::parse(payload)
                    .map_err(|error| format!("payloadRule error, {error}"))?;
                if ranges.is_empty() {
                    return Err("payloadRule error".into());
                }
                Self::Port {
                    kind: match kind {
                        "SRC-PORT" => PortKind::Source,
                        "IN-PORT" => PortKind::Inbound,
                        _ => PortKind::Destination,
                    },
                    ranges,
                    payload: payload.to_owned(),
                }
            }
            "NETWORK" => Self::Network(match payload.to_ascii_uppercase().as_str() {
                "TCP" => Network::Tcp,
                "UDP" => Network::Udp,
                _ => return Err("unsupported network type, only TCP/UDP".into()),
            }),
            "DSCP" => {
                let ranges = U8Ranges::parse(payload)
                    .map_err(|error| format!("parse DSCP rule fail: {error}"))?;
                if ranges.exceeds(63) {
                    return Err("DSCP couldn't be negative or exceed 63".into());
                }
                Self::Dscp {
                    ranges,
                    payload: payload.to_owned(),
                }
            }
            "IN-NAME" | "IN-TYPE" | "IN-USER" | "REMATCH-NAME" => {
                let (kind, payload) = match kind {
                    "IN-TYPE" => (InboundKind::Type, payload.to_ascii_uppercase()),
                    "IN-USER" => (InboundKind::User, payload.to_owned()),
                    "REMATCH-NAME" => (InboundKind::RematchName, payload.to_owned()),
                    _ => (InboundKind::Name, payload.to_owned()),
                };
                let values = payload
                    .split('/')
                    .map(str::trim)
                    .map(|value| {
                        if value.is_empty() {
                            return Err(match kind {
                                InboundKind::Name => "in name couldn't be empty",
                                InboundKind::Type => "in type couldn't be empty",
                                InboundKind::User => "in user couldn't be empty",
                                InboundKind::RematchName => "rematch name couldn't be empty",
                            }
                            .into());
                        }
                        if matches!(kind, InboundKind::Type) && !INBOUND_TYPES.contains(&value) {
                            return Err(format!("unknown type: {value}").into());
                        }
                        Ok(value.to_owned())
                    })
                    .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
                Self::Inbound {
                    kind,
                    values,
                    payload,
                }
            }
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
                let source =
                    matches!(kind, "SRC-IP-CIDR" | "SRC-IP-SUFFIX") || parameters.contains(&"src");
                let network = payload.parse().map_err(|_| "payloadRule error")?;
                let matcher = if matches!(kind, "IP-SUFFIX" | "SRC-IP-SUFFIX") {
                    IpMatcher::Suffix {
                        network,
                        payload: payload.to_owned(),
                    }
                } else {
                    IpMatcher::Cidr(network)
                };
                Self::Ip {
                    matcher,
                    source,
                    no_resolve: source || parameters.contains(&"no-resolve"),
                }
            }
            "GEOIP" | "SRC-GEOIP" => {
                let source = kind == "SRC-GEOIP" || parameters.contains(&"src");
                Self::GeoIp {
                    region: geodata.ip(payload)?,
                    source,
                    no_resolve: source || parameters.contains(&"no-resolve"),
                }
            }
            "IP-ASN" | "SRC-IP-ASN" => {
                let source = kind == "SRC-IP-ASN" || parameters.contains(&"src");
                Self::Asn {
                    matcher: geodata.asn(payload)?,
                    source,
                    no_resolve: source || parameters.contains(&"no-resolve"),
                }
            }
            "PROCESS-NAME"
            | "PROCESS-PATH"
            | "PROCESS-NAME-WILDCARD"
            | "PROCESS-PATH-WILDCARD"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => Self::Process {
                path: kind.starts_with("PROCESS-PATH"),
                matcher: if kind.ends_with("-REGEX") {
                    ProcessMatcher::Regex(Box::new(Regex::new(payload, regexp2::IGNORE_CASE)?))
                } else if kind.ends_with("-WILDCARD") {
                    ProcessMatcher::Wildcard(payload.to_lowercase())
                } else {
                    ProcessMatcher::Exact
                },
                payload: payload.to_owned(),
            },
            "UID" => {
                let ranges = U32Ranges::parse(payload)
                    .map_err(|error| format!("payloadRule error, {error}"))?;
                if ranges.is_empty() {
                    return Err("payloadRule error".into());
                }
                Self::Uid {
                    ranges,
                    payload: payload.to_owned(),
                }
            }
            _ => return Self::parse_domain(kind, payload, geodata),
        })
    }

    pub(crate) fn parse_domain(
        kind: &str,
        payload: &str,
        geodata: &Geodata,
    ) -> Result<Self, Box<dyn Error>> {
        if payload.is_empty() {
            return Err(format!("missing subsequent parameters: {kind}").into());
        }
        Ok(match kind {
            "DOMAIN" => Self::Domain(lower_simple(payload)),
            "DOMAIN-SUFFIX" => Self::DomainSuffix(lower_simple(payload)),
            "DOMAIN-KEYWORD" => Self::DomainKeyword(lower_simple(payload)),
            "DOMAIN-REGEX" => {
                Self::DomainRegex(Box::new(Regex::new(payload, regexp2::IGNORE_CASE)?))
            }
            "DOMAIN-WILDCARD" => Self::DomainWildcard(lower_simple(payload)),
            "GEOSITE" => Self::GeoSite(geodata.site(payload)?),
            _ => return Err(format!("unsupported rule type: {kind}").into()),
        })
    }

    async fn matches(&self, flow: &mut RuleContext<'_>, swap: bool, allow_resolve: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Port { kind, ranges, .. } => ranges.contains(match (kind, swap) {
                (PortKind::Destination, false) | (PortKind::Source, true) => flow.port,
                (PortKind::Source, false) | (PortKind::Destination, true) => {
                    flow.source.address.port()
                }
                (PortKind::Inbound, _) => flow.source.inbound_port,
            }),
            Self::Network(network) => *network == flow.network,
            Self::Dscp { ranges, .. } => ranges.is_empty() || ranges.contains(flow.source.dscp),
            Self::Domain(_)
            | Self::DomainSuffix(_)
            | Self::DomainKeyword(_)
            | Self::DomainRegex(_)
            | Self::DomainWildcard(_)
            | Self::GeoSite(_) => self.matches_domain(&flow.rule_domain),
            Self::Inbound { kind, values, .. } => {
                values.iter().any(|value| kind.matches(value, flow))
            }
            Self::Ip {
                matcher,
                source,
                no_resolve,
            } => flow
                .rule_address(*source, swap, allow_resolve && !no_resolve)
                .await
                .is_some_and(|ip| matcher.matches(ip)),
            Self::GeoIp {
                region,
                source,
                no_resolve,
            } => flow
                .rule_address(*source, swap, allow_resolve && !no_resolve)
                .await
                .is_some_and(|ip| region.matches(ip)),
            Self::Asn {
                matcher,
                source,
                no_resolve,
            } => {
                let Some(address) = flow
                    .rule_address(*source, swap, allow_resolve && !no_resolve)
                    .await
                else {
                    return false;
                };
                let Some((number, organization)) = matcher.lookup(address) else {
                    return false;
                };
                let metadata = if *source ^ swap {
                    &mut flow.source_asn
                } else {
                    &mut flow.destination_asn
                };
                *metadata = format!("{number} {organization}");
                matcher.number == number
            }
            Self::Process {
                path,
                matcher,
                payload,
            } => {
                let owner = flow.process().await;
                let target = owner
                    .as_deref()
                    .map_or("", |owner| if *path { &owner.path } else { owner.name() });
                matcher.matches(payload, target)
            }
            Self::Uid { ranges, .. } => flow
                .process()
                .await
                .is_some_and(|owner| owner.uid != 0 && ranges.contains(owner.uid)),
        }
    }

    pub(crate) fn matches_domain(&self, host: &str) -> bool {
        match self {
            Self::Domain(expected) => host == expected,
            Self::DomainSuffix(suffix) => {
                host == suffix
                    || host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::DomainKeyword(keyword) => host.contains(keyword),
            Self::DomainRegex(pattern) => pattern.is_match(host),
            Self::DomainWildcard(pattern) => wildcard_matches(pattern, host),
            Self::GeoSite(site) => site.matches(host),
            _ => false,
        }
    }

    pub(crate) fn matches_ip(&self, address: IpAddr) -> bool {
        match self {
            Self::Ip {
                matcher,
                source: false,
                ..
            } => matcher.matches(address),
            Self::GeoIp {
                region,
                source: false,
                ..
            } => region.matches(address),
            Self::Asn {
                matcher,
                source: false,
                ..
            } => matcher
                .lookup(address)
                .is_some_and(|(number, _)| matcher.number == number),
            _ => false,
        }
    }
}

fn wildcard_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.as_bytes();
    let host = host.as_bytes();
    let (mut part, mut position) = (0, 0);
    let mut retry = None;
    while position < host.len() {
        match pattern.get(part) {
            Some(b'*') => {
                part += 1;
                retry = Some((part, position));
            }
            Some(token) if *token == b'?' || *token == host[position] => {
                part += 1;
                position += 1;
            }
            _ => {
                let Some((rest, last)) = retry else {
                    return false;
                };
                (part, position) = (rest, last + 1);
                retry = Some((part, position));
            }
        }
    }
    pattern[part..].iter().all(|&token| token == b'*')
}

/// mihomo 中负载可含逗号、不带参数的规则类型。
pub(crate) fn joins_payload(kind: &str) -> bool {
    matches!(
        kind,
        "NOT"
            | "OR"
            | "AND"
            | "SUB-RULE"
            | "DOMAIN-REGEX"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
    )
}

impl Match {
    /// classical 规则集的一条规则，按 mihomo 的 `ParseRulePayload(规则, false)` 拆分：
    /// 正则与逻辑规则的负载含逗号，其余规则取第二项为负载、之后为参数。
    pub(super) fn parse_provider(text: &str, geodata: &Geodata) -> Result<Self, Box<dyn Error>> {
        let fields: Vec<_> = text
            .split(',')
            .map(|field| field.trim_matches(' '))
            .collect();
        let kind = fields[0].to_ascii_uppercase();
        if matches!(kind.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
            return Err(format!("unsupported rule type on classical rule-set: {kind}").into());
        }
        let (payload, parameters) = if joins_payload(&kind) {
            (fields[1..].join(","), &[][..])
        } else {
            let payload = fields.get(1).copied().unwrap_or_default();
            (payload.to_owned(), fields.get(2..).unwrap_or_default())
        };
        let providers = HashMap::new();
        let sources = RuleSources {
            providers: &providers,
            geodata,
        };
        let rule = Self::parse(&kind, &payload, parameters, sources)?;
        if let Self::Condition(condition) = &rule {
            condition.log_initial(&payload, "");
        }
        Ok(rule)
    }

    pub(super) fn matches_domain(&self, host: &str) -> bool {
        match self {
            Self::Condition(condition) => condition.matches_domain(host),
            Self::Logical(logical) => logical.evaluate(|child| child.matches_domain(host)),
            _ => false,
        }
    }

    pub(super) fn matches_ip(&self, address: IpAddr) -> bool {
        match self {
            Self::Condition(condition) => condition.matches_ip(address),
            Self::Logical(logical) => logical.evaluate(|child| child.matches_ip(address)),
            _ => false,
        }
    }

    fn description(&self) -> (&'static str, String) {
        match self {
            Self::Condition(condition) => condition.description(),
            Self::RuleSet { name, .. } => ("RuleSet", name.clone()),
            Self::Logical(logical) => logical.description(),
            Self::SubRule { payload, .. } => ("SubRules", payload.clone()),
        }
    }

    pub(crate) fn parse(
        kind: &str,
        payload: &str,
        parameters: &[&str],
        sources: RuleSources<'_>,
    ) -> Result<Self, Box<dyn Error>> {
        if payload.is_empty() {
            return Err(format!("missing subsequent parameters: {kind}").into());
        }
        if let Some(operator) = Operator::from_kind(kind) {
            return Ok(Self::Logical(Logical::parse(operator, payload, sources)?));
        }
        Ok(match kind {
            "SUB-RULE" => {
                logical::check_parentheses(&format!("({payload})"))?;
                let mut children = parse_children(payload, sources)?;
                if children.len() != 1 {
                    return Err("Sub-Rule rule must contain one rule".into());
                }
                Self::SubRule {
                    condition: Box::new(children.remove(0)),
                    payload: payload.to_owned(),
                }
            }
            "RULE-SET" => {
                if !sources.providers.contains_key(payload) {
                    return Err(format!("rule set [{payload}] not found").into());
                }
                Self::RuleSet {
                    name: payload.to_owned(),
                    source: parameters.contains(&"src"),
                    no_resolve: parameters.contains(&"no-resolve"),
                }
            }
            _ => Self::Condition(Condition::parse(
                kind,
                payload,
                parameters,
                sources.geodata,
            )?),
        })
    }

    async fn matches(&self, flow: &mut RuleContext<'_>) -> bool {
        self.matches_with(flow, false, true).await
    }

    /// `swap` 交换来源与目标，供 `RULE-SET,…,src` 引用的 classical 规则集使用。
    async fn matches_with(
        &self,
        flow: &mut RuleContext<'_>,
        swap: bool,
        allow_resolve: bool,
    ) -> bool {
        match self {
            Self::Condition(condition) => condition.matches(flow, swap, allow_resolve).await,
            Self::RuleSet {
                name,
                source,
                no_resolve,
            } => {
                let rules = flow.config.rule_providers[name].rules();
                flow.matches_set(&rules, *source, !source && !no_resolve)
                    .await
            }
            Self::Logical(logical) => logical.matches(flow, swap, allow_resolve).await,
            Self::SubRule { condition, .. } => {
                Box::pin(condition.matches_with(flow, swap, allow_resolve)).await
            }
        }
    }
}

impl Rule {
    fn parse(
        text: &str,
        sources: RuleSources<'_>,
        outbounds: &Outbounds,
        sub_rules: &HashSet<&str>,
    ) -> Result<Self, Box<dyn Error>> {
        let fields = text.split(',').map(str::trim).collect::<Vec<_>>();
        let kind = fields[0].to_ascii_uppercase();
        // mihomo 先按 `ParseRulePayload` 取出目标并检查，再解析条件。
        let target = match kind.as_str() {
            _ if fields.len() < 2 => "",
            "MATCH" => fields[1],
            "AND" | "OR" | "NOT" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => fields[fields.len() - 1],
            _ => fields.get(2).copied().unwrap_or_default(),
        };
        if target.is_empty() {
            return Err("format invalid".into());
        }
        if !outbounds.contains(target) {
            if kind != "SUB-RULE" {
                return Err(format!("proxy [{target}] not found").into());
            }
            if !sub_rules.contains(target) {
                return Err(format!("sub-rule [{target}] not found").into());
            }
        }
        let (condition, target) = match kind.as_str() {
            "MATCH" => (
                Match::Condition(Condition::Any),
                *fields.get(1).ok_or("missing target")?,
            ),
            "AND" | "OR" | "NOT" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => {
                let (&target, payload) = fields[1..].split_last().ok_or("missing target")?;
                let condition = Match::parse(&kind, &payload.join(","), &[], sources)?;
                (condition, target)
            }
            _ => {
                let payload = *fields.get(1).ok_or("missing rule payload")?;
                let target = *fields.get(2).ok_or("missing target")?;
                let condition = Match::parse(&kind, payload, &fields[3..], sources)?;
                if let Match::Condition(condition) = &condition {
                    condition.log_initial(payload, target);
                }
                (condition, target)
            }
        };
        Ok(Self {
            condition,
            policy: target.to_owned(),
            stats: Mutex::default(),
        })
    }

    fn sub_rule_target(&self) -> Option<&str> {
        matches!(self.condition, Match::SubRule { .. }).then_some(&self.policy)
    }

    /// The selection for a matching rule and the name of the adapter it targets.
    async fn matching_selection(&self, flow: &mut RuleContext<'_>) -> Option<(Selection, String)> {
        if !self.condition.matches(flow).await {
            return None;
        }
        let outbounds = &flow.config.outbounds;
        let Some(target) = self.sub_rule_target() else {
            return Some((
                outbounds.resolve(&self.policy, flow.selection_context()),
                self.policy.clone(),
            ));
        };
        let tables = &flow.config.sub_rules;
        let mut pending = vec![tables.get(target)?.0.iter()];
        while let Some(rules) = pending.last_mut() {
            let Some(rule) = rules.next() else {
                pending.pop();
                continue;
            };
            if !rule.condition.matches(flow).await {
                continue;
            }
            if let Some(target) = rule.sub_rule_target() {
                // 指向节点而非子规则的 SUB-RULE 在 mihomo 中没有可匹配的规则。
                if let Some(table) = tables.get(target) {
                    pending.push(table.0.iter());
                }
            } else {
                let selection = outbounds.resolve(&rule.policy, flow.selection_context());
                if !matches!(selection.policy, Policy::PassRule) {
                    return Some((selection, rule.policy.clone()));
                }
            }
        }
        None
    }
}

pub(crate) struct RuleTable(Vec<Rule>);

impl RuleTable {
    pub fn parse_tables(
        main: &[String],
        sub_rules: HashMap<String, Vec<String>>,
        sources: RuleSources<'_>,
        outbounds: &Outbounds,
    ) -> Result<(Self, HashMap<String, Self>), String> {
        // 与 mihomo 相同，先解析子规则，再解析顶层规则。
        let names = sub_rules.keys().map(String::as_str).collect::<HashSet<_>>();
        let mut tables = HashMap::with_capacity(sub_rules.len());
        for (name, rules) in &sub_rules {
            if name.is_empty() {
                return Err("sub-rule name is empty".into());
            }
            let table = Self::parse(
                rules,
                sources,
                outbounds,
                &names,
                &format!("sub-rules[{name}]"),
            )?;
            tables.insert(name.clone(), table);
        }
        Self::validate_sub_rule_graph(&tables)?;
        let main = Self::parse(main, sources, outbounds, &names, "rules")?;
        Ok((main, tables))
    }

    fn parse(
        texts: &[String],
        sources: RuleSources<'_>,
        outbounds: &Outbounds,
        sub_rules: &HashSet<&str>,
        format: &str,
    ) -> Result<Self, String> {
        texts
            .iter()
            .enumerate()
            .map(|(index, text)| {
                Rule::parse(text, sources, outbounds, sub_rules)
                    .map_err(|error| format!("{format}[{index}] [{text}] error: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn validate_sub_rule_graph(tables: &HashMap<String, Self>) -> Result<(), String> {
        let mut visiting = HashSet::new();
        let mut visited = HashSet::new();
        let mut pending = Vec::new();
        for name in tables.keys().map(String::as_str) {
            pending.push((name, false));
            while let Some((name, finalizing)) = pending.pop() {
                if finalizing {
                    visiting.remove(name);
                    visited.insert(name);
                    continue;
                }
                if visited.contains(name) {
                    continue;
                }
                let Some(table) = tables.get(name) else {
                    visited.insert(name);
                    continue;
                };
                if !visiting.insert(name) {
                    return Err(format!("sub-rule cycle involving {name:?}"));
                }
                pending.push((name, true));
                for (index, target) in table
                    .0
                    .iter()
                    .enumerate()
                    .filter_map(|(index, rule)| Some((index, rule.sub_rule_target()?)))
                {
                    // mihomo 的 `verifySubRuleCircularReferences` 要求子规则内的
                    // SUB-RULE 指向已定义的子规则，指向节点时同样报错。
                    if !tables.contains_key(target) {
                        return Err(format!(
                            "sub-rule[{index}:{name}] error: [{target}] not found"
                        ));
                    }
                    pending.push((target, false));
                }
            }
        }
        Ok(())
    }

    pub fn view(&self) -> Vec<serde_json::Value> {
        self.0
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let (kind, payload) = rule.condition.description();
                let stats = rule.stats.lock().unwrap();
                let timestamp = |value: Option<SystemTime>| {
                    chrono::DateTime::<chrono::Utc>::from(value.unwrap_or(SystemTime::UNIX_EPOCH))
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
                };
                serde_json::json!({
                    "index": index, "type": kind, "payload": payload,
                    "proxy": rule.policy,
                    "size": -1,
                    "extra": { "disabled": stats.disabled, "hitCount": stats.hit_count,
                        "hitAt": timestamp(stats.hit_at), "missCount": stats.miss_count,
                        "missAt": timestamp(stats.miss_at) }
                })
            })
            .collect()
    }

    pub fn disable(&self, values: HashMap<i64, bool>) {
        for (index, disabled) in values {
            if let Some(rule) = usize::try_from(index)
                .ok()
                .and_then(|index| self.0.get(index))
            {
                rule.stats.lock().unwrap().disabled = disabled;
            }
        }
    }

    pub async fn policy(
        config: &Config,
        host: &str,
        port: u16,
        source: RouteSource<'_>,
        destination: Option<IpAddr>,
        resolver: Option<&Resolver>,
        network: Network,
    ) -> Decision {
        let settings = config.settings();
        let mut flow = RuleContext {
            config,
            resolver,
            host,
            rule_domain: rule_domain(if source.sniff_host.is_empty() {
                host
            } else {
                source.sniff_host
            }),
            port,
            source,
            network,
            destination,
            attempted: destination.is_some(),
            source_asn: String::new(),
            destination_asn: String::new(),
            find_process: settings.find_process_mode != FindMode::Off
                && !source.address.ip().is_unspecified(),
            process: source.inner_process(network).map(Some),
            rematch_name: String::new(),
            special_rules: source.rule.to_owned(),
        };
        if settings.find_process_mode == FindMode::Always {
            flow.process().await;
        }
        match settings.mode {
            Mode::Direct => {}
            Mode::Global => {
                return Decision {
                    selection: config.outbounds.resolve("GLOBAL", flow.selection_context()),
                    rule: None,
                    destination: flow.destination,
                    source_asn: flow.source_asn,
                    destination_asn: flow.destination_asn,
                    process: flow.process.flatten(),
                    rematch_name: flow.rematch_name,
                    special_rules: flow.special_rules,
                };
            }
            Mode::Rule => {
                let mut rematches = HashSet::new();
                'rematch: loop {
                    // mihomo `getRules` 每轮选表时都输出所用规则表。
                    let rules = match config.sub_rules.get(&flow.special_rules) {
                        Some(rules) => {
                            crate::logging::log(crate::config::LogLevel::Debug, || {
                                format!("[Rule] use {} rules", flow.special_rules)
                            });
                            rules
                        }
                        None => {
                            crate::logging::print(
                                crate::config::LogLevel::Debug,
                                "[Rule] use default rules",
                            );
                            &config.rules
                        }
                    };
                    for rule in &rules.0 {
                        if rule.stats.lock().unwrap().disabled {
                            continue;
                        }
                        let matched = rule.matching_selection(&mut flow).await;
                        let mut stats = rule.stats.lock().unwrap();
                        if let Some((selection, adapter)) = matched {
                            stats.hit_count += 1;
                            stats.hit_at = Some(SystemTime::now());
                            if let Policy::Proxy(proxy) = &selection.policy
                                && let Entry::Rematch(rematch) = proxy.as_ref()
                            {
                                crate::logging::log(crate::config::LogLevel::Debug, || {
                                    format!("{} match Rematch rule", rematch.name)
                                });
                                if rematches.insert(rematch.name.clone()) {
                                    rematch.apply(&mut flow.rematch_name, &mut flow.special_rules);
                                    crate::logging::log(crate::config::LogLevel::Debug, || {
                                        format!(
                                            "[Rule] rematch proxy {} update metadata to rematch-name={} sub-rule={}",
                                            rematch.name,
                                            // mihomo 在这里打印的是入站名。
                                            crate::logging::go_quote(flow.source.name),
                                            crate::logging::go_quote(&flow.special_rules)
                                        )
                                    });
                                    continue 'rematch;
                                }
                                crate::logging::print(
                                    crate::config::LogLevel::Warning,
                                    &format!("[Rule] rematch cycle detected on {}", rematch.name),
                                );
                            } else if matches!(selection.policy, Policy::Pass) {
                                crate::logging::log(crate::config::LogLevel::Debug, || {
                                    "PASS match Pass rule".to_owned()
                                });
                                continue;
                            } else if matches!(network, Network::Udp) && !selection.udp {
                                crate::logging::log(crate::config::LogLevel::Debug, || {
                                    format!("{adapter} UDP is not supported")
                                });
                                continue;
                            }
                            return Decision {
                                selection,
                                rule: Some(rule.condition.description()),
                                destination: flow.destination,
                                source_asn: flow.source_asn,
                                destination_asn: flow.destination_asn,
                                process: flow.process.flatten(),
                                rematch_name: flow.rematch_name,
                                special_rules: flow.special_rules,
                            };
                        }
                        stats.miss_count += 1;
                        stats.miss_at = Some(SystemTime::now());
                    }
                    break;
                }
            }
        }
        Decision {
            selection: Selection::direct(),
            rule: None,
            destination: flow.destination,
            source_asn: flow.source_asn,
            destination_asn: flow.destination_asn,
            process: flow.process.flatten(),
            rematch_name: flow.rematch_name,
            special_rules: flow.special_rules,
        }
    }
}

struct RuleContext<'a> {
    config: &'a Config,
    resolver: Option<&'a Resolver>,
    host: &'a str,
    rule_domain: std::borrow::Cow<'a, str>,
    port: u16,
    source: RouteSource<'a>,
    network: Network,
    destination: Option<IpAddr>,
    attempted: bool,
    source_asn: String,
    destination_asn: String,
    find_process: bool,
    process: Option<Option<Arc<Owner>>>,
    rematch_name: String,
    special_rules: String,
}

/// Apply mihomo's strings.ToLower once per routing decision or DNS filter lookup.
pub(crate) fn rule_domain(host: &str) -> std::borrow::Cow<'_, str> {
    if host
        .bytes()
        .any(|byte| !byte.is_ascii() || byte.is_ascii_uppercase())
    {
        std::borrow::Cow::Owned(lower_simple(host))
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

impl RuleContext<'_> {
    /// Looks up the client process once, the first time a rule needs it.
    async fn process(&mut self) -> Option<Arc<Owner>> {
        if self.process.is_none() {
            let found = if self.find_process {
                let (network, source) = (self.network, self.source.address);
                match task::spawn_blocking(move || process::find(network, source)).await {
                    Ok(Ok(owner)) => Some(Arc::new(owner)),
                    Ok(Err(error)) => {
                        crate::logging::log(crate::config::LogLevel::Debug, || {
                            let target = if self.host.is_empty() {
                                self.destination
                                    .map_or_else(|| "<nil>".to_owned(), |ip| ip.to_string())
                            } else {
                                self.host.to_owned()
                            };
                            format!("[Process] find process error for {target}: {error}")
                        });
                        None
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            self.process = Some(found);
        }
        self.process.clone().flatten()
    }

    fn selection_context(&self) -> SelectionContext<'_> {
        self.source
            .selection_context(self.host, self.destination, self.network)
    }

    fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.source.address.ip().to_canonical())
        } else {
            self.destination
        }
    }

    async fn rule_address(
        &mut self,
        source: bool,
        swap: bool,
        allow_resolve: bool,
    ) -> Option<IpAddr> {
        if !source && allow_resolve {
            self.resolve().await;
        }
        self.address(source ^ swap)
    }

    async fn resolve(&mut self) {
        if self.attempted || self.host.is_empty() {
            return;
        }
        self.attempted = true;
        let resolved = match timeout(
            Duration::from_secs(5),
            self.config.lookup(self.host, self.port, self.resolver),
        )
        .await
        {
            Ok(Ok(addresses)) => addresses
                .iter()
                .find(|address| address.is_ipv4())
                .or_else(|| addresses.first())
                .map(SocketAddr::ip)
                .ok_or_else(|| "couldn't find ip".to_owned()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("context deadline exceeded".to_owned()),
        };
        // mihomo 规则按需解析目标域名时的调试日志。
        crate::logging::log(crate::config::LogLevel::Debug, || match &resolved {
            Ok(ip) => format!("[DNS] {} --> {ip}", self.host),
            Err(error) => format!("[DNS] resolve {} error: {error}", self.host),
        });
        self.destination = resolved.ok();
    }

    async fn matches_set(&mut self, rules: &Rules, swap: bool, allow_resolve: bool) -> bool {
        match rules {
            Rules::Domain(domains) => {
                !self.rule_domain.is_empty() && domains.contains(&self.rule_domain)
            }
            Rules::MrsDomain(domains) => {
                !self.rule_domain.is_empty() && domains.contains(&self.rule_domain)
            }
            Rules::Ipcidr(networks) => {
                if allow_resolve {
                    self.resolve().await;
                }
                self.address(swap).is_some_and(|ip| networks.contains(ip))
            }
            Rules::Classical(rules) => {
                for entry in rules.entries() {
                    let matched = match entry {
                        ClassicalEntry::Rule(rule) => {
                            Box::pin(rule.matches_with(self, swap, allow_resolve)).await
                        }
                        ClassicalEntry::Domains(domains) => domains.contains(&self.rule_domain),
                        ClassicalEntry::Networks {
                            ranges,
                            source,
                            no_resolve,
                        } => self
                            .rule_address(*source, swap, allow_resolve && !no_resolve)
                            .await
                            .is_some_and(|ip| ranges.contains(ip)),
                    };
                    if matched {
                        return true;
                    }
                }
                false
            }
        }
    }
}
