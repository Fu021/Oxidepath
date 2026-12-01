use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Mutex, RwLock},
    time::Duration,
    time::SystemTime,
};

use futures_util::future::join_all;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::{net::lookup_host, time::timeout};

use crate::{
    dns::{DnsConfig, RawDnsConfig, Resolver},
    hosts::{Hosts, RawHost, lower_simple},
    rule_provider::{self, RawProvider, RuleProvider},
};

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Direct,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Silent,
    Error,
    Warning,
    #[default]
    Info,
    Debug,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct RawConfig {
    port: u16,
    socks_port: u16,
    mixed_port: u16,
    allow_lan: bool,
    mode: Mode,
    log_level: LogLevel,
    rules: Vec<String>,
    rule_providers: HashMap<String, RawProvider>,
    etag_support: Option<bool>,
    hosts: HashMap<String, RawHost>,
    dns: RawDnsConfig,
    ipv6: Option<bool>,
    external_controller: String,
    secret: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    HttpConnect,
    Socks5,
    Mixed,
}

impl Protocol {
    pub fn inbound_name(self) -> &'static str {
        match self {
            Self::HttpConnect => "DEFAULT-HTTP",
            Self::Socks5 => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Direct,
    Reject,
}

pub struct Decision {
    pub policy: Policy,
    pub rule: Option<(&'static str, String)>,
    pub destination: Option<IpAddr>,
}

pub enum Condition {
    Any,
    DestinationPort(u16),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    IpCidr {
        network: IpNet,
        source: bool,
        no_resolve: bool,
    },
}

enum Match {
    Condition(Condition),
    RuleSet {
        name: String,
        source: bool,
        no_resolve: bool,
    },
}

struct Rule {
    condition: Match,
    policy: Policy,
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

impl Condition {
    fn description(&self) -> (&'static str, String) {
        match self {
            Self::Any => ("Match", String::new()),
            Self::DestinationPort(port) => ("DstPort", port.to_string()),
            Self::Domain(domain) => ("Domain", domain.clone()),
            Self::DomainSuffix(domain) => ("DomainSuffix", domain.clone()),
            Self::DomainKeyword(domain) => ("DomainKeyword", domain.clone()),
            Self::IpCidr {
                network, source, ..
            } => (
                if *source { "SrcIPCIDR" } else { "IPCIDR" },
                network.to_string(),
            ),
        }
    }

    fn parse(kind: &str, payload: &str, parameters: &[&str]) -> Result<Self, Box<dyn Error>> {
        if payload.is_empty() {
            return Err("missing rule payload".into());
        }
        Ok(match kind {
            "DST-PORT" => Self::DestinationPort(payload.parse()?),
            "DOMAIN" => Self::Domain(lower_simple(payload)),
            "DOMAIN-SUFFIX" => Self::DomainSuffix(lower_simple(payload)),
            "DOMAIN-KEYWORD" => Self::DomainKeyword(lower_simple(payload)),
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
                let source = kind == "SRC-IP-CIDR" || parameters.contains(&"src");
                Self::IpCidr {
                    network: payload.parse()?,
                    source,
                    no_resolve: source || parameters.contains(&"no-resolve"),
                }
            }
            _ => return Err(format!("unsupported rule type {kind:?}").into()),
        })
    }

    pub fn parse_provider(text: &str) -> Result<Self, Box<dyn Error>> {
        let mut fields = text.split(',').map(|field| field.trim_matches(' '));
        let kind = fields.next().unwrap_or_default().to_ascii_uppercase();
        let payload = fields.next().ok_or("missing rule payload")?;
        Self::parse(&kind, payload, &fields.collect::<Vec<_>>())
    }

    async fn matches(&self, flow: &mut RuleContext<'_>, swap: bool, allow_resolve: bool) -> bool {
        match self {
            Self::Any => true,
            Self::DestinationPort(expected) => {
                *expected == if swap { flow.source.port() } else { flow.port }
            }
            Self::Domain(expected) => flow.host == expected,
            Self::DomainSuffix(suffix) => {
                flow.host == suffix
                    || flow
                        .host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::DomainKeyword(keyword) => flow.host.contains(keyword),
            Self::IpCidr {
                network,
                source,
                no_resolve,
            } => {
                if !source && !no_resolve && allow_resolve {
                    flow.resolve().await;
                }
                flow.address(*source ^ swap)
                    .is_some_and(|ip| network.contains(&ip))
            }
        }
    }
}

impl Rule {
    fn description(&self) -> (&'static str, String) {
        match &self.condition {
            Match::Condition(condition) => condition.description(),
            Match::RuleSet { name, .. } => ("RuleSet", name.clone()),
        }
    }

    fn parse(text: &str) -> Result<Self, Box<dyn Error>> {
        let fields = text.split(',').map(str::trim).collect::<Vec<_>>();
        let kind = fields
            .first()
            .copied()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let (condition, target) = if kind == "MATCH" {
            (
                Match::Condition(Condition::Any),
                *fields.get(1).ok_or("missing target")?,
            )
        } else {
            let payload = *fields.get(1).ok_or("missing rule payload")?;
            let target = *fields.get(2).ok_or("missing target")?;
            if payload.is_empty() {
                return Err("missing rule payload".into());
            }
            let parameters = &fields[3..];
            let condition = if kind == "RULE-SET" {
                Match::RuleSet {
                    name: payload.to_owned(),
                    source: parameters.contains(&"src"),
                    no_resolve: parameters.contains(&"no-resolve"),
                }
            } else {
                Match::Condition(Condition::parse(&kind, payload, parameters)?)
            };
            (condition, target)
        };
        let policy = match target {
            "DIRECT" => Policy::Direct,
            "REJECT" => Policy::Reject,
            _ => return Err(format!("unsupported policy {target:?}").into()),
        };
        Ok(Self {
            condition,
            policy,
            stats: Mutex::default(),
        })
    }
}

pub struct Config {
    pub listeners: Vec<(SocketAddr, Protocol)>,
    pub hosts: Hosts,
    pub dns: Option<DnsConfig>,
    pub controller: Option<SocketAddr>,
    pub secret: String,
    pub rule_providers: HashMap<String, RuleProvider>,
    settings: RwLock<Settings>,
    rules: Vec<Rule>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Settings {
    mode: Mode,
    log_level: LogLevel,
    ipv6: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SettingsPatch {
    mode: Option<Mode>,
    log_level: Option<LogLevel>,
    ipv6: Option<bool>,
}

impl Config {
    pub fn parse(input: &str, directory: &Path) -> Result<Self, Box<dyn Error>> {
        let raw: RawConfig = serde_saphyr::from_str(input)?;
        if raw.allow_lan {
            return Err("allow-lan: true is unavailable in this alpha".into());
        }
        let listeners = [
            (raw.port, Protocol::HttpConnect),
            (raw.socks_port, Protocol::Socks5),
            (raw.mixed_port, Protocol::Mixed),
        ]
        .into_iter()
        .filter(|(port, _)| *port != 0)
        .map(|(port, protocol)| (SocketAddr::from((Ipv4Addr::LOCALHOST, port)), protocol))
        .collect();
        let etag_support = raw.etag_support.unwrap_or(true);
        let rule_providers = raw
            .rule_providers
            .into_iter()
            .map(|(name, provider)| {
                let provider = RuleProvider::parse(provider, directory, etag_support)
                    .map_err(|error| format!("rule provider {name:?}: {error}"))?;
                Ok::<_, String>((name, provider))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        let rules = raw
            .rules
            .iter()
            .map(|text| {
                let rule = Rule::parse(text).map_err(|error| format!("rule {text:?}: {error}"))?;
                if let Match::RuleSet { name, .. } = &rule.condition
                    && !rule_providers.contains_key(name)
                {
                    return Err(format!("rule {text:?}: rule set [{name}] not found"));
                }
                Ok(rule)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ipv6 = raw.ipv6.unwrap_or(true);
        let controller = if raw.external_controller.is_empty() {
            None
        } else {
            let address: SocketAddr = raw.external_controller.parse()?;
            if !address.ip().is_loopback() {
                return Err("external-controller must be a loopback address in this alpha".into());
            }
            Some(address)
        };
        Ok(Self {
            listeners,
            hosts: Hosts::parse(raw.hosts)?,
            dns: raw.dns.parse(ipv6)?,
            controller,
            secret: raw.secret,
            rule_providers,
            settings: RwLock::new(Settings {
                mode: raw.mode,
                log_level: raw.log_level,
                ipv6,
            }),
            rules,
        })
    }

    pub fn settings(&self) -> Settings {
        *self.settings.read().unwrap()
    }

    pub fn log_level(&self) -> LogLevel {
        self.settings().log_level
    }

    pub async fn initialize_rule_providers(&self) {
        join_all(
            self.rule_providers
                .iter()
                .map(|(name, provider)| async move {
                    if let Err(error) = provider.initialize().await
                        && self.log_level() >= LogLevel::Warning
                    {
                        eprintln!("oxidepath: rule provider {name:?}: {error}");
                    }
                }),
        )
        .await;
    }

    pub fn patch(&self, patch: SettingsPatch) {
        let mut settings = self.settings.write().unwrap();
        if let Some(mode) = patch.mode {
            settings.mode = mode;
        }
        if let Some(log_level) = patch.log_level {
            settings.log_level = log_level;
        }
        if let Some(ipv6) = patch.ipv6 {
            settings.ipv6 = ipv6;
        }
    }

    pub fn rules_view(&self) -> Vec<serde_json::Value> {
        self.rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let (kind, payload) = rule.description();
                let stats = rule.stats.lock().unwrap();
                let timestamp = |value: Option<SystemTime>| {
                    chrono::DateTime::<chrono::Utc>::from(value.unwrap_or(SystemTime::UNIX_EPOCH))
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
                };
                serde_json::json!({
                    "index": index, "type": kind, "payload": payload,
                    "proxy": if rule.policy == Policy::Direct { "DIRECT" } else { "REJECT" },
                    "size": -1,
                    "extra": { "disabled": stats.disabled, "hitCount": stats.hit_count,
                        "hitAt": timestamp(stats.hit_at), "missCount": stats.miss_count,
                        "missAt": timestamp(stats.miss_at) }
                })
            })
            .collect()
    }

    pub fn disable_rules(&self, values: HashMap<i64, bool>) {
        for (index, disabled) in values {
            if let Some(rule) = usize::try_from(index)
                .ok()
                .and_then(|index| self.rules.get(index))
            {
                rule.stats.lock().unwrap().disabled = disabled;
            }
        }
    }

    pub async fn lookup(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
        }
        let ipv6 = self.settings().ipv6;
        if let Some((dns, resolver)) = self.dns.as_ref().zip(resolver) {
            let addresses = resolver.lookup(host, dns, ipv6).await;
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect());
        }
        Ok(lookup_host((host, port))
            .await?
            .map(|address| SocketAddr::new(address.ip().to_canonical(), address.port()))
            .filter(|address| ipv6 || address.is_ipv4())
            .collect())
    }

    pub async fn policy(
        &self,
        host: &str,
        port: u16,
        source: SocketAddr,
        destination: Option<IpAddr>,
        resolver: Option<&Resolver>,
    ) -> Decision {
        let mut flow = RuleContext {
            config: self,
            resolver,
            host,
            port,
            source,
            destination,
            attempted: destination.is_some(),
        };
        match self.settings().mode {
            Mode::Direct => {}
            Mode::Rule => {
                for rule in &self.rules {
                    if rule.stats.lock().unwrap().disabled {
                        continue;
                    }
                    let matched = match &rule.condition {
                        Match::Condition(condition) => {
                            condition.matches(&mut flow, false, true).await
                        }
                        Match::RuleSet {
                            name,
                            source,
                            no_resolve,
                        } => {
                            let rules = self.rule_providers[name].rules();
                            flow.matches_set(&rules, *source, !source && !no_resolve)
                                .await
                        }
                    };
                    let mut stats = rule.stats.lock().unwrap();
                    if matched {
                        stats.hit_count += 1;
                        stats.hit_at = Some(SystemTime::now());
                        return Decision {
                            policy: rule.policy,
                            rule: Some(rule.description()),
                            destination: flow.destination,
                        };
                    }
                    stats.miss_count += 1;
                    stats.miss_at = Some(SystemTime::now());
                }
            }
        }
        Decision {
            policy: Policy::Direct,
            rule: None,
            destination: flow.destination,
        }
    }
}

struct RuleContext<'a> {
    config: &'a Config,
    resolver: Option<&'a Resolver>,
    host: &'a str,
    port: u16,
    source: SocketAddr,
    destination: Option<IpAddr>,
    attempted: bool,
}

impl RuleContext<'_> {
    fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.source.ip().to_canonical())
        } else {
            self.destination
        }
    }

    async fn resolve(&mut self) {
        if self.attempted || self.host.is_empty() {
            return;
        }
        self.attempted = true;
        self.destination = timeout(
            Duration::from_secs(5),
            self.config.lookup(self.host, self.port, self.resolver),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|addresses| {
            addresses
                .iter()
                .find(|address| address.is_ipv4())
                .or_else(|| addresses.first())
                .map(SocketAddr::ip)
        });
    }

    async fn matches_set(
        &mut self,
        rules: &rule_provider::Rules,
        swap: bool,
        allow_resolve: bool,
    ) -> bool {
        match rules {
            rule_provider::Rules::Domain(domains) => {
                !self.host.is_empty() && domains.contains(self.host)
            }
            rule_provider::Rules::MrsDomain(domains) => {
                !self.host.is_empty() && domains.contains(self.host)
            }
            rule_provider::Rules::Ipcidr(networks) => {
                if allow_resolve {
                    self.resolve().await;
                }
                self.address(swap).is_some_and(|ip| networks.contains(ip))
            }
            rule_provider::Rules::Classical(conditions) => {
                for condition in conditions {
                    if condition.matches(self, swap, allow_resolve).await {
                        return true;
                    }
                }
                false
            }
        }
    }
}
