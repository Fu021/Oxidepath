pub(crate) mod provider;

use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use ipnet::IpNet;
use tokio::time::timeout;

use crate::{
    config::{Config, Mode},
    dns::{Resolver, domain::lower_simple},
    outbound::{Outbounds, Selection},
    tunnel::{Network, RouteSource},
};

use provider::{RuleProvider, Rules};

pub struct Decision {
    pub selection: Selection,
    pub rule: Option<(&'static str, String)>,
    pub destination: Option<IpAddr>,
}

pub enum Condition {
    Any,
    DestinationPort(u16),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    InboundName {
        names: Vec<String>,
        payload: String,
    },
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

impl Condition {
    fn description(&self) -> (&'static str, String) {
        match self {
            Self::Any => ("Match", String::new()),
            Self::DestinationPort(port) => ("DstPort", port.to_string()),
            Self::Domain(domain) => ("Domain", domain.clone()),
            Self::DomainSuffix(domain) => ("DomainSuffix", domain.clone()),
            Self::DomainKeyword(domain) => ("DomainKeyword", domain.clone()),
            Self::InboundName { payload, .. } => ("InName", payload.clone()),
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
            "IN-NAME" => {
                let names = payload
                    .split('/')
                    .map(str::trim)
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if names.iter().any(String::is_empty) {
                    return Err("inbound name cannot be empty".into());
                }
                Self::InboundName {
                    names,
                    payload: payload.to_owned(),
                }
            }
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
                *expected
                    == if swap {
                        flow.source.address.port()
                    } else {
                        flow.port
                    }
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
            Self::InboundName { names, .. } => names.iter().any(|name| name == flow.source.name),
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

    fn parse(text: &str, outbounds: &Outbounds) -> Result<Self, Box<dyn Error>> {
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
        if !outbounds.contains(target) {
            return Err(format!("unsupported policy {target:?}").into());
        }
        Ok(Self {
            condition,
            policy: target.to_owned(),
            stats: Mutex::default(),
        })
    }
}

pub(crate) struct RuleTable(Vec<Rule>);

impl RuleTable {
    pub fn parse(
        texts: &[String],
        providers: &HashMap<String, RuleProvider>,
        outbounds: &Outbounds,
    ) -> Result<Self, String> {
        texts
            .iter()
            .map(|text| {
                let rule = Rule::parse(text, outbounds)
                    .map_err(|error| format!("rule {text:?}: {error}"))?;
                if let Match::RuleSet { name, .. } = &rule.condition
                    && !providers.contains_key(name)
                {
                    return Err(format!("rule {text:?}: rule set [{name}] not found"));
                }
                Ok(rule)
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn view(&self) -> Vec<serde_json::Value> {
        self.0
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
        let mut flow = RuleContext {
            config,
            resolver,
            host,
            port,
            source,
            destination,
            attempted: destination.is_some(),
        };
        match config.settings().mode {
            Mode::Direct => {}
            Mode::Global => {
                return Decision {
                    selection: config.outbounds.resolve("GLOBAL"),
                    rule: None,
                    destination: flow.destination,
                };
            }
            Mode::Rule => {
                let rules = config.sub_rules.get(source.rule).unwrap_or(&config.rules);
                for rule in &rules.0 {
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
                            let rules = config.rule_providers[name].rules();
                            flow.matches_set(&rules, *source, !source && !no_resolve)
                                .await
                        }
                    };
                    let mut stats = rule.stats.lock().unwrap();
                    if matched {
                        stats.hit_count += 1;
                        stats.hit_at = Some(SystemTime::now());
                        let selection = config.outbounds.resolve(&rule.policy);
                        if matches!(network, Network::Udp) && !selection.udp {
                            continue;
                        }
                        return Decision {
                            selection,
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
            selection: Selection::direct(),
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
    source: RouteSource<'a>,
    destination: Option<IpAddr>,
    attempted: bool,
}

impl RuleContext<'_> {
    fn address(&self, source: bool) -> Option<IpAddr> {
        if source {
            Some(self.source.address.ip().to_canonical())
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

    async fn matches_set(&mut self, rules: &Rules, swap: bool, allow_resolve: bool) -> bool {
        match rules {
            Rules::Domain(domains) => !self.host.is_empty() && domains.contains(self.host),
            Rules::MrsDomain(domains) => !self.host.is_empty() && domains.contains(self.host),
            Rules::Ipcidr(networks) => {
                if allow_resolve {
                    self.resolve().await;
                }
                self.address(swap).is_some_and(|ip| networks.contains(ip))
            }
            Rules::Classical(conditions) => {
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
