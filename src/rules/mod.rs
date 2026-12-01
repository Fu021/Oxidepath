mod logical;
pub(crate) mod provider;

use std::{
    collections::{HashMap, HashSet},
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
    outbound::{Outbounds, Policy, Selection, SelectionContext},
    ranges::U16Ranges,
    tunnel::{Network, RouteSource},
};

use logical::{Logical, Operator, parse_children};
use provider::{RuleProvider, Rules};

pub struct Decision {
    pub selection: Selection,
    pub rule: Option<(&'static str, String)>,
    pub destination: Option<IpAddr>,
}

pub enum Condition {
    Any,
    Port {
        kind: PortKind,
        ranges: U16Ranges,
        payload: String,
    },
    Network(Network),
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

pub enum PortKind {
    Destination,
    Source,
    Inbound,
}

enum Match {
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

impl Condition {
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
            "DST-PORT" | "SRC-PORT" | "IN-PORT" => {
                let ranges = U16Ranges::parse(payload)?;
                if ranges.is_empty() {
                    return Err("missing port range".into());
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
            Self::Port { kind, ranges, .. } => ranges.contains(match (kind, swap) {
                (PortKind::Destination, false) | (PortKind::Source, true) => flow.port,
                (PortKind::Source, false) | (PortKind::Destination, true) => {
                    flow.source.address.port()
                }
                (PortKind::Inbound, _) => flow.source.inbound_port,
            }),
            Self::Network(network) => *network == flow.network,
            Self::Domain(_) | Self::DomainSuffix(_) | Self::DomainKeyword(_) => {
                self.matches_domain(flow.host)
            }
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

    fn matches_domain(&self, host: &str) -> bool {
        match self {
            Self::Domain(expected) => host == expected,
            Self::DomainSuffix(suffix) => {
                host == suffix
                    || host
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Self::DomainKeyword(keyword) => host.contains(keyword),
            _ => false,
        }
    }
}

impl Match {
    fn description(&self) -> (&'static str, String) {
        match self {
            Self::Condition(condition) => condition.description(),
            Self::RuleSet { name, .. } => ("RuleSet", name.clone()),
            Self::Logical(logical) => logical.description(),
            Self::SubRule { payload, .. } => ("SubRules", payload.clone()),
        }
    }

    fn parse(
        kind: &str,
        payload: &str,
        parameters: &[&str],
        providers: &HashMap<String, RuleProvider>,
    ) -> Result<Self, Box<dyn Error>> {
        if payload.is_empty() {
            return Err("missing rule payload".into());
        }
        if let Some(operator) = Operator::from_kind(kind) {
            return Ok(Self::Logical(Logical::parse(operator, payload, providers)?));
        }
        Ok(match kind {
            "SUB-RULE" => {
                let mut children = parse_children(payload, providers)?;
                if children.len() != 1 {
                    return Err("SUB-RULE requires one condition".into());
                }
                Self::SubRule {
                    condition: Box::new(children.remove(0)),
                    payload: payload.to_owned(),
                }
            }
            "RULE-SET" => {
                if !providers.contains_key(payload) {
                    return Err(format!("rule set [{payload}] not found").into());
                }
                Self::RuleSet {
                    name: payload.to_owned(),
                    source: parameters.contains(&"src"),
                    no_resolve: parameters.contains(&"no-resolve"),
                }
            }
            _ => Self::Condition(Condition::parse(kind, payload, parameters)?),
        })
    }

    async fn matches(&self, flow: &mut RuleContext<'_>) -> bool {
        match self {
            Self::Condition(condition) => condition.matches(flow, false, true).await,
            Self::RuleSet {
                name,
                source,
                no_resolve,
            } => {
                let rules = flow.config.rule_providers[name].rules();
                flow.matches_set(&rules, *source, !source && !no_resolve)
                    .await
            }
            Self::Logical(logical) => logical.matches(flow).await,
            Self::SubRule { condition, .. } => Box::pin(condition.matches(flow)).await,
        }
    }
}

impl Rule {
    fn parse(
        text: &str,
        providers: &HashMap<String, RuleProvider>,
        outbounds: &Outbounds,
    ) -> Result<Self, Box<dyn Error>> {
        let fields = text.split(',').map(str::trim).collect::<Vec<_>>();
        let kind = fields[0].to_ascii_uppercase();
        let (condition, target) = match kind.as_str() {
            "MATCH" => (
                Match::Condition(Condition::Any),
                *fields.get(1).ok_or("missing target")?,
            ),
            "AND" | "OR" | "NOT" | "SUB-RULE" => {
                let (&target, payload) = fields[1..].split_last().ok_or("missing target")?;
                let condition = Match::parse(&kind, &payload.join(","), &[], providers)?;
                (condition, target)
            }
            _ => {
                let payload = *fields.get(1).ok_or("missing rule payload")?;
                let target = *fields.get(2).ok_or("missing target")?;
                let condition = Match::parse(&kind, payload, &fields[3..], providers)?;
                (condition, target)
            }
        };
        if target.is_empty()
            || (!matches!(condition, Match::SubRule { .. }) && !outbounds.contains(target))
        {
            return Err(format!("unsupported policy {target:?}").into());
        }
        Ok(Self {
            condition,
            policy: target.to_owned(),
            stats: Mutex::default(),
        })
    }

    fn sub_rule_target(&self) -> Option<&str> {
        matches!(self.condition, Match::SubRule { .. }).then_some(&self.policy)
    }

    async fn matching_selection(&self, flow: &mut RuleContext<'_>) -> Option<Selection> {
        if !self.condition.matches(flow).await {
            return None;
        }
        let outbounds = &flow.config.outbounds;
        let Some(target) = self.sub_rule_target() else {
            return Some(outbounds.resolve(&self.policy, flow.selection_context()));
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
                pending.push(tables[target].0.iter());
            } else {
                let selection = outbounds.resolve(&rule.policy, flow.selection_context());
                if !matches!(selection.policy, Policy::PassRule) {
                    return Some(selection);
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
        providers: &HashMap<String, RuleProvider>,
        outbounds: &Outbounds,
    ) -> Result<(Self, HashMap<String, Self>), String> {
        let main = Self::parse(main, providers, outbounds)?;
        let tables = sub_rules
            .into_iter()
            .map(|(name, rules)| {
                if name.is_empty() {
                    return Err("sub-rule name is empty".into());
                }
                let table = Self::parse(&rules, providers, outbounds)
                    .map_err(|error| format!("sub-rules[{name}]: {error}"))?;
                Ok((name, table))
            })
            .collect::<Result<HashMap<_, _>, String>>()?;
        for target in main.0.iter().filter_map(Rule::sub_rule_target) {
            if !tables.contains_key(target) && !outbounds.contains(target) {
                return Err(format!("sub-rule {target:?} not found"));
            }
        }
        Self::validate_sub_rule_graph(&tables)?;
        Ok((main, tables))
    }

    fn parse(
        texts: &[String],
        providers: &HashMap<String, RuleProvider>,
        outbounds: &Outbounds,
    ) -> Result<Self, String> {
        texts
            .iter()
            .map(|text| {
                Rule::parse(text, providers, outbounds)
                    .map_err(|error| format!("rule {text:?}: {error}"))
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
                if !visiting.insert(name) {
                    return Err(format!("sub-rule cycle involving {name:?}"));
                }
                let table = tables
                    .get(name)
                    .ok_or_else(|| format!("sub-rule {name:?} not found"))?;
                pending.push((name, true));
                pending.extend(
                    table
                        .0
                        .iter()
                        .filter_map(Rule::sub_rule_target)
                        .map(|target| (target, false)),
                );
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
        let mut flow = RuleContext {
            config,
            resolver,
            host,
            port,
            source,
            network,
            destination,
            attempted: destination.is_some(),
        };
        match config.settings().mode {
            Mode::Direct => {}
            Mode::Global => {
                return Decision {
                    selection: config.outbounds.resolve("GLOBAL", flow.selection_context()),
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
                    let matched = rule.matching_selection(&mut flow).await;
                    let mut stats = rule.stats.lock().unwrap();
                    if let Some(selection) = matched {
                        stats.hit_count += 1;
                        stats.hit_at = Some(SystemTime::now());
                        if matches!(selection.policy, Policy::Pass)
                            || (matches!(network, Network::Udp) && !selection.udp)
                        {
                            continue;
                        }
                        return Decision {
                            selection,
                            rule: Some(rule.condition.description()),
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
    network: Network,
    destination: Option<IpAddr>,
    attempted: bool,
}

impl RuleContext<'_> {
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
