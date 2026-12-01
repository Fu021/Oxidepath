use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use serde::Deserialize;

use super::{Binding, Protocol, access::Credentials};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Http,
    Socks,
    Mixed,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Ports {
    Number(u64),
    Text(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawListener {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    kind: Kind,
    listen: Option<String>,
    port: Option<Ports>,
    udp: Option<bool>,
    users: Option<Vec<User>>,
    #[serde(default)]
    proxy: String,
    #[serde(default)]
    rule: String,
}

pub(crate) struct NamedListener {
    pub name: Arc<str>,
    pub users: Option<Credentials>,
    pub proxy: String,
    pub rule: String,
    addresses: Vec<SocketAddr>,
    protocol: Protocol,
    udp: bool,
}

impl NamedListener {
    pub fn parse_all(listeners: Vec<RawListener>) -> Result<HashMap<Arc<str>, Arc<Self>>, String> {
        let mut named = HashMap::new();
        for (index, raw) in listeners.into_iter().enumerate() {
            let listener =
                Self::parse(raw).map_err(|error| format!("listener {index}: {error}"))?;
            let name = Arc::clone(&listener.name);
            if named.insert(name.clone(), Arc::new(listener)).is_some() {
                return Err(format!("listener {name:?} is the duplicate name"));
            }
        }
        Ok(named)
    }

    fn parse(raw: RawListener) -> Result<Self, String> {
        let address = match raw.listen.as_deref().filter(|listen| !listen.is_empty()) {
            Some(listen) => listen
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid listen address {listen:?}"))?,
            None => Ipv4Addr::UNSPECIFIED.into(),
        };
        let ports = match raw.port {
            Some(Ports::Number(port)) => vec![port as u16],
            Some(Ports::Text(text)) => parse_ports(&text)?,
            None => vec![0],
        };
        let protocol = match raw.kind {
            Kind::Http => Protocol::HttpConnect,
            Kind::Socks => Protocol::Socks5,
            Kind::Mixed => Protocol::Mixed,
        };
        Ok(Self {
            name: raw.name.into(),
            users: raw.users.map(|users| {
                Credentials::from_pairs(
                    users.into_iter().map(|user| (user.username, user.password)),
                )
            }),
            proxy: raw.proxy,
            rule: raw.rule,
            addresses: ports
                .into_iter()
                .map(|port| SocketAddr::new(address, port))
                .collect(),
            protocol,
            udp: protocol.supports_udp() && raw.udp.unwrap_or(true),
        })
    }

    pub fn bindings(&self) -> impl Iterator<Item = Binding> + '_ {
        self.addresses.iter().map(|&address| Binding {
            address,
            protocol: self.protocol,
            udp: self.udp,
            name: Some(Arc::clone(&self.name)),
        })
    }

    pub fn binds(&self, address: SocketAddr, udp: bool) -> bool {
        (!udp || self.udp) && self.addresses.contains(&address)
    }
}

fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let text = text.trim();
    if text.is_empty() || text == "*" {
        return Ok(vec![0]);
    }
    let ranges = text.split([',', '/']);
    if ranges.clone().count() > 28 {
        return Err("too many port ranges".into());
    }
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for range in ranges.filter(|range| !range.is_empty()) {
        let range = range.trim();
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let parse = |value: &str| {
            let value = value.trim_matches(['[', ']', ' ']);
            value
                .parse::<u64>()
                .map(|port| port as u16)
                .map_err(|_| format!("invalid port range {range:?}"))
        };
        let (start, end) = if range.is_empty() {
            (0, 0)
        } else {
            (parse(start)?, parse(end)?)
        };
        ports.extend((start.min(end)..=start.max(end)).filter(|port| seen.insert(*port)));
    }
    if ports.is_empty() {
        ports.push(0);
    }
    Ok(ports)
}
