use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use rand::prelude::IndexedRandom;
use serde::Deserialize;

use super::domain::{lower_simple, validate_domain_pattern};

#[derive(Deserialize)]
#[serde(untagged)]
pub enum RawHost {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Clone)]
pub enum HostValue {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

struct Node<Value> {
    children: HashMap<String, Node<Value>>,
    value: Option<Value>,
}

impl<Value> Default for Node<Value> {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            value: None,
        }
    }
}

impl<Value> Node<Value> {
    fn insert(&mut self, labels: &[&str], value: Value) {
        let mut node = self;
        for label in labels.iter().rev() {
            node = node.children.entry((*label).to_owned()).or_default();
        }
        node.value = Some(value);
    }

    fn search<'a>(&'a self, labels: &[&str]) -> Option<&'a Value> {
        let Some((last, prefix)) = labels.split_last() else {
            return self.value.as_ref();
        };
        self.children
            .get(*last)
            .and_then(|child| child.search(prefix))
            .or_else(|| {
                if *last != "*" {
                    self.children.get("*")?.search(prefix)
                } else {
                    None
                }
            })
            .or_else(|| self.children.get("").and_then(|child| child.value.as_ref()))
    }
}

impl<Value: Clone> Node<Value> {
    fn insert_pattern(&mut self, pattern: &str, value: Value) {
        let mut labels: Vec<_> = pattern.split('.').collect();
        if labels.first() == Some(&"+") {
            self.insert(&labels[1..], value.clone());
            labels[0] = "";
        }
        self.insert(&labels, value);
    }
}

pub struct Hosts {
    root: Node<HostValue>,
    system: Option<SystemHosts>,
}

const SYSTEM_HOSTS_CACHE_TIME: Duration = Duration::from_secs(5);

struct SystemHosts {
    path: PathBuf,
    cache: Mutex<SystemHostsCache>,
}

#[derive(Default)]
struct SystemHostsCache {
    entries: HashMap<String, HostValue>,
    expires: Option<Instant>,
}

impl SystemHosts {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            cache: Mutex::new(SystemHostsCache::default()),
        }
    }

    fn find(&self, host: &str) -> Option<HostValue> {
        let mut cache = self.cache.lock().unwrap();
        if cache
            .expires
            .is_none_or(|expires| Instant::now() >= expires)
        {
            cache.entries = read_system_hosts(&self.path);
            cache.expires = Some(Instant::now() + SYSTEM_HOSTS_CACHE_TIME);
        }
        cache.entries.get(&host.to_ascii_lowercase()).cloned()
    }
}

fn read_system_hosts(path: &Path) -> HashMap<String, HostValue> {
    let mut entries = HashMap::new();
    if let Ok(contents) = fs::read_to_string(path) {
        for line in contents.lines() {
            let mut fields = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let Some(address) = fields.next().and_then(|field| field.parse::<IpAddr>().ok()) else {
                continue;
            };
            for host in fields {
                let key = host.trim_end_matches('.').to_ascii_lowercase();
                let entry = entries
                    .entry(key)
                    .or_insert_with(|| HostValue::Addresses(Vec::new()));
                if let HostValue::Addresses(addresses) = entry {
                    addresses.push(address.to_canonical());
                }
            }
        }
    }
    entries
}

#[derive(Default)]
pub struct DomainSet(DomainMap<()>);

pub(super) struct DomainMap<Value>(Node<Value>);

impl<Value> Default for DomainMap<Value> {
    fn default() -> Self {
        Self(Node::default())
    }
}

impl<Value> DomainMap<Value> {
    pub(super) fn find(&self, host: &str) -> Option<&Value> {
        let host = lower_simple(host);
        self.0.search(&host.split('.').collect::<Vec<_>>())
    }
}

impl<Value: Clone> DomainMap<Value> {
    pub(super) fn insert(&mut self, pattern: &str, value: Value) -> Result<(), String> {
        let pattern = validate_domain_pattern(pattern)?;
        self.0.insert_pattern(&pattern, value);
        Ok(())
    }
}

impl DomainSet {
    pub fn insert(&mut self, pattern: &str) -> bool {
        self.0.insert(pattern, ()).is_ok()
    }

    /// Like mihomo's `DomainSetBuilder.Insert`, failing with `invalid domain "…": reason`.
    pub(crate) fn try_insert(&mut self, pattern: &str) -> Result<(), String> {
        self.0.insert(pattern, ()).map_err(|reason| {
            format!(
                "invalid domain {}: {reason}",
                crate::logging::go_quote(pattern)
            )
        })
    }

    pub fn contains(&self, host: &str) -> bool {
        self.0.find(host).is_some()
    }
}

impl Hosts {
    pub fn parse(
        raw: HashMap<String, RawHost>,
        system_hosts: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let mut hosts = Self {
            root: Node::default(),
            system: system_hosts.then(|| SystemHosts::new("/etc/hosts")),
        };
        hosts.root.insert(
            &["localhost"],
            HostValue::Addresses(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        for (pattern, raw_value) in raw {
            let values = match raw_value {
                RawHost::Single(value) => vec![value],
                RawHost::Multiple(values) => values,
            };
            if values.is_empty() {
                return Err(format!("hosts {pattern:?}: value is empty").into());
            }
            let addresses = values
                .iter()
                .map(|value| {
                    value
                        .parse::<IpAddr>()
                        .map(|address| address.to_canonical())
                })
                .collect::<Result<Vec<_>, _>>();
            let value = match addresses {
                Ok(addresses) => HostValue::Addresses(addresses),
                Err(_) if values.len() == 1 => {
                    let domain = values[0].trim_matches('.');
                    if domain.split('.').count() < 2 {
                        return Err(format!("hosts {pattern:?}: invalid domain alias").into());
                    }
                    HostValue::Alias(domain.to_owned())
                }
                Err(_) => return Err(format!("hosts {pattern:?}: invalid IP list").into()),
            };
            match validate_domain_pattern(&pattern) {
                Ok(pattern) => hosts.root.insert_pattern(&pattern, value),
                Err(reason) => crate::logging::print(
                    crate::config::LogLevel::Warning,
                    &format!(
                        "skip invalid hosts entry: invalid domain {}: {reason}",
                        crate::logging::go_quote(&pattern)
                    ),
                ),
            }
        }
        hosts.check_cycles(&hosts.root)?;
        Ok(hosts)
    }

    pub fn find(&self, host: &str) -> Option<&HostValue> {
        if host.starts_with('.') {
            return None;
        }
        let lower = validate_domain_pattern(host).ok()?;
        self.root.search(&lower.split('.').collect::<Vec<_>>())
    }

    pub fn find_system(&self, host: &str) -> Option<HostValue> {
        self.system.as_ref()?.find(host.trim_end_matches('.'))
    }

    pub fn addresses(&self, host: &str) -> Option<Vec<IpAddr>> {
        let mut value = self.find(host);
        if value.is_none() {
            return match self.find_system(host) {
                Some(HostValue::Addresses(addresses)) => Some(addresses),
                _ => None,
            };
        }
        loop {
            match value {
                Some(HostValue::Alias(alias)) => value = self.find(alias),
                Some(HostValue::Addresses(addresses)) => return Some(addresses.clone()),
                None => return None,
            }
        }
    }

    fn check_cycles(&self, node: &Node<HostValue>) -> Result<(), Box<dyn Error>> {
        if let Some(HostValue::Alias(alias)) = node.value.as_ref() {
            let mut visited = HashSet::new();
            let mut current = alias.as_str();
            loop {
                if !visited.insert(lower_simple(current)) {
                    return Err("cycle in hosts domain aliases".into());
                }
                match self.find(current) {
                    Some(HostValue::Alias(next)) => current = next,
                    _ => break,
                }
            }
        }
        for child in node.children.values() {
            self.check_cycles(child)?;
        }
        Ok(())
    }

    pub fn resolve<'a>(&'a self, host: &'a str) -> (&'a str, Option<IpAddr>) {
        let mut value = self.find(host);
        if value.is_none()
            && let Some(HostValue::Addresses(addresses)) = self.find_system(host)
        {
            return (host, addresses.choose(&mut rand::rng()).copied());
        }
        let rule_host = if let Some(HostValue::Alias(alias)) = value {
            alias.as_str()
        } else {
            host
        };
        loop {
            match value {
                Some(HostValue::Alias(alias)) => value = self.find(alias),
                Some(HostValue::Addresses(addresses)) => {
                    return (rule_host, addresses.choose(&mut rand::rng()).copied());
                }
                None => return (rule_host, None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, net::IpAddr, thread, time::Duration};

    use super::{HostValue, SYSTEM_HOSTS_CACHE_TIME, SystemHosts};

    #[test]
    fn system_hosts_parse_aliases_and_refresh_after_cache_expiry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hosts");
        fs::write(
            &path,
            "192.0.2.4 Example.Test alias.test # comment\n::1 alias.test\ninvalid ignored.test\n",
        )
        .unwrap();
        let hosts = SystemHosts::new(&path);
        let addresses = |name| match hosts.find(name) {
            Some(HostValue::Addresses(addresses)) => addresses,
            _ => Vec::new(),
        };
        assert_eq!(
            addresses("ALIAS.TEST"),
            vec![
                "192.0.2.4".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
        assert!(addresses("ignored.test").is_empty());
        fs::write(&path, "192.0.2.9 example.test\n").unwrap();
        assert_eq!(
            addresses("example.test"),
            vec!["192.0.2.4".parse::<IpAddr>().unwrap()]
        );
        thread::sleep(SYSTEM_HOSTS_CACHE_TIME + Duration::from_millis(20));
        assert_eq!(
            addresses("example.test"),
            vec!["192.0.2.9".parse::<IpAddr>().unwrap()]
        );
        assert!(addresses("alias.test").is_empty());
    }
}
