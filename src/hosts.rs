use std::{
    collections::{HashMap, HashSet},
    error::Error,
    net::{IpAddr, Ipv4Addr},
};

use rand::prelude::IndexedRandom;
use serde::Deserialize;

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

pub fn lower_simple(value: &str) -> String {
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

fn valid_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.ends_with('.')
        || pattern.chars().next().is_some_and(char::is_whitespace)
        || pattern.chars().next_back().is_some_and(char::is_whitespace)
    {
        return false;
    }
    let labels: Vec<_> = pattern.split('.').collect();
    labels.iter().enumerate().all(|(index, label)| {
        (!label.is_empty() || (index == 0 && labels.len() > 1))
            && (!label.contains('*') || *label == "*")
            && (!label.contains('+') || (*label == "+" && index == 0 && labels.len() > 1))
    })
}

pub struct Hosts {
    root: Node<HostValue>,
}

#[derive(Default)]
pub struct DomainSet {
    root: Node<()>,
}

impl DomainSet {
    pub fn parse(patterns: Vec<String>) -> Result<Self, Box<dyn Error>> {
        let mut set = Self::default();
        for pattern in patterns {
            if !set.insert(&pattern) {
                return Err(format!("invalid domain pattern {pattern:?}").into());
            }
        }
        Ok(set)
    }

    pub fn insert(&mut self, pattern: &str) -> bool {
        if !valid_pattern(pattern) {
            return false;
        }
        self.root.insert_pattern(&lower_simple(pattern), ());
        true
    }

    pub fn contains(&self, host: &str) -> bool {
        let host = lower_simple(host);
        self.root
            .search(&host.split('.').collect::<Vec<_>>())
            .is_some()
    }
}

impl Hosts {
    pub fn parse(raw: HashMap<String, RawHost>) -> Result<Self, Box<dyn Error>> {
        let mut hosts = Self {
            root: Node::default(),
        };
        hosts.root.insert_pattern(
            "localhost",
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
            if valid_pattern(&pattern) {
                hosts.root.insert_pattern(&lower_simple(&pattern), value);
            }
        }
        hosts.check_cycles(&hosts.root)?;
        Ok(hosts)
    }

    pub fn find(&self, host: &str) -> Option<&HostValue> {
        if !valid_pattern(host) || host.starts_with('.') {
            return None;
        }
        let lower = lower_simple(host);
        self.root.search(&lower.split('.').collect::<Vec<_>>())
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
