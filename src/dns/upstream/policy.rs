use std::{collections::HashMap, error::Error, fmt, net::SocketAddr, sync::Arc};

use hickory_proto::rr::Name;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};

use super::{Server, parse_servers};
use crate::{
    dns::{domain::lower_simple, hosts::DomainMap},
    rules::{RuleSources, geodata::GeoSite, provider::RuleProvider},
};

#[derive(Deserialize)]
#[serde(untagged)]
enum Addresses {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Default)]
pub(in crate::dns) struct RawPolicy(Vec<(String, Addresses)>);

impl<'de> Deserialize<'de> for RawPolicy {
    fn deserialize<Decoder: Deserializer<'de>>(decoder: Decoder) -> Result<Self, Decoder::Error> {
        struct PolicyVisitor;

        impl<'de> Visitor<'de> for PolicyVisitor {
            type Value = RawPolicy;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DNS nameserver policy mapping")
            }

            fn visit_map<Map: MapAccess<'de>>(self, mut map: Map) -> Result<RawPolicy, Map::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(RawPolicy(entries))
            }
        }

        decoder.deserialize_map(PolicyVisitor)
    }
}

pub(super) struct Policy(Vec<Selector>);

enum Selector {
    Domains(DomainMap<Arc<[Arc<Server>]>>),
    RuleSet {
        name: String,
        servers: Arc<[Arc<Server>]>,
    },
    GeoSite {
        site: GeoSite,
        servers: Arc<[Arc<Server>]>,
    },
}

impl RawPolicy {
    pub(super) fn compile(
        self,
        adapter: &str,
        listen: Option<SocketAddr>,
        sources: RuleSources<'_>,
        respect_rules: bool,
        prefer_h3: bool,
    ) -> Result<Option<Policy>, Box<dyn Error>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        // mihomo 先解析全部条目的上游，再按展开后的序号校验各个域名。
        let mut entries = Vec::with_capacity(self.0.len());
        for (patterns, addresses) in self.0 {
            let addresses = match &addresses {
                Addresses::Single(address) => std::slice::from_ref(address),
                Addresses::Multiple(addresses) => addresses.as_slice(),
            };
            let servers: Arc<[Arc<Server>]> = parse_servers(
                addresses,
                listen,
                "nameserver-policy",
                respect_rules,
                prefer_h3,
            )?
            .into();
            entries.push((patterns, servers));
        }
        let mut selectors = Vec::new();
        let mut domains = None;
        let mut index = 0usize;
        for (patterns, servers) in entries {
            let rule_set_list = patterns
                .split_once(':')
                .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("rule-set"))
                .map(|(_, names)| names);
            let geosite_list = patterns
                .split_once(':')
                .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("geosite"))
                .map(|(_, names)| names);
            for pattern in rule_set_list
                .or(geosite_list)
                .unwrap_or(&patterns)
                .split(',')
            {
                let position = index;
                index += 1;
                let geosite = if geosite_list.is_some() {
                    Some(pattern)
                } else if rule_set_list.is_none() {
                    pattern.strip_prefix("geosite:")
                } else {
                    None
                };
                if let Some(name) = geosite {
                    if let Some(domains) = domains.take() {
                        selectors.push(Selector::Domains(domains));
                    }
                    let site = sources.geodata.site(name)?;
                    crate::rules::log_geosite(&site, name, adapter);
                    selectors.push(Selector::GeoSite {
                        site,
                        servers: Arc::clone(&servers),
                    });
                    continue;
                }
                let rule_set = if rule_set_list.is_some() {
                    Some(pattern)
                } else {
                    pattern.strip_prefix("rule-set:")
                };
                if let Some(name) = rule_set {
                    if let Some(domains) = domains.take() {
                        selectors.push(Selector::Domains(domains));
                    }
                    let provider = sources.providers.get(name).ok_or_else(|| {
                        format!("DNS nameserver policy references unknown rule set {name:?}")
                    })?;
                    if !provider.supports_domain_matching() {
                        return Err(format!("DNS nameserver policy requires a domain or classical rule set: {name:?}").into());
                    }
                    provider.warn_partial("domain");
                    selectors.push(Selector::RuleSet {
                        name: name.to_owned(),
                        servers: Arc::clone(&servers),
                    });
                    continue;
                }
                domains
                    .get_or_insert_with(DomainMap::default)
                    .insert(pattern, Arc::clone(&servers))
                    .map_err(|error| {
                        format!(
                            "{adapter}[{position}]: invalid domain {}: {error}",
                            crate::logging::go_quote(pattern)
                        )
                    })?;
            }
        }
        selectors.extend(domains.map(Selector::Domains));
        Ok(Some(Policy(selectors)))
    }
}

impl Policy {
    pub(super) fn servers(
        &self,
        name: &Name,
        providers: &HashMap<String, RuleProvider>,
    ) -> Option<&[Arc<Server>]> {
        let name = name.to_ascii();
        let domain = name.trim_end_matches('.');
        let mut normalized = None;
        self.0.iter().find_map(|selector| match selector {
            Selector::Domains(domains) => domains
                .find(domain)
                .filter(|servers| !servers.is_empty())
                .map(AsRef::as_ref),
            Selector::RuleSet { name, servers } => (!servers.is_empty()
                && providers
                    .get(name)?
                    .matches_domain(normalized.get_or_insert_with(|| lower_simple(domain))))
            .then_some(servers.as_ref()),
            Selector::GeoSite { site, servers } => {
                (!servers.is_empty() && site.matches(domain)).then_some(servers.as_ref())
            }
        })
    }
}
