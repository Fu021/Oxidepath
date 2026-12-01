use std::{error::Error, fmt, net::SocketAddr, sync::Arc};

use hickory_proto::rr::Name;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};

use super::{Server, parse_servers};
use crate::dns::hosts::DomainMap;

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

pub(super) struct Policy(DomainMap<Arc<[Server]>>);

impl RawPolicy {
    pub(super) fn compile(
        self,
        listen: Option<SocketAddr>,
    ) -> Result<Option<Policy>, Box<dyn Error>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let mut domains = DomainMap::default();
        for (patterns, addresses) in self.0 {
            let addresses = match &addresses {
                Addresses::Single(address) => std::slice::from_ref(address),
                Addresses::Multiple(addresses) => addresses.as_slice(),
            };
            let servers: Arc<[Server]> =
                parse_servers(addresses, listen, "nameserver-policy")?.into();
            for pattern in patterns.split(',') {
                let normalized = pattern.to_ascii_lowercase();
                if normalized.starts_with("rule-set:") || normalized.starts_with("geosite:") {
                    return Err(
                        format!("unsupported DNS nameserver policy selector {pattern:?}").into(),
                    );
                }
                domains
                    .insert(pattern, Arc::clone(&servers))
                    .map_err(|error| {
                        format!("invalid DNS nameserver policy pattern {pattern:?}: {error}")
                    })?;
            }
        }
        Ok(Some(Policy(domains)))
    }
}

impl Policy {
    pub(super) fn servers(&self, name: &Name) -> Option<&[Server]> {
        let domain = name.to_ascii();
        self.0
            .find(domain.trim_end_matches('.'))
            .filter(|servers| !servers.is_empty())
            .map(AsRef::as_ref)
    }
}
