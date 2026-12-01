use std::{error::Error, net::SocketAddr};

use hickory_proto::{op::Message, rr::Name};
use ipnet::IpNet;
use serde::Deserialize;

use super::{RawDnsConfig, Server, parse_servers};
use crate::dns::{hosts::DomainSet, record_ip};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(in crate::dns) struct RawFallbackFilter {
    geoip: bool,
    geoip_code: String,
    geosite: Vec<String>,
    ipcidr: Vec<String>,
    domain: Vec<String>,
}

impl Default for RawFallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".to_owned(),
            geosite: Vec::new(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
        }
    }
}

pub(super) struct Fallback {
    pub(super) servers: Vec<Server>,
    pub(super) lazy_query: bool,
    domains: DomainSet,
    networks: Vec<IpNet>,
}

impl Fallback {
    pub(super) fn parse(
        config: &mut RawDnsConfig,
        listen: Option<SocketAddr>,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        if config.fallback.is_empty() {
            return Ok(None);
        }
        let servers = parse_servers(&config.fallback, listen, "fallback")?;
        let filter = &mut config.fallback_filter;
        if filter.geoip {
            return Err(format!(
                "dns.fallback-filter.geoip is unavailable for {:?}; set geoip: false",
                filter.geoip_code,
            )
            .into());
        }
        if !filter.geosite.is_empty() {
            return Err("dns.fallback-filter.geosite is unavailable".into());
        }
        let networks = filter
            .ipcidr
            .iter()
            .map(|value| {
                value.parse().map_err(|error| {
                    format!("invalid dns.fallback-filter.ipcidr {value:?}: {error}")
                })
            })
            .collect::<Result<Vec<IpNet>, _>>()?;
        Ok(Some(Self {
            servers,
            lazy_query: config.fallback_lazy_query,
            domains: DomainSet::parse(std::mem::take(&mut filter.domain))?,
            networks: IpNet::aggregate(&networks),
        }))
    }

    pub(super) fn matches_domain(&self, name: &Name) -> bool {
        self.domains.contains(name.to_ascii().trim_end_matches('.'))
    }

    pub(super) fn accepts_primary(&self, response: &Message) -> bool {
        let mut addresses = response.answers.iter().filter_map(record_ip).peekable();
        addresses.peek().is_some()
            && addresses.all(|address| {
                self.networks
                    .iter()
                    .all(|network| !network.contains(&address))
            })
    }
}
