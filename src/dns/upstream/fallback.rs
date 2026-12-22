use std::{error::Error, net::SocketAddr, sync::Arc};

use hickory_proto::{op::Message, rr::Name};
use ipnet::IpNet;
use serde::Deserialize;

use super::{RawDnsConfig, Server, parse_servers};
use crate::{
    dns::{hosts::DomainSet, record_ip},
    rules::geodata::{GeoIp, GeoSite, Geodata, is_lan},
};

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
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
    pub(super) servers: Vec<Arc<Server>>,
    pub(super) lazy_query: bool,
    domains: DomainSet,
    geosites: Vec<GeoSite>,
    geoip: Option<GeoIp>,
    networks: Vec<IpNet>,
}

impl Fallback {
    pub(super) fn parse(
        config: &mut RawDnsConfig,
        listen: Option<SocketAddr>,
        geodata: &Geodata,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        if config.fallback.is_empty() {
            return Ok(None);
        }
        let servers = parse_servers(
            &config.fallback,
            listen,
            "fallback",
            config.respect_rules,
            config.prefer_h3,
        )?;
        let filter = &mut config.fallback_filter;
        let geoip = filter
            .geoip
            .then(|| geodata.ip(&filter.geoip_code))
            .transpose()
            .map_err(|error| format!("dns.fallback-filter.geoip: {error}"))?;
        if let Some(region) = &geoip {
            crate::rules::log_geoip(region, "dns.fallback-filter.geoip");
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
        let domains = DomainSet::parse(std::mem::take(&mut filter.domain))?;
        if !filter.geosite.is_empty() {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                "replace fallback-filter.geosite with nameserver-policy, it will be removed in the future",
            );
        }
        Ok(Some(Self {
            servers,
            lazy_query: config.fallback_lazy_query,
            domains,
            geosites: filter
                .geosite
                .iter()
                .map(|name| {
                    let site = geodata.site(name)?;
                    crate::rules::log_geosite(&site, name, "dns.fallback-filter.geosite");
                    Ok::<_, Box<dyn Error>>(site)
                })
                .collect::<Result<_, _>>()?,
            geoip,
            networks: IpNet::aggregate(&networks),
        }))
    }

    pub(super) fn matches_domain(&self, name: &Name) -> bool {
        let name = name.to_ascii();
        let host = name.trim_end_matches('.');
        self.domains.contains(host) || self.geosites.iter().any(|site| site.matches(host))
    }

    pub(super) fn accepts_primary(&self, response: &Message) -> bool {
        let mut addresses = response.answers.iter().filter_map(record_ip).peekable();
        addresses.peek().is_some()
            && addresses.all(|address| {
                self.networks
                    .iter()
                    .all(|network| !network.contains(&address))
                    && self
                        .geoip
                        .as_ref()
                        .is_none_or(|region| is_lan(address) || region.matches(address))
            })
    }
}
