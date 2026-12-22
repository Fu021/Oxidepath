use std::{error::Error, sync::Arc};

use hickory_proto::{op::Message, rr::Name};
use ipnet::IpNet;
use serde::Deserialize;

use super::{RawDnsConfig, Server};
use crate::{
    dns::{domain_set::DomainSet, record_ip},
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
        servers: Vec<Arc<Server>>,
        config: &mut RawDnsConfig,
        geodata: &Geodata,
    ) -> Result<Option<Self>, Box<dyn Error>> {
        if config.fallback.is_empty() {
            return Ok(None);
        }
        // 与 mihomo 相同，fallback 过滤条件在 DNS 其余配置之后解析。
        let filter = &mut config.fallback_filter;
        let geoip = filter
            .geoip
            .then(|| geodata.ip(&filter.geoip_code))
            .transpose()
            .map_err(|error| format!("load GeoIP dns fallback filter error, {error}"))?;
        if let Some(region) = &geoip {
            crate::rules::log_geoip(region, "dns.fallback-filter.geoip");
        }
        let networks = filter
            .ipcidr
            .iter()
            .enumerate()
            .map(|(index, value)| {
                crate::go_netip::parse_prefix(value)
                    .map_err(|error| format!("DNS FallbackIP[{index}] format error: {error}"))
            })
            .collect::<Result<Vec<IpNet>, _>>()?;
        let mut domains = DomainSet::default();
        for (index, value) in filter.domain.iter().enumerate() {
            domains
                .try_insert(value)
                .map_err(|error| format!("DNS FallbackDomain[{index}] format error: {error}"))?;
        }
        if !filter.geosite.is_empty() {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                "replace fallback-filter.geosite with nameserver-policy, it will be removed in the future",
            );
        }
        let geosites = filter
            .geosite
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let site = geodata.site(name).map_err(|error| {
                    format!("DNS FallbackGeosite[{index}] format error: {error}")
                })?;
                crate::rules::log_geosite(&site, name, "dns.fallback-filter.geosite");
                Ok::<_, String>(site)
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(Self {
            servers,
            lazy_query: config.fallback_lazy_query,
            domains: domains.finish(),
            geosites,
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

/// mihomo 在 fake-ip 黑白名单模式下把非 IP 的 fallback 地址加入过滤域名集，
/// 无法插入的地址只记一条告警。地址按 mihomo `parseNameServer` 的 `Addr` 还原。
pub(in crate::dns) fn fake_ip_seed(values: &[String]) -> DomainSet {
    let mut set = DomainSet::default();
    let mut seen = Vec::new();
    for value in values {
        let Some(key) = go_nameserver_addr(value) else {
            continue;
        };
        if seen.contains(&key) {
            continue;
        }
        if key.1.parse::<std::net::IpAddr>().is_err()
            && let Err(error) = set.try_insert(&key.1)
        {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("skip fallback nameserver in fake-ip filter: {error}"),
            );
        }
        seen.push(key);
    }
    set
}

/// mihomo 为该上游创建的客户端的 `Address()`，用于调试日志。
pub(super) fn go_client_address(value: &str) -> String {
    let Some((key, addr)) = go_nameserver_addr(value) else {
        return String::new();
    };
    match key.split_once('#').map_or("", |(net, _)| net) {
        net @ ("udp" | "tcp" | "tls") => format!("{net}://{addr}"),
        "rcode" => format!("rcode://{addr}"),
        "ts" | "tailscale" => format!("tailscale://{addr}"),
        "et" | "easytier" => format!("easytier://{addr}"),
        // DoH 与 DoQ 直接使用地址；DHCP 客户端列出取得的服务器，取得前为空。
        "dhcp" => String::new(),
        _ => addr,
    }
}

/// 返回 (网络类型与片段, 地址)，前者只用于与 mihomo 一样去重。
fn go_nameserver_addr(value: &str) -> Option<(String, String)> {
    let server = if value == "system" {
        "system://".to_owned()
    } else if value.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("udp://[{value}]")
    } else if value.contains("://") {
        value.to_owned()
    } else {
        format!("udp://{value}")
    };
    let (scheme, rest) = server.split_once("://")?;
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let (user, host) = authority
        .rsplit_once('@')
        .map_or(("", authority), |(user, host)| (user, host));
    let (net, addr) = match scheme {
        "udp" | "tcp" => (scheme, host_with_default_port(host, "53")?),
        "tls" | "quic" => (scheme, host_with_default_port(host, "853")?),
        "http" | "https" => {
            let port = if scheme == "http" { "80" } else { "443" };
            let user = if user.is_empty() {
                String::new()
            } else {
                format!("{user}@")
            };
            let addr = host_with_default_port(host, port)?;
            ("https", format!("{scheme}://{user}{addr}{path}"))
        }
        "system" => ("system", String::new()),
        "dhcp" => match &value["dhcp://".len().min(value.len())..] {
            "system" => ("system", String::new()),
            interface => ("dhcp", interface.to_owned()),
        },
        "ts" | "tailscale" | "et" | "easytier" | "rcode" => (scheme, host.to_owned()),
        _ => return None,
    };
    Some((format!("{net}#{fragment}"), addr))
}

/// Go `hostWithDefaultPort`：缺端口时补上默认端口，再按 `net.JoinHostPort` 拼回。
fn host_with_default_port(host: &str, port: &str) -> Option<String> {
    let (name, port) = if let Some(inner) = host.strip_prefix('[') {
        let (name, tail) = inner.split_once(']')?;
        match tail {
            "" => (name, port),
            tail => (name, tail.strip_prefix(':')?),
        }
    } else {
        match host.matches(':').count() {
            0 => (host, port),
            1 => host.split_once(':')?,
            _ => return None,
        }
    };
    Some(if name.contains(':') {
        format!("[{name}]:{port}")
    } else {
        format!("{name}:{port}")
    })
}

#[cfg(test)]
mod tests {
    use super::go_nameserver_addr;

    #[test]
    fn restores_reference_nameserver_addresses() {
        let addr = |value: &str| go_nameserver_addr(value).map(|(_, addr)| addr);
        assert_eq!(addr("8.8.8.8").as_deref(), Some("8.8.8.8:53"));
        assert_eq!(addr("::1").as_deref(), Some("[::1]:53"));
        assert_eq!(addr("tls://a..b").as_deref(), Some("a..b:853"));
        assert_eq!(
            addr("https://x..y/dns-query#h3=true").as_deref(),
            Some("https://x..y:443/dns-query")
        );
        assert_eq!(addr("http://i..j").as_deref(), Some("http://i..j:80"));
        assert_eq!(addr("system").as_deref(), Some(""));
        assert_eq!(addr("dhcp://system").as_deref(), Some(""));
        assert_eq!(addr("dhcp://eth0").as_deref(), Some("eth0"));
    }
}
