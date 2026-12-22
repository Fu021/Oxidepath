//! 嗅探、fake-ip 过滤等配置中的域名和地址列表，按 mihomo `parseDomain` 与 `parseIPCIDR` 解析，
//! 报错文本与之相同。

use std::{collections::HashMap, net::IpAddr};

use ipnet::IpNet;

use super::{
    RuleSources,
    geodata::{GeoIp, GeoSite},
    provider::RuleProvider,
};
use crate::dns::domain_set::DomainSet;

#[derive(Default)]
pub(crate) struct DomainList {
    pub(crate) patterns: DomainSet,
    pub(crate) rule_sets: Vec<String>,
    pub(crate) sites: Vec<GeoSite>,
}

impl DomainList {
    /// `patterns` 可预先放入条目，例如 fake-ip 过滤中的 fallback 地址。
    pub(crate) fn parse(
        values: &[String],
        mut patterns: DomainSet,
        adapter: &str,
        sources: RuleSources<'_>,
    ) -> Result<Self, String> {
        let mut list = Self::default();
        for (index, value) in values.iter().enumerate() {
            let quoted = || format!("{adapter}[{index}] {}", crate::logging::go_quote(value));
            match prefixed(value) {
                Some(("geosite", names)) => {
                    for name in names.split(',') {
                        let site = sources
                            .geodata
                            .site(name)
                            .map_err(|error| format!("{}: {error}", quoted()))?;
                        super::log_geosite(&site, name, adapter);
                        list.sites.push(site);
                    }
                }
                Some(("rule-set", names)) => {
                    for name in names.split(',') {
                        rule_set(name, "domain", sources)
                            .map_err(|error| format!("{}: {error}", quoted()))?;
                        list.rule_sets.push(name.to_owned());
                    }
                }
                _ => patterns
                    .try_insert(value)
                    .map_err(|error| format!("{adapter}[{index}]: {error}"))?,
            }
        }
        list.patterns = patterns.finish();
        Ok(list)
    }

    pub(crate) fn matches(&self, host: &str, providers: &HashMap<String, RuleProvider>) -> bool {
        !host.is_empty()
            && (self.patterns.contains(host)
                || self.sites.iter().any(|site| site.matches(host))
                || self
                    .rule_sets
                    .iter()
                    .any(|name| providers[name].matches_domain(host)))
    }
}

#[derive(Default)]
pub(crate) struct AddressList {
    pub(crate) networks: Vec<IpNet>,
    pub(crate) regions: Vec<GeoIp>,
    pub(crate) rule_sets: Vec<String>,
}

impl AddressList {
    pub(crate) fn parse(
        values: &[String],
        adapter: &str,
        sources: RuleSources<'_>,
    ) -> Result<Self, String> {
        let mut list = Self::default();
        for value in values {
            match prefixed(value) {
                Some(("geoip", names)) => {
                    for name in names.split(',') {
                        let region = sources
                            .geodata
                            .ip(name)
                            .map_err(|error| error.to_string())?;
                        super::log_geoip(&region, adapter);
                        list.regions.push(region);
                    }
                }
                Some(("rule-set", names)) => {
                    for name in names.split(',') {
                        rule_set(name, "ipcidr", sources)?;
                        list.rule_sets.push(name.to_owned());
                    }
                }
                _ => list.networks.push(crate::go_netip::parse_prefix(value)?),
            }
        }
        list.networks = IpNet::aggregate(&list.networks);
        Ok(list)
    }

    pub(crate) fn matches(&self, ip: IpAddr, providers: &HashMap<String, RuleProvider>) -> bool {
        self.networks.iter().any(|network| network.contains(&ip))
            || self.regions.iter().any(|region| region.matches(ip))
            || self
                .rule_sets
                .iter()
                .any(|name| providers[name].matches_ip(ip))
    }
}

/// `geosite:`、`geoip:` 或 `rule-set:` 前缀（不区分大小写）及其后到下一个冒号为止的名称表。
fn prefixed(value: &str) -> Option<(&'static str, &str)> {
    let mut fields = value.split(':');
    let prefix = fields.next()?;
    let names = fields.next()?;
    ["geosite", "geoip", "rule-set"]
        .into_iter()
        .find(|kind| prefix.eq_ignore_ascii_case(kind))
        .map(|kind| (kind, names))
}

/// mihomo `parseDomainRuleSet` / `parseIPRuleSet`。
fn rule_set(name: &str, expect: &str, sources: RuleSources<'_>) -> Result<(), String> {
    let provider = sources
        .providers
        .get(name)
        .ok_or_else(|| format!("not found rule-set: {name}"))?;
    let supported = if expect == "domain" {
        provider.supports_domain_matching()
    } else {
        provider.supports_ip_matching()
    };
    if !supported {
        return Err(format!(
            "rule provider type error, expect {expect},actual {}",
            provider.behavior_name()
        ));
    }
    provider.warn_partial(if expect == "domain" { "domain" } else { "ip" });
    Ok(())
}
