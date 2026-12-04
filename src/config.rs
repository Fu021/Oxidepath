use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, RwLock},
};

use futures_util::future::join_all;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::net::lookup_host;

use crate::{
    dns::{
        DnsConfig, RawDnsConfig, Resolver,
        hosts::{Hosts, RawHost},
    },
    inbound::{
        Binding, Protocol,
        access::{Access, Lan},
        named::{NamedListener, RawListener},
    },
    outbound::{GroupOptions, Outbounds, RawOutbound, RawProvider as RawProxyProvider},
    rules::{
        RuleTable,
        provider::{RawProvider, RuleProvider},
    },
};

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Direct,
    Global,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Silent,
    Error,
    Warning,
    #[default]
    Info,
    Debug,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct RawConfig {
    port: u16,
    socks_port: u16,
    mixed_port: u16,
    listeners: Vec<RawListener>,
    allow_lan: bool,
    bind_address: Option<String>,
    lan_allowed_ips: Option<Vec<IpNet>>,
    lan_disallowed_ips: Vec<IpNet>,
    skip_auth_prefixes: Vec<IpNet>,
    authentication: Vec<String>,
    mode: Mode,
    log_level: LogLevel,
    rules: Vec<String>,
    sub_rules: HashMap<String, Vec<String>>,
    proxies: Vec<RawOutbound>,
    proxy_groups: Vec<GroupOptions>,
    proxy_providers: HashMap<String, RawProxyProvider>,
    profile: RawProfile,
    rule_providers: HashMap<String, RawProvider>,
    etag_support: Option<bool>,
    hosts: HashMap<String, RawHost>,
    dns: RawDnsConfig,
    ipv6: Option<bool>,
    external_controller: String,
    secret: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawProfile {
    store_selected: Option<bool>,
    store_fake_ip: Option<bool>,
}

pub struct Config {
    pub listeners: Vec<(SocketAddr, Protocol)>,
    pub named_listeners: HashMap<Arc<str>, Arc<NamedListener>>,
    pub inbound: Access,
    pub hosts: Hosts,
    pub dns: Option<DnsConfig>,
    pub controller: Option<SocketAddr>,
    pub secret: String,
    pub rule_providers: HashMap<String, RuleProvider>,
    pub rules: RuleTable,
    pub sub_rules: HashMap<String, RuleTable>,
    pub outbounds: Outbounds,
    settings: RwLock<Settings>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Settings {
    pub(crate) mode: Mode,
    log_level: LogLevel,
    ipv6: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SettingsPatch {
    mode: Option<Mode>,
    log_level: Option<LogLevel>,
    ipv6: Option<bool>,
}

impl Config {
    pub fn parse(input: &str, directory: &Path) -> Result<Self, Box<dyn Error>> {
        let raw: RawConfig = serde_saphyr::from_str(input)?;
        let lan = Lan {
            enabled: raw.allow_lan,
            bind_address: raw.bind_address.unwrap_or_else(|| "*".to_owned()),
            allowed: raw.lan_allowed_ips,
            denied: raw.lan_disallowed_ips,
            skip_auth: raw.skip_auth_prefixes,
        };
        let address = lan.address()?;
        let inbound = Access::new(lan, raw.authentication);
        let listeners = [
            (raw.port, Protocol::HttpConnect),
            (raw.socks_port, Protocol::Socks5),
            (raw.mixed_port, Protocol::Mixed),
        ]
        .into_iter()
        .filter(|(port, _)| *port != 0)
        .map(|(port, protocol)| (SocketAddr::new(address, port), protocol))
        .collect();
        let etag_support = raw.etag_support.unwrap_or(true);
        let rule_providers = raw
            .rule_providers
            .into_iter()
            .map(|(name, provider)| {
                let provider = RuleProvider::parse(provider, directory, etag_support)
                    .map_err(|error| format!("rule provider {name:?}: {error}"))?;
                Ok::<_, String>((name, provider))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        let outbounds = Outbounds::parse(
            raw.proxies,
            raw.proxy_groups,
            raw.proxy_providers,
            directory,
            raw.profile.store_selected.unwrap_or(true),
            etag_support,
        )?;
        let (rules, sub_rules) =
            RuleTable::parse_tables(&raw.rules, raw.sub_rules, &rule_providers, &outbounds)?;
        let ipv6 = raw.ipv6.unwrap_or(true);
        let controller = if raw.external_controller.is_empty() {
            None
        } else {
            let address: SocketAddr = raw.external_controller.parse()?;
            if !address.ip().is_loopback() {
                return Err("external-controller must be a loopback address in this alpha".into());
            }
            Some(address)
        };
        Ok(Self {
            listeners,
            named_listeners: NamedListener::parse_all(raw.listeners, directory)?,
            inbound,
            hosts: Hosts::parse(raw.hosts)?,
            dns: raw.dns.parse(
                ipv6,
                &rule_providers,
                directory,
                raw.profile.store_fake_ip.unwrap_or(false),
            )?,
            controller,
            secret: raw.secret,
            rule_providers,
            rules,
            sub_rules,
            outbounds,
            settings: RwLock::new(Settings {
                mode: raw.mode,
                log_level: raw.log_level,
                ipv6,
            }),
        })
    }

    pub fn inbound_bindings(&self) -> impl Iterator<Item = Binding> + '_ {
        self.listeners
            .iter()
            .map(|&(address, protocol)| Binding::default_listener(address, protocol))
            .chain(
                self.named_listeners
                    .values()
                    .flat_map(|listener| listener.bindings()),
            )
    }

    pub fn listens_on(&self, address: SocketAddr, udp: bool) -> bool {
        self.listeners
            .iter()
            .any(|(local, protocol)| *local == address && (!udp || protocol.supports_udp()))
            || self
                .named_listeners
                .values()
                .any(|listener| listener.binds(address, udp))
            || self.dns.as_ref().and_then(|dns| dns.listen) == Some(address)
    }

    pub fn settings(&self) -> Settings {
        *self.settings.read().unwrap()
    }

    pub fn log_level(&self) -> LogLevel {
        self.settings().log_level
    }

    pub fn restore_proxy_selection(&self) {
        if let Err(error) = self.outbounds.restore_selection()
            && self.log_level() >= LogLevel::Warning
        {
            eprintln!("oxidepath: read proxy selection: {error}");
        }
    }

    pub async fn initialize_rule_providers(&self) {
        join_all(
            self.rule_providers
                .iter()
                .map(|(name, provider)| async move {
                    if let Err(error) = provider.initialize().await
                        && self.log_level() >= LogLevel::Warning
                    {
                        eprintln!("oxidepath: rule provider {name:?}: {error}");
                    }
                }),
        )
        .await;
    }

    pub async fn initialize_proxy_providers(&self) {
        join_all(
            self.outbounds
                .providers
                .values()
                .map(|provider| async move {
                    if let Err(error) = provider.initialize().await
                        && self.log_level() >= LogLevel::Warning
                    {
                        eprintln!("oxidepath: proxy provider {:?}: {error}", provider.name);
                    }
                }),
        )
        .await;
    }

    pub fn patch(&self, patch: SettingsPatch) {
        let mut settings = self.settings.write().unwrap();
        if let Some(mode) = patch.mode {
            settings.mode = mode;
        }
        if let Some(log_level) = patch.log_level {
            settings.log_level = log_level;
        }
        if let Some(ipv6) = patch.ipv6 {
            settings.ipv6 = ipv6;
        }
    }

    pub async fn lookup(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        self.lookup_addresses(host, port, resolver, false).await
    }

    pub async fn lookup_proxy(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        self.lookup_addresses(host, port, resolver, true).await
    }

    async fn lookup_addresses(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
        proxy: bool,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
        }
        let ipv6 = self.settings().ipv6;
        if let Some((dns, resolver)) = self.dns.as_ref().zip(resolver) {
            let addresses = resolver
                .lookup(host, dns, &self.rule_providers, ipv6, proxy)
                .await;
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect());
        }
        Ok(lookup_host((host, port))
            .await?
            .map(|address| SocketAddr::new(address.ip().to_canonical(), address.port()))
            .filter(|address| ipv6 || address.is_ipv4())
            .collect())
    }
}
