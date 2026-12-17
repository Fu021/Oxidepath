use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
};

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    dns::{
        DnsConfig, Lookup, RawDnsConfig, Resolver,
        hosts::{Hosts, RawHost},
    },
    egress,
    inbound::{
        Binding, Protocol,
        access::{Access, DefaultListeners, Lan, ListenerPatch},
        legacy,
        named::{NamedListener, RawListener},
        tcp_options::TcpOptions,
        tunnel::{RawTunnel, Tunnel},
    },
    outbound::{GroupOptions, Outbounds, RawOutbound, RawProvider as RawProxyProvider},
    process::FindMode,
    rules::{
        RuleSources, RuleTable,
        geodata::{Geodata, Urls},
        provider::{RawProvider, RuleProvider},
    },
    tunnel::statistics::Manager,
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
    redir_port: i64,
    tproxy_port: i64,
    listeners: Vec<RawListener>,
    tunnels: Vec<RawTunnel>,
    #[cfg(target_os = "linux")]
    tun: crate::inbound::tun::RawTun,
    find_process_mode: FindMode,
    allow_lan: bool,
    #[serde(deserialize_with = "yaml_bool")]
    inbound_tfo: bool,
    #[serde(deserialize_with = "yaml_bool")]
    inbound_mptcp: bool,
    bind_address: Option<String>,
    #[serde(default = "default_lan_allowed_ips")]
    lan_allowed_ips: Option<Vec<IpNet>>,
    lan_disallowed_ips: Option<Vec<IpNet>>,
    skip_auth_prefixes: Option<Vec<IpNet>>,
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
    geodata_mode: Option<bool>,
    #[serde(rename = "geodata-loader")]
    _geodata_loader: String,
    #[serde(rename = "geosite-matcher")]
    _geosite_matcher: String,
    geox_url: Urls,
    geo_auto_update: bool,
    geo_update_interval: Option<i64>,
    etag_support: Option<bool>,
    global_ua: Option<String>,
    global_client_fingerprint: Option<String>,
    #[serde(deserialize_with = "yaml_bool")]
    unified_delay: bool,
    #[serde(deserialize_with = "yaml_bool")]
    tcp_concurrent: bool,
    keep_alive_idle: i64,
    keep_alive_interval: i64,
    #[serde(deserialize_with = "yaml_bool")]
    disable_keep_alive: bool,
    interface_name: String,
    routing_mark: i64,
    sniffer: crate::tunnel::sniffer::RawSniffer,
    hosts: HashMap<String, RawHost>,
    dns: RawDnsConfig,
    ipv6: Option<bool>,
    external_controller: String,
    external_controller_tls: String,
    external_controller_unix: Option<PathBuf>,
    external_controller_routing_mark: i64,
    external_controller_cors: CorsSettings,
    external_doh_server: String,
    external_ui: Option<PathBuf>,
    external_ui_name: Option<PathBuf>,
    external_ui_url: Option<String>,
    secret: String,
    tls: crate::controller::tls::Material,
    experimental: RawExperimental,
    ss_config: String,
    vmess_config: String,
    tuic_server: legacy::TuicServer,
    ntp: crate::ntp::Settings,
    #[serde(rename = "iptables")]
    iptables: crate::iptables::Settings,
    #[serde(rename = "clash-for-android")]
    _clash_for_android: RawClashForAndroid,
    #[serde(rename = "external-controller-pipe")]
    _external_controller_pipe: String,
}

// mihomo accepts these sections on every platform. Oxidepath parses them
// for compatibility.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
#[allow(dead_code)]
struct RawClashForAndroid {
    append_system_dns: bool,
    ui_subtitle_pattern: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct RawExperimental {
    #[serde(rename = "fingerprints")]
    _fingerprints: Vec<String>,
    #[serde(rename = "quic-go-disable-gso")]
    _quic_go_disable_gso: bool,
    #[serde(rename = "quic-go-disable-ecn")]
    _quic_go_disable_ecn: bool,
    dialer_ip4p_convert: bool,
}

pub(crate) const DEFAULT_USER_AGENT: &str = "clash.meta/v1.19.34";

fn yaml_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    struct Bool;

    impl<'de> de::Visitor<'de> for Bool {
        type Value = bool;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a YAML boolean or null")
        }

        fn visit_bool<E: de::Error>(self, value: bool) -> Result<bool, E> {
            Ok(value)
        }

        fn visit_unit<E: de::Error>(self) -> Result<bool, E> {
            Ok(false)
        }
    }

    deserializer.deserialize_any(Bool)
}

fn default_lan_allowed_ips() -> Option<Vec<IpNet>> {
    Some(vec![
        ipnet::Ipv4Net::default().into(),
        ipnet::Ipv6Net::default().into(),
    ])
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct CorsSettings {
    pub(crate) allow_origins: Vec<String>,
    pub(crate) allow_private_network: bool,
}

impl Default for CorsSettings {
    fn default() -> Self {
        Self {
            allow_origins: vec!["*".to_owned()],
            allow_private_network: true,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawProfile {
    store_selected: Option<bool>,
    store_fake_ip: Option<bool>,
}

pub struct Config {
    pub(crate) active_named: OnceLock<Vec<Binding>>,
    pub named_listeners: HashMap<Arc<str>, Arc<NamedListener>>,
    pub(crate) legacy: RwLock<legacy::State>,
    pub(crate) ntp: crate::ntp::Settings,
    pub(crate) iptables: crate::iptables::Plan,
    pub(crate) tunnels: Vec<Tunnel>,
    #[cfg(target_os = "linux")]
    pub(crate) tun: RwLock<crate::inbound::tun::Config>,
    pub inbound: Access,
    pub(crate) inbound_tcp: TcpOptions,
    pub hosts: Arc<Hosts>,
    pub dns: Option<DnsConfig>,
    pub(crate) sniffer: crate::tunnel::sniffer::Sniffer,
    pub controller: Option<String>,
    pub(crate) controller_tls: Option<crate::controller::tls::Endpoint>,
    pub(crate) controller_unix: Option<PathBuf>,
    pub(crate) controller_routing_mark: u32,
    pub(crate) controller_cors: CorsSettings,
    pub(crate) controller_doh: String,
    pub(crate) controller_ui: Option<PathBuf>,
    pub(crate) controller_ui_update: crate::controller::ui::update::Update,
    pub secret: String,
    pub(crate) geodata: Geodata,
    pub(crate) geo_auto_update: bool,
    pub(crate) geo_update_interval: i64,
    pub(crate) etag_support: bool,
    pub(crate) global_ua: String,
    pub(crate) unified_delay: bool,
    pub(crate) connection_manager: Option<Arc<Manager>>,
    custom_roots: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    dialing: RwLock<egress::Defaults>,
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
    pub(crate) find_process_mode: FindMode,
    log_level: LogLevel,
    pub(crate) ipv6: bool,
    pub(crate) sniffing: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SettingsPatch {
    #[serde(flatten)]
    pub(crate) listeners: ListenerPatch,
    #[serde(flatten)]
    pub(crate) legacy: legacy::Patch,
    #[cfg(target_os = "linux")]
    pub(crate) tun: Option<crate::inbound::tun::Patch>,
    mode: Option<Mode>,
    find_process_mode: Option<FindMode>,
    log_level: Option<LogLevel>,
    ipv6: Option<bool>,
    sniffing: Option<bool>,
    tcp_concurrent: Option<bool>,
    interface_name: Option<String>,
}

#[derive(Default)]
pub(crate) struct ControllerOverrides {
    pub address: Option<String>,
    pub tls_address: Option<String>,
    pub unix_path: Option<PathBuf>,
    pub ui_path: Option<PathBuf>,
    pub routing_mark: Option<i64>,
    pub secret: Option<String>,
}

impl Config {
    pub(crate) fn parse_with_geodata(
        input: &str,
        directory: &Path,
        geodata: Geodata,
        overrides: Option<&ControllerOverrides>,
    ) -> Result<Self, Box<dyn Error>> {
        let input = crate::age::decrypt(input.as_bytes(), &[])
            .map_err(|error| format!("decrypt config error: {error}"))?;
        let input = std::str::from_utf8(&input)?;
        let mut raw: RawConfig = serde_saphyr::from_str(input)?;
        if let Some(overrides) = overrides {
            if let Some(address) = &overrides.address {
                raw.external_controller.clone_from(address);
            }
            if let Some(address) = &overrides.tls_address {
                raw.external_controller_tls.clone_from(address);
            }
            if overrides.unix_path.is_some() {
                raw.external_controller_unix
                    .clone_from(&overrides.unix_path);
            }
            if let Some(secret) = &overrides.secret {
                raw.secret.clone_from(secret);
            }
            if let Some(mark) = overrides.routing_mark {
                raw.external_controller_routing_mark = mark;
            }
        }
        let mut config = Self::from_raw(raw, directory, geodata)?;
        if let Some(path) = overrides.and_then(|overrides| overrides.ui_path.as_ref()) {
            let root = directory.join(path);
            config.controller_ui_update.set_root(root.clone());
            config.controller_ui = Some(root);
        }
        Ok(config)
    }

    fn from_raw(
        raw: RawConfig,
        directory: &Path,
        geodata: Geodata,
    ) -> Result<Self, Box<dyn Error>> {
        if raw
            .global_client_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| !fingerprint.is_empty())
        {
            eprintln!(
                "The `global-client-fingerprint` configuration is removed, please set `client-fingerprint` directly on the proxy instead"
            );
        }
        let lan = Lan {
            enabled: raw.allow_lan,
            bind_address: raw.bind_address.unwrap_or_else(|| "*".to_owned()),
            allowed: raw.lan_allowed_ips,
            denied: raw.lan_disallowed_ips,
            skip_auth: raw.skip_auth_prefixes,
        };
        let address = lan.address()?;
        let mut defaults = DefaultListeners {
            lan,
            ports: [
                (Protocol::HttpConnect, raw.port),
                (Protocol::Socks5, raw.socks_port),
                (
                    Protocol::Redir,
                    u16::try_from(raw.redir_port).unwrap_or_default(),
                ),
                (
                    Protocol::Tproxy,
                    u16::try_from(raw.tproxy_port).unwrap_or_default(),
                ),
                (Protocol::Mixed, raw.mixed_port),
            ],
            active: Vec::new(),
        };
        defaults.active = defaults.bindings(address);
        let inbound = Access::new(defaults, raw.authentication);
        let etag_support = raw.etag_support.unwrap_or(true);
        let geodata = geodata.configure(raw.geodata_mode, raw.geox_url);
        let rule_providers = raw
            .rule_providers
            .into_iter()
            .map(|(name, provider)| {
                let provider =
                    RuleProvider::parse(provider, directory, etag_support, geodata.clone())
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
        let sources = RuleSources {
            providers: &rule_providers,
            geodata: &geodata,
        };
        let (rules, sub_rules) =
            RuleTable::parse_tables(&raw.rules, raw.sub_rules, sources, &outbounds)?;
        let sniffer = raw.sniffer.parse(sources)?;
        let sniffing = sniffer.enabled;
        let ipv6 = raw.ipv6.unwrap_or(true);
        let controller = (!raw.external_controller.is_empty()).then_some(raw.external_controller);
        let controller_ui = crate::controller::ui::configured_path(
            directory,
            raw.external_ui.as_deref(),
            raw.external_ui_name.as_deref(),
        )?;
        let controller_ui_update = crate::controller::ui::update::Update::new(
            directory,
            controller_ui.clone(),
            raw.external_ui_name,
            raw.external_ui_url,
        );
        let hosts = Arc::new(Hosts::parse(raw.hosts, raw.dns.use_system_hosts())?);
        let named_listeners = NamedListener::parse_all(raw.listeners, directory)?;
        let mut tunnels = Vec::new();
        for tunnel in raw.tunnels {
            let (proxy, forwards) = tunnel.parse()?;
            if !proxy.is_empty() && !outbounds.contains(&proxy) {
                return Err(format!("tunnel proxy {proxy} not found").into());
            }
            tunnels.extend(forwards);
        }
        let mut named_tunnels = named_listeners
            .values()
            .flat_map(|listener| listener.tunnels.iter().cloned())
            .collect::<Vec<_>>();
        named_tunnels.sort_by(|left, right| left.name.cmp(&right.name));
        tunnels.extend(named_tunnels);
        #[cfg(target_os = "linux")]
        let tun = raw.tun.parse(&raw.dns, ipv6)?;
        #[cfg(target_os = "linux")]
        let tun_enabled = tun.enable;
        #[cfg(not(target_os = "linux"))]
        let tun_enabled = false;
        let iptables = crate::iptables::Plan::new(
            raw.iptables,
            raw.tproxy_port,
            raw.dns.enabled(),
            raw.dns.listen_text(),
            tun_enabled,
        );
        let custom_roots = crate::outbound::parse_custom_certificates(&raw.tls.custom_certificates);
        Ok(Self {
            active_named: OnceLock::new(),
            named_listeners,
            ntp: raw.ntp,
            iptables,
            legacy: RwLock::new(legacy::State {
                settings: legacy::Settings {
                    ss_config: raw.ss_config,
                    vmess_config: raw.vmess_config,
                    tuic_server: raw.tuic_server,
                },
                active: Default::default(),
            }),
            tunnels,
            #[cfg(target_os = "linux")]
            tun: RwLock::new(tun),
            inbound,
            sniffer,
            hosts: Arc::clone(&hosts),
            dns: raw.dns.parse(
                ipv6,
                sources,
                directory,
                raw.profile.store_fake_ip.unwrap_or(false),
                hosts,
            )?,
            controller,
            controller_tls: (!raw.external_controller_tls.is_empty()).then(|| {
                crate::controller::tls::Endpoint {
                    address: raw.external_controller_tls,
                    directory: directory.to_path_buf(),
                    material: raw.tls,
                }
            }),
            controller_unix: raw
                .external_controller_unix
                .filter(|path| !path.as_os_str().is_empty())
                .map(|path| directory.join(path)),
            controller_routing_mark: raw.external_controller_routing_mark as u32,
            controller_cors: raw.external_controller_cors,
            inbound_tcp: TcpOptions {
                fast_open: raw.inbound_tfo,
                multipath: raw.inbound_mptcp,
            },
            controller_doh: raw.external_doh_server,
            controller_ui,
            controller_ui_update,
            secret: raw.secret,
            geodata,
            geo_auto_update: raw.geo_auto_update,
            geo_update_interval: raw.geo_update_interval.unwrap_or(24),
            etag_support,
            global_ua: raw
                .global_ua
                .unwrap_or_else(|| DEFAULT_USER_AGENT.to_owned()),
            rule_providers,
            rules,
            sub_rules,
            outbounds,
            unified_delay: raw.unified_delay,
            connection_manager: None,
            custom_roots,
            dialing: RwLock::new(egress::Defaults {
                tcp_concurrent: raw.tcp_concurrent,
                dialer_ip4p_convert: raw.experimental.dialer_ip4p_convert,
                keep_alive_idle: raw.keep_alive_idle,
                keep_alive_interval: raw.keep_alive_interval,
                disable_keep_alive: raw.disable_keep_alive,
                interface: raw.interface_name,
                routing_mark: raw.routing_mark,
            }),
            settings: RwLock::new(Settings {
                mode: raw.mode,
                find_process_mode: raw.find_process_mode,
                log_level: raw.log_level,
                ipv6,
                sniffing,
            }),
        })
    }

    pub fn listens_on(&self, address: SocketAddr, udp: bool) -> bool {
        self.inbound
            .defaults
            .read()
            .unwrap()
            .active
            .iter()
            .any(|key| key.address == address && (!udp || key.udp))
            || self.active_named.get().map_or_else(
                || {
                    self.named_listeners
                        .values()
                        .any(|listener| listener.binds(address, udp))
                },
                |active| {
                    active
                        .iter()
                        .any(|key| key.address == address && if udp { key.udp } else { key.tcp })
                },
            )
            || self
                .dns
                .as_ref()
                .and_then(|dns| dns.listen.as_ref())
                .is_some_and(|listen| listen.address == address)
    }

    pub fn settings(&self) -> Settings {
        *self.settings.read().unwrap()
    }

    pub(crate) fn dialing(&self) -> egress::Defaults {
        self.dialing.read().unwrap().clone()
    }

    pub(crate) fn configure_egress(&self) {
        egress::configure(&self.dialing.read().unwrap());
        crate::outbound::set_custom_roots(&self.custom_roots);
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

    pub fn patch(&self, patch: SettingsPatch) {
        let mut settings = self.settings.write().unwrap();
        if let Some(mode) = patch.mode {
            settings.mode = mode;
        }
        if let Some(mode) = patch.find_process_mode {
            settings.find_process_mode = mode;
        }
        if let Some(log_level) = patch.log_level {
            settings.log_level = log_level;
        }
        if let Some(ipv6) = patch.ipv6 {
            settings.ipv6 = ipv6;
        }
        if let Some(sniffing) = patch.sniffing {
            settings.sniffing = sniffing;
        }
        drop(settings);
        let mut dialing = self.dialing.write().unwrap();
        if let Some(concurrent) = patch.tcp_concurrent {
            dialing.tcp_concurrent = concurrent;
            egress::set_tcp_concurrent(concurrent);
        }
        if let Some(name) = patch.interface_name {
            egress::set_default_interface(&name);
            dialing.interface = name;
        }
    }

    pub async fn lookup(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        self.lookup_addresses(host, port, resolver, Lookup::Default)
            .await
    }

    pub async fn lookup_direct(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        self.lookup_addresses(host, port, resolver, Lookup::Direct)
            .await
    }

    pub async fn lookup_proxy(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
    ) -> io::Result<Vec<SocketAddr>> {
        self.lookup_addresses(host, port, resolver, Lookup::Proxy)
            .await
    }

    async fn lookup_addresses(
        &self,
        host: &str,
        port: u16,
        resolver: Option<&Resolver>,
        lookup: Lookup,
    ) -> io::Result<Vec<SocketAddr>> {
        if host.is_empty() {
            // A node without a server loads in mihomo and fails when resolving it.
            return Err(io::Error::new(io::ErrorKind::NotFound, "couldn't find ip"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), port)]);
        }
        if matches!(lookup, Lookup::Proxy)
            && let Some(addresses) = self.hosts.addresses(host)
        {
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), port))
                .collect());
        }
        let ipv6 = self.settings().ipv6;
        if let Some(resolver) = resolver {
            let addresses = resolver.lookup(host, ipv6, lookup).await;
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect());
        }
        crate::egress::lookup(host, port, ipv6).await
    }
}
