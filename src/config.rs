pub(crate) mod structure;
pub(crate) mod yaml;

use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock, Weak},
};

use indexmap::IndexMap;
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

/// 配置字符串中的无符号整数与 Go ParseUint(base=0) 一致，包括进制前缀和下划线。
pub(crate) fn parse_unsigned(unsigned: &str) -> Option<u64> {
    let (radix, digits) = match unsigned.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &unsigned[2..]),
        [b'0', b'o' | b'O', ..] => (8, &unsigned[2..]),
        [b'0', b'b' | b'B', ..] => (2, &unsigned[2..]),
        [b'0', ..] if unsigned.len() > 1 => (8, &unsigned[1..]),
        _ => (10, unsigned),
    };
    let digits = if radix != 10 {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.split('_').any(str::is_empty) || digits.starts_with(['+', '-']) {
        return None;
    }
    if digits.contains('_') {
        u64::from_str_radix(&digits.replace('_', ""), radix).ok()
    } else {
        u64::from_str_radix(digits, radix).ok()
    }
}

/// Implements `Deserialize` for a unit-variant enum that mihomo reads with a case-insensitive
/// `UnmarshalText`, failing with the same message.
macro_rules! case_insensitive {
    ($name:ident $error:literal { $($text:literal => $variant:ident),* $(,)? }) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(deserializer)?;
                match text.to_lowercase().as_str() {
                    $($text => Ok(Self::$variant),)*
                    _ => Err(serde::de::Error::custom($error)),
                }
            }
        }
    };
}
pub(crate) use case_insensitive;

#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Direct,
    Global,
}

case_insensitive!(Mode "invalid mode" { "rule" => Rule, "direct" => Direct, "global" => Global });

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Silent,
    Error,
    Warning,
    #[default]
    Info,
    Debug,
}

case_insensitive!(LogLevel "invalid log-level" {
    "silent" => Silent,
    "error" => Error,
    "warning" => Warning,
    "info" => Info,
    "debug" => Debug,
});

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct RawConfig {
    port: u16,
    socks_port: u16,
    mixed_port: u16,
    redir_port: i64,
    tproxy_port: i64,
    #[serde(deserialize_with = "raw_list")]
    listeners: Vec<serde_json::Value>,
    tunnels: Vec<RawTunnel>,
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
    #[serde(deserialize_with = "raw_list")]
    proxies: Vec<serde_json::Value>,
    #[serde(deserialize_with = "raw_list")]
    proxy_groups: Vec<serde_json::Value>,
    #[serde(deserialize_with = "raw_map")]
    proxy_providers: HashMap<String, serde_json::Value>,
    profile: RawProfile,
    #[serde(deserialize_with = "raw_map")]
    rule_providers: HashMap<String, serde_json::Value>,
    geodata_mode: Option<bool>,
    geodata_loader: Option<String>,
    geosite_matcher: Option<String>,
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
    external_controller_pipe: String,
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

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct RawExperimental {
    // mihomo 只解析这一字段，不使用其值。
    #[serde(rename = "fingerprints")]
    _fingerprints: Vec<String>,
    quic_go_disable_gso: bool,
    quic_go_disable_ecn: bool,
    dialer_ip4p_convert: bool,
}

impl Default for RawExperimental {
    fn default() -> Self {
        Self {
            _fingerprints: Vec::new(),
            quic_go_disable_gso: false,
            // https://github.com/quic-go/quic-go/issues/4178
            quic_go_disable_ecn: true,
            dialer_ip4p_convert: false,
        }
    }
}

/// mihomo 在配置为真时设置 `QUIC_GO_DISABLE_GSO` 或 `QUIC_GO_DISABLE_ECN` 环境变量，
/// 之后的配置无法撤销；启动前已设为真的环境变量同样生效。
fn configure_quic((gso, ecn): (bool, bool)) {
    let environment = |name| {
        std::env::var(name)
            .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
    };
    if gso || environment("QUIC_GO_DISABLE_GSO") {
        quinn_proto::process_switches::set_gso_disabled(true);
        quinn_proto_jls::process_switches::set_gso_disabled(true);
    }
    if ecn || environment("QUIC_GO_DISABLE_ECN") {
        quinn_proto::process_switches::set_ecn_disabled(true);
        quinn_proto_jls::process_switches::set_ecn_disabled(true);
    }
}

pub(crate) const DEFAULT_USER_AGENT: &str = "clash.meta/v1.19.36";

/// Like mihomo, does without IPv6 in the TUN and in fake-ip if no interface has a public address.
/// Assigning one could fail, and applications would prefer addresses that lead nowhere.
fn system_has_ipv6() -> bool {
    let skip = std::env::var("SKIP_SYSTEM_IPV6_CHECK")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"));
    // The tests have to give the same results on every machine.
    if skip || cfg!(test) {
        return true;
    }
    configured_ipv6(egress::configured_networks())
}

fn configured_ipv6(networks: io::Result<Vec<(String, IpNet)>>) -> bool {
    // 固定版仅在读取接口失败时跳过检查。先还原 IPv4 映射地址，再判断地址族。
    let Ok(networks) = networks else {
        return true;
    };
    networks.iter().any(|(_, network)| {
        let addr = network.addr().to_canonical();
        addr.is_ipv6() && crate::dns::is_unicast(addr)
    })
}

#[test]
fn ipv6_detection_distinguishes_empty_mapped_and_unreadable_interfaces() {
    assert!(configured_ipv6(Err(io::ErrorKind::PermissionDenied.into())));
    assert!(!configured_ipv6(Ok(Vec::new())));
    for (address, expected) in [
        ("192.0.2.1/24", false),
        ("::ffff:192.0.2.1/128", false),
        ("::1/128", false),
        ("fe80::5/64", false),
        ("ff02::1/128", false),
        ("fd77::6/64", true),
        ("2001:db8::2/64", true),
    ] {
        let network = (String::new(), address.parse().unwrap());
        assert_eq!(configured_ipv6(Ok(vec![network])), expected, "{address}");
    }
}

/// A boolean where null reads as `false`.
fn yaml_bool<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or_default())
}

/// mihomo reads these sections as raw maps first and decodes each entry while it parses the
/// configuration, so their errors follow the parse-stage log lines.
fn raw_list<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<serde_json::Value>, D::Error> {
    Vec::<serde_json::Value>::deserialize(deserializer)
}

fn raw_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, serde_json::Value>, D::Error> {
    HashMap::<String, serde_json::Value>::deserialize(deserializer)
}

/// Decodes a list section after normalizing each entry like mihomo's structure decoder, naming
/// the failing entry like mihomo does.
fn normalized_list<T: de::DeserializeOwned>(
    values: Vec<serde_json::Value>,
    label: &str,
    normalize: fn(&mut serde_json::Value) -> Result<(), String>,
) -> Result<Vec<T>, String> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, mut value)| {
            normalize(&mut value)
                .and_then(|()| serde_json::from_value(value).map_err(|error| error.to_string()))
                .map_err(|error| format!("{label} {index}: {error}"))
        })
        .collect()
}

fn normalized_map<T: de::DeserializeOwned>(
    values: HashMap<String, serde_json::Value>,
    label: &str,
    normalize: fn(&mut serde_json::Value) -> Result<(), String>,
) -> Result<HashMap<String, T>, String> {
    values
        .into_iter()
        .map(|(name, mut value)| {
            normalize(&mut value)
                .and_then(|()| serde_json::from_value(value).map_err(|error| error.to_string()))
                .map(|value| (name.clone(), value))
                .map_err(|error| format!("{label} {name}: {error}"))
        })
        .collect()
}

fn decode_listeners(values: Vec<serde_json::Value>) -> Result<Vec<RawListener>, String> {
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            RawListener::deserialize(value).map_err(|error| format!("listener {index}: {error}"))
        })
        .collect()
}

fn default_lan_allowed_ips() -> Option<Vec<IpNet>> {
    Some(vec![
        ipnet::Ipv4Net::default().into(),
        ipnet::Ipv6Net::default().into(),
    ])
}

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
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
#[serde(rename_all = "kebab-case")]
struct RawProfile {
    store_selected: Option<bool>,
    store_fake_ip: Option<bool>,
}

pub struct Config {
    pub(crate) active_named: OnceLock<Vec<Binding>>,
    /// Kept in configuration order, which mihomo usually follows when listeners contend for a port.
    pub named_listeners: IndexMap<Arc<str>, Arc<NamedListener>>,
    pub(crate) legacy: RwLock<legacy::State>,
    pub(crate) ntp: crate::ntp::Settings,
    pub(crate) iptables: crate::iptables::Plan,
    pub(crate) tunnels: Vec<Tunnel>,
    pub(crate) tun: RwLock<crate::inbound::tun::Config>,
    pub inbound: Access,
    pub(crate) inbound_tcp: TcpOptions,
    pub hosts: Arc<Hosts>,
    pub dns: Option<DnsConfig>,
    pub(crate) sniffer: crate::tunnel::sniffer::Sniffer,
    pub controller: Option<String>,
    pub(crate) controller_tls: Option<crate::controller::tls::Endpoint>,
    pub(crate) controller_unix: Option<PathBuf>,
    /// Only used on Windows, as in mihomo.
    pub(crate) controller_pipe: String,
    pub(crate) controller_routing_mark: u32,
    pub(crate) controller_cors: CorsSettings,
    pub(crate) controller_doh: String,
    pub(crate) controller_ui: Option<PathBuf>,
    pub(crate) controller_ui_update: crate::controller::ui::update::Update,
    pub secret: String,
    pub(crate) geodata: Geodata,
    pub(crate) geo_auto_update: bool,
    pub(crate) geo_update_interval: i64,
    /// `GET /configs` 回显的 `geodata-loader` 与 `geosite-matcher`；Oxidepath 的加载方式不受其影响。
    pub(crate) geodata_loader: String,
    pub(crate) geosite_matcher: &'static str,
    pub(crate) etag_support: bool,
    pub(crate) global_ua: String,
    pub(crate) unified_delay: bool,
    pub(crate) connection_manager: Option<Arc<Manager>>,
    /// 命名 DNS 出站的长连接随每个查询取最新解析器，不能强引用持有此配置的运行实例。
    pub(crate) dns_runtime: Weak<crate::runtime::Runtime>,
    custom_roots: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    /// mihomo's `add error` warnings, logged each time the configuration is applied.
    custom_root_errors: Vec<String>,
    dialing: RwLock<egress::Defaults>,
    /// `experimental.quic-go-disable-gso` 与 `quic-go-disable-ecn`。
    quic_disabled: (bool, bool),
    pub rule_providers: HashMap<String, RuleProvider>,
    pub rules: RuleTable,
    pub sub_rules: HashMap<String, RuleTable>,
    pub outbounds: Arc<Outbounds>,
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
    pub pipe: Option<String>,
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
        let mut raw: RawConfig = yaml::from_str(input)?;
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
            if let Some(pipe) = &overrides.pipe {
                raw.external_controller_pipe.clone_from(pipe);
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
        mut raw: RawConfig,
        directory: &Path,
        geodata: Geodata,
    ) -> Result<Self, Box<dyn Error>> {
        crate::logging::print(LogLevel::Info, "Start initial configuration in progress");
        let started = std::time::Instant::now();
        if raw.tls.ignored_custom_certificates {
            crate::logging::print(
                LogLevel::Warning,
                "Ignoring tls.custom-certificates. Use tls.custom-certifactes to specify trusted certificates.",
            );
        }
        if raw
            .global_client_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| !fingerprint.is_empty())
        {
            crate::logging::print(
                LogLevel::Error,
                "The `global-client-fingerprint` configuration is removed, please set `client-fingerprint` directly on the proxy instead",
            );
        }
        let lan = Lan {
            enabled: raw.allow_lan,
            bind_address: raw.bind_address.unwrap_or_else(|| "*".to_owned()),
            allowed: raw.lan_allowed_ips,
            denied: raw.lan_disallowed_ips,
            skip_auth: raw.skip_auth_prefixes,
        };
        // An unusable bind-address passes -t in mihomo; the default listeners then fail to
        // start, like `bind_defaults` does after a PATCH.
        let address = lan.address().ok();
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
        defaults.active = address
            .map(|address| defaults.bindings(address))
            .unwrap_or_default();
        let inbound = Access::new(defaults, raw.authentication);
        let etag_support = raw.etag_support.unwrap_or(true);
        let geodata = geodata.configure(raw.geodata_mode, raw.geox_url);
        // mihomo 依次解析节点与订阅、命名监听器，记录地理数据实现，再解析规则订阅。
        let proxies: Vec<RawOutbound> = normalized_list(raw.proxies, "proxy", structure::proxy)?;
        let proxy_providers: HashMap<String, RawProxyProvider> = normalized_map(
            raw.proxy_providers,
            "proxy provider",
            structure::proxy_provider,
        )?;
        let proxy_groups: Vec<GroupOptions> =
            normalized_list(raw.proxy_groups, "proxy group", structure::group)?;
        let outbounds = Outbounds::parse(
            proxies,
            proxy_groups,
            proxy_providers,
            directory,
            raw.profile.store_selected.unwrap_or(true),
            etag_support,
        )?;
        let named_listeners =
            NamedListener::parse_all(decode_listeners(raw.listeners)?, directory)?;
        let geodata_loader: String = match raw.geodata_loader.as_deref() {
            None | Some("memc") => "memconservative".into(),
            Some(loader) => loader.into(),
        };
        let geosite_matcher = match raw.geosite_matcher.as_deref() {
            Some("mph" | "hybrid") => "mph",
            _ => "succinct",
        };
        crate::logging::print(
            LogLevel::Info,
            &format!("Geodata Loader mode: {geodata_loader}"),
        );
        crate::logging::print(
            LogLevel::Info,
            &format!("Geosite Matcher implementation: {geosite_matcher}"),
        );
        let rule_providers: HashMap<String, RawProvider> = normalized_map(
            raw.rule_providers,
            "rule provider",
            structure::rule_provider,
        )?;
        let rule_providers = rule_providers
            .into_iter()
            .map(|(name, provider)| {
                let provider =
                    RuleProvider::parse(&name, provider, directory, etag_support, geodata.clone())
                        .map_err(|error| format!("rule provider {name:?}: {error}"))?;
                Ok::<_, String>((name, provider))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        let sources = RuleSources {
            providers: &rule_providers,
            geodata: &geodata,
        };
        let (rules, sub_rules) =
            RuleTable::parse_tables(&raw.rules, raw.sub_rules, sources, &outbounds)?;
        let sniffer = raw.sniffer.parse(sources)?;
        let sniffing = sniffer.enabled;
        let ipv6 = raw.ipv6.unwrap_or(true);
        let system_ipv6 = ipv6 && system_has_ipv6();
        if !system_ipv6 {
            raw.dns.clear_fake_ip_range6();
        }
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
        let tun = raw.tun.parse(&raw.dns, system_ipv6)?;
        let tun_enabled = tun.enable;
        let iptables = crate::iptables::Plan::new(
            raw.iptables,
            raw.tproxy_port,
            raw.dns.enabled(),
            raw.dns.listen_text(),
            tun_enabled,
        );
        let (custom_roots, custom_root_errors) =
            crate::outbound::parse_custom_certificates(&raw.tls.custom_certificates);
        let dns = raw.dns.parse(
            ipv6,
            sources,
            directory,
            raw.profile.store_fake_ip.unwrap_or(false),
            Arc::clone(&hosts),
        )?;
        crate::logging::print(
            LogLevel::Info,
            &format!(
                "Initial configuration complete, total time: {}ms",
                started.elapsed().as_millis()
            ),
        );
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
                orphans: Vec::new(),
            }),
            tunnels,
            tun: RwLock::new(tun),
            inbound,
            sniffer,
            hosts,
            dns,
            controller,
            controller_tls: (!raw.external_controller_tls.is_empty()).then(|| {
                crate::controller::tls::Endpoint {
                    address: raw.external_controller_tls,
                    directory: directory.to_path_buf(),
                    material: raw.tls,
                }
            }),
            controller_pipe: if cfg!(windows) {
                raw.external_controller_pipe
            } else {
                String::new()
            },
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
            geodata_loader,
            geosite_matcher,
            etag_support,
            global_ua: raw
                .global_ua
                .unwrap_or_else(|| DEFAULT_USER_AGENT.to_owned()),
            rule_providers,
            rules,
            sub_rules,
            outbounds: Arc::new(outbounds),
            unified_delay: raw.unified_delay,
            connection_manager: None,
            dns_runtime: Weak::new(),
            custom_roots,
            custom_root_errors,
            quic_disabled: (
                raw.experimental.quic_go_disable_gso,
                raw.experimental.quic_go_disable_ecn,
            ),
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
        crate::logging::set_level(self.log_level());
        egress::configure(&self.dialing.read().unwrap());
        for warning in &self.custom_root_errors {
            crate::logging::print(LogLevel::Warning, warning);
        }
        crate::outbound::set_custom_roots(&self.custom_roots);
        configure_quic(self.quic_disabled);
    }

    pub fn log_level(&self) -> LogLevel {
        self.settings().log_level
    }

    pub fn restore_proxy_selection(&self) {
        if let Err(error) = self.outbounds.restore_selection() {
            crate::logging::print(
                LogLevel::Warning,
                &format!("[CacheFile] read cache failed: {error}"),
            );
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
            crate::logging::set_level(log_level);
        }
        if let Some(ipv6) = patch.ipv6 {
            settings.ipv6 = ipv6;
        }
        if let Some(sniffing) = patch.sniffing {
            settings.sniffing = self.sniffer.enabled && sniffing;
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
        if (matches!(lookup, Lookup::Proxy) || resolver.is_none())
            && let Some(addresses) = self.hosts.addresses(host)
        {
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), port))
                .collect());
        }
        let ipv6 = self.settings().ipv6;
        if let Some(resolver) = resolver {
            let addresses = resolver.lookup(host, ipv6, lookup).await?;
            return Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect());
        }
        crate::egress::lookup(host, port, ipv6).await
    }
}
