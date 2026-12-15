use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use etherparse::PacketBuilder;
use futures_util::{SinkExt, StreamExt};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use netstack_smoltcp::{Runner, Stack, StackBuilder, TcpListener, TcpStream, UdpSocket};
use serde::{Deserialize, Deserializer};
use tokio::{
    io::{BufReader, copy_bidirectional},
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use tun_rs::{AsyncDevice, DeviceBuilder};

use super::{
    Listener, Peer, Protocol, RelayStream,
    socks5_udp::{DatagramReply, Packet, run_session},
    transparent,
};
use crate::{
    dns::{self, RawDnsConfig},
    egress::{Monitor, RoutingMark},
    rules::provider::RuleProvider,
    runtime::Runtime,
    tunnel::{
        TcpTunnel,
        statistics::{Manager, Metered},
    },
};

mod redirect;
mod route;

const MAX_CLIENTS: usize = 1024;
const QUEUE_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StackMode {
    System,
    Gvisor,
    Mixed,
    #[default]
    Mips,
}

impl<'de> Deserialize<'de> for StackMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.to_ascii_lowercase().as_str() {
            "" | "mips" => Ok(Self::Mips),
            "system" => Ok(Self::System),
            "gvisor" => Ok(Self::Gvisor),
            "mixed" => Ok(Self::Mixed),
            _ => Err(serde::de::Error::custom(format!(
                "invalid TUN stack {value:?}"
            ))),
        }
    }
}

fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value<T> {
        One(T),
        Many(Vec<T>),
    }
    match Option::<Value<T>>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(Value::One(item)) => Ok(vec![item]),
        Some(Value::Many(items)) => Ok(items),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct RawTun {
    enable: bool,
    device: String,
    stack: StackMode,
    dns_mode: String,
    mtu: u32,
    auto_route: Option<bool>,
    auto_redirect: bool,
    auto_redirect_input_mark: u32,
    auto_redirect_output_mark: u32,
    auto_redirect_iproute2_fallback_rule_index: u32,
    auto_detect_interface: Option<bool>,
    strict_route: bool,
    iproute2_table_index: u32,
    iproute2_rule_index: u32,
    route_address: Vec<IpNet>,
    route_exclude_address: Vec<IpNet>,
    route_address_set: Vec<String>,
    route_exclude_address_set: Vec<String>,
    include_interface: Vec<String>,
    exclude_interface: Vec<String>,
    include_uid: Vec<u32>,
    include_uid_range: Vec<String>,
    exclude_uid: Vec<u32>,
    exclude_uid_range: Vec<String>,
    dns_hijack: Option<Vec<String>>,
    inet4_address: Option<Vec<Ipv4Net>>,
    inet6_address: Option<Vec<Ipv6Net>>,
    inet4_route_address: Vec<Ipv4Net>,
    inet6_route_address: Vec<Ipv6Net>,
    inet4_route_exclude_address: Vec<Ipv4Net>,
    inet6_route_exclude_address: Vec<Ipv6Net>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct RawNamedTun {
    pub(super) name: String,
    pub(super) proxy: String,
    pub(super) rule: String,
    device: String,
    stack: StackMode,
    dns_mode: String,
    mtu: u32,
    auto_route: Option<bool>,
    auto_redirect: bool,
    auto_redirect_input_mark: u32,
    auto_redirect_output_mark: u32,
    auto_redirect_iproute2_fallback_rule_index: u32,
    auto_detect_interface: Option<bool>,
    strict_route: bool,
    iproute2_table_index: u32,
    iproute2_rule_index: u32,
    #[serde(deserialize_with = "one_or_many")]
    route_address: Vec<IpNet>,
    #[serde(deserialize_with = "one_or_many")]
    route_exclude_address: Vec<IpNet>,
    #[serde(deserialize_with = "one_or_many")]
    route_address_set: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    route_exclude_address_set: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    include_interface: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_interface: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    include_uid: Vec<u32>,
    #[serde(deserialize_with = "one_or_many")]
    include_uid_range: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_uid: Vec<u32>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_uid_range: Vec<String>,
    dns_hijack: Option<Vec<String>>,
    #[serde(deserialize_with = "one_or_many")]
    inet4_address: Vec<Ipv4Net>,
    #[serde(deserialize_with = "one_or_many")]
    inet6_address: Vec<Ipv6Net>,
    #[serde(deserialize_with = "one_or_many")]
    inet4_route_address: Vec<Ipv4Net>,
    #[serde(deserialize_with = "one_or_many")]
    inet6_route_address: Vec<Ipv6Net>,
    #[serde(deserialize_with = "one_or_many")]
    inet4_route_exclude_address: Vec<Ipv4Net>,
    #[serde(deserialize_with = "one_or_many")]
    inet6_route_exclude_address: Vec<Ipv6Net>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) enable: bool,
    device: String,
    stack: StackMode,
    dns_mode: String,
    mtu: u32,
    ipv4: Vec<Ipv4Net>,
    ipv6: Vec<Ipv6Net>,
    dns_hijack: Vec<String>,
    auto_route: bool,
    auto_redirect: bool,
    auto_redirect_input_mark: u32,
    auto_redirect_output_mark: u32,
    auto_redirect_iproute2_fallback_rule_index: u32,
    auto_detect_interface: bool,
    strict_route: bool,
    iproute2_table_index: u32,
    iproute2_rule_index: u32,
    route_address: Vec<IpNet>,
    route_exclude_address: Vec<IpNet>,
    route_address_set: Vec<String>,
    route_exclude_address_set: Vec<String>,
    include_interface: Vec<String>,
    exclude_interface: Vec<String>,
    include_uid: Vec<u32>,
    include_uid_range: Vec<String>,
    exclude_uid: Vec<u32>,
    exclude_uid_range: Vec<String>,
    uid_exclusions: Vec<(u32, u32)>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Patch {
    enable: bool,
    device: Option<String>,
    stack: Option<StackMode>,
    dns_mode: Option<String>,
    dns_hijack: Option<Vec<String>>,
    auto_route: Option<bool>,
    auto_detect_interface: Option<bool>,
    mtu: Option<u32>,
    inet6_address: Option<Vec<Ipv6Net>>,
    iproute2_table_index: Option<u32>,
    iproute2_rule_index: Option<u32>,
    auto_redirect: Option<bool>,
    auto_redirect_input_mark: Option<u32>,
    auto_redirect_output_mark: Option<u32>,
    auto_redirect_iproute2_fallback_rule_index: Option<u32>,
    strict_route: Option<bool>,
    route_address: Option<Vec<IpNet>>,
    route_address_set: Option<Vec<String>>,
    route_exclude_address: Option<Vec<IpNet>>,
    route_exclude_address_set: Option<Vec<String>>,
    include_interface: Option<Vec<String>>,
    exclude_interface: Option<Vec<String>>,
    include_uid: Option<Vec<u32>>,
    include_uid_range: Option<Vec<String>>,
    exclude_uid: Option<Vec<u32>>,
    exclude_uid_range: Option<Vec<String>>,
    inet4_route_address: Option<Vec<Ipv4Net>>,
    inet6_route_address: Option<Vec<Ipv6Net>>,
    inet4_route_exclude_address: Option<Vec<Ipv4Net>>,
    inet6_route_exclude_address: Option<Vec<Ipv6Net>>,
}

impl Config {
    pub(crate) fn active(&self) -> Option<&Self> {
        self.enable.then_some(self)
    }

    pub(crate) fn patched(&self, patch: Patch) -> Result<Self, String> {
        let mut next = self.clone();
        next.enable = patch.enable;
        if let Some(device) = patch.device {
            next.device = device;
        }
        if let Some(stack) = patch.stack {
            next.stack = stack;
        }
        if let Some(dns_mode) = patch.dns_mode {
            next.dns_mode = dns_mode;
        }
        if let Some(dns_hijack) = patch.dns_hijack {
            next.dns_hijack = dns_hijack;
        }
        if let Some(auto_route) = patch.auto_route {
            next.auto_route = auto_route;
        }
        if let Some(auto_detect_interface) = patch.auto_detect_interface {
            next.auto_detect_interface = auto_detect_interface;
        }
        if let Some(mtu) = patch.mtu {
            next.mtu = mtu;
        }
        if let Some(inet6_address) = patch.inet6_address {
            next.ipv6 = inet6_address;
        }
        if let Some(index) = patch.iproute2_table_index {
            next.iproute2_table_index = index;
        }
        if let Some(index) = patch.iproute2_rule_index {
            next.iproute2_rule_index = index;
        }
        if let Some(auto_redirect) = patch.auto_redirect {
            next.auto_redirect = auto_redirect;
        }
        if let Some(mark) = patch.auto_redirect_input_mark {
            next.auto_redirect_input_mark = mark;
        }
        if let Some(mark) = patch.auto_redirect_output_mark {
            next.auto_redirect_output_mark = mark;
        }
        if let Some(index) = patch.auto_redirect_iproute2_fallback_rule_index {
            next.auto_redirect_iproute2_fallback_rule_index = index;
        }
        if let Some(strict_route) = patch.strict_route {
            next.strict_route = strict_route;
        }
        if let Some(route_address) = patch.route_address {
            next.route_address = route_address;
        }
        if let Some(v4) = patch.inet4_route_address {
            next.route_address.extend(v4.into_iter().map(IpNet::V4));
        }
        if let Some(v6) = patch.inet6_route_address {
            next.route_address.extend(v6.into_iter().map(IpNet::V6));
        }
        if let Some(route_address_set) = patch.route_address_set {
            next.route_address_set = route_address_set;
        }
        if let Some(route_exclude_address) = patch.route_exclude_address {
            next.route_exclude_address = route_exclude_address;
        }
        if let Some(v4) = patch.inet4_route_exclude_address {
            next.route_exclude_address
                .extend(v4.into_iter().map(IpNet::V4));
        }
        if let Some(v6) = patch.inet6_route_exclude_address {
            next.route_exclude_address
                .extend(v6.into_iter().map(IpNet::V6));
        }
        if let Some(route_exclude_address_set) = patch.route_exclude_address_set {
            next.route_exclude_address_set = route_exclude_address_set;
        }
        if let Some(mut include_interface) = patch.include_interface {
            include_interface.sort_unstable();
            next.include_interface = include_interface;
        }
        if let Some(mut exclude_interface) = patch.exclude_interface {
            exclude_interface.sort_unstable();
            next.exclude_interface = exclude_interface;
        }
        let mut uid_changed = false;
        if let Some(mut include_uid) = patch.include_uid {
            include_uid.sort_unstable();
            next.include_uid = include_uid;
            uid_changed = true;
        }
        if let Some(mut include_uid_range) = patch.include_uid_range {
            include_uid_range.sort_unstable();
            next.include_uid_range = include_uid_range;
            uid_changed = true;
        }
        if let Some(mut exclude_uid) = patch.exclude_uid {
            exclude_uid.sort_unstable();
            next.exclude_uid = exclude_uid;
            uid_changed = true;
        }
        if let Some(mut exclude_uid_range) = patch.exclude_uid_range {
            exclude_uid_range.sort_unstable();
            next.exclude_uid_range = exclude_uid_range;
            uid_changed = true;
        }
        if uid_changed {
            next.uid_exclusions = route::uid_exclusions(
                &next.include_uid,
                &next.include_uid_range,
                &next.exclude_uid,
                &next.exclude_uid_range,
            )?;
        }
        Ok(next)
    }

    pub(crate) fn controller(&self) -> serde_json::Value {
        let stack = match self.stack {
            StackMode::System => "System",
            StackMode::Gvisor => "gVisor",
            StackMode::Mixed => "Mixed",
            StackMode::Mips => "Mips",
        };
        let mut config = serde_json::json!({
            "enable": self.enable,
            "device": self.device,
            "stack": stack,
            "auto-route": self.auto_route,
            "auto-detect-interface": self.auto_detect_interface,
            "dns-hijack": self.dns_hijack,
        });
        if self.mtu != 0 {
            config["mtu"] = self.mtu.into();
        }
        if self.strict_route {
            config["strict-route"] = true.into();
        }
        if self.auto_redirect {
            config["auto-redirect"] = true.into();
        }
        for (key, value) in [
            ("auto-redirect-input-mark", self.auto_redirect_input_mark),
            ("auto-redirect-output-mark", self.auto_redirect_output_mark),
            (
                "auto-redirect-iproute2-fallback-rule-index",
                self.auto_redirect_iproute2_fallback_rule_index,
            ),
        ] {
            if value != 0 {
                config[key] = value.into();
            }
        }
        if self.iproute2_table_index != 0 {
            config["iproute2-table-index"] = self.iproute2_table_index.into();
        }
        if self.iproute2_rule_index != 0 {
            config["iproute2-rule-index"] = self.iproute2_rule_index.into();
        }
        if !self.route_address.is_empty() {
            config["route-address"] = serde_json::json!(self.route_address);
        }
        if !self.route_exclude_address.is_empty() {
            config["route-exclude-address"] = serde_json::json!(self.route_exclude_address);
        }
        for (key, value) in [
            (
                "route-address-set",
                serde_json::json!(self.route_address_set),
            ),
            (
                "route-exclude-address-set",
                serde_json::json!(self.route_exclude_address_set),
            ),
            (
                "include-interface",
                serde_json::json!(self.include_interface),
            ),
            (
                "exclude-interface",
                serde_json::json!(self.exclude_interface),
            ),
            ("include-uid", serde_json::json!(self.include_uid)),
            (
                "include-uid-range",
                serde_json::json!(self.include_uid_range),
            ),
            ("exclude-uid", serde_json::json!(self.exclude_uid)),
            (
                "exclude-uid-range",
                serde_json::json!(self.exclude_uid_range),
            ),
        ] {
            if value.as_array().is_some_and(|entries| !entries.is_empty()) {
                config[key] = value;
            }
        }
        config
    }

    fn table_index(&self) -> u32 {
        match self.iproute2_table_index {
            0 => route::DEFAULT_TABLE,
            value => value,
        }
    }

    fn rule_index(&self) -> u32 {
        match self.iproute2_rule_index {
            0 => route::DEFAULT_PRIORITY,
            value => value,
        }
    }

    fn mark_mode(&self) -> bool {
        self.auto_redirect
            && !(self.route_address_set.is_empty() && self.route_exclude_address_set.is_empty())
    }

    fn input_mark(&self) -> u32 {
        match self.auto_redirect_input_mark {
            0 => 0x2023,
            value => value,
        }
    }

    fn output_mark(&self) -> u32 {
        match self.auto_redirect_output_mark {
            0 => 0x2024,
            value => value,
        }
    }

    fn fallback_rule_index(&self) -> u32 {
        match self.auto_redirect_iproute2_fallback_rule_index {
            0 => 32768,
            value => value,
        }
    }

    fn dns_targets(&self) -> io::Result<Arc<[SocketAddr]>> {
        let mut targets = Vec::with_capacity(self.dns_hijack.len() + 1 + self.ipv6.len());
        for entry in &self.dns_hijack {
            let address = entry
                .split_once("://")
                .map_or(entry.as_str(), |(_, address)| address);
            let address = address.replacen("any", "0.0.0.0", 1);
            targets.push(address.parse().map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid DNS hijack endpoint {entry:?}: {error}"),
                )
            })?);
        }
        for network in &self.ipv4 {
            if let Some(next) = network.addr().to_bits().checked_add(1) {
                targets.push(SocketAddr::from((Ipv4Addr::from_bits(next), 53)));
            }
        }
        for network in &self.ipv6 {
            if let Some(next) = network.addr().to_bits().checked_add(1) {
                targets.push(SocketAddr::from((Ipv6Addr::from_bits(next), 53)));
            }
        }
        Ok(targets.into())
    }
}

impl RawTun {
    pub(crate) fn parse(
        mut self,
        dns: &RawDnsConfig,
        ipv6_enabled: bool,
    ) -> Result<Config, String> {
        let auto_route = self.auto_route.unwrap_or(true);
        if self.enable {
            if auto_route && (253..=255).contains(&self.iproute2_table_index) {
                return Err("TUN iproute2-table-index is reserved by Linux".into());
            }
            if auto_route && self.iproute2_rule_index >= 32766 - route::PRIORITY_SPAN {
                return Err(
                    "TUN iproute2-rule-index must leave room before the main routing table rule"
                        .into(),
                );
            }
            if self.mtu != 0 {
                let mtu = u16::try_from(self.mtu).map_err(|_| "invalid TUN MTU")?;
                if mtu < 576 {
                    return Err("invalid TUN MTU".into());
                }
            }
        }
        let ipv4 = match self.inet4_address {
            Some(addresses) => addresses,
            None => {
                let addr = match dns.tun_address() {
                    Ok(addr) => addr,
                    Err(_) if !self.enable => Ipv4Addr::new(198, 18, 0, 1),
                    Err(error) => return Err(error),
                };
                vec![Ipv4Net::new(addr, 30).unwrap()]
            }
        };
        let ipv6 = if ipv6_enabled {
            self.inet6_address
                .unwrap_or_else(|| vec!["fdfe:dcba:9876::1/126".parse().unwrap()])
        } else {
            Vec::new()
        };
        self.route_address.extend(
            self.inet4_route_address
                .into_iter()
                .map(IpNet::V4)
                .chain(self.inet6_route_address.into_iter().map(IpNet::V6)),
        );
        self.route_exclude_address.extend(
            self.inet4_route_exclude_address
                .into_iter()
                .map(IpNet::V4)
                .chain(self.inet6_route_exclude_address.into_iter().map(IpNet::V6)),
        );
        self.include_interface.sort_unstable();
        self.exclude_interface.sort_unstable();
        self.include_uid.sort_unstable();
        self.include_uid_range.sort_unstable();
        self.exclude_uid.sort_unstable();
        self.exclude_uid_range.sort_unstable();
        let uid_exclusions = if self.enable {
            route::uid_exclusions(
                &self.include_uid,
                &self.include_uid_range,
                &self.exclude_uid,
                &self.exclude_uid_range,
            )?
        } else {
            route::uid_exclusions(
                &self.include_uid,
                &self.include_uid_range,
                &self.exclude_uid,
                &self.exclude_uid_range,
            )
            .unwrap_or_default()
        };
        Ok(Config {
            enable: self.enable,
            device: self.device,
            stack: self.stack,
            dns_mode: self.dns_mode,
            mtu: self.mtu,
            ipv4,
            ipv6,
            dns_hijack: self.dns_hijack.unwrap_or_else(|| vec!["0.0.0.0:53".into()]),
            auto_route,
            auto_redirect: self.auto_redirect,
            auto_redirect_input_mark: self.auto_redirect_input_mark,
            auto_redirect_output_mark: self.auto_redirect_output_mark,
            auto_redirect_iproute2_fallback_rule_index: self
                .auto_redirect_iproute2_fallback_rule_index,
            auto_detect_interface: self.auto_detect_interface.unwrap_or(true),
            strict_route: self.strict_route,
            iproute2_table_index: self.iproute2_table_index,
            iproute2_rule_index: self.iproute2_rule_index,
            route_address: self.route_address,
            route_exclude_address: self.route_exclude_address,
            route_address_set: self.route_address_set,
            route_exclude_address_set: self.route_exclude_address_set,
            include_interface: self.include_interface,
            exclude_interface: self.exclude_interface,
            include_uid: self.include_uid,
            include_uid_range: self.include_uid_range,
            exclude_uid: self.exclude_uid,
            exclude_uid_range: self.exclude_uid_range,
            uid_exclusions,
        })
    }
}

impl RawNamedTun {
    pub(super) fn parse(mut self) -> Result<Config, String> {
        if self.name.is_empty() {
            return Err("TUN listener requires a name".into());
        }
        self.route_address.extend(
            self.inet4_route_address
                .into_iter()
                .map(IpNet::V4)
                .chain(self.inet6_route_address.into_iter().map(IpNet::V6)),
        );
        self.route_exclude_address.extend(
            self.inet4_route_exclude_address
                .into_iter()
                .map(IpNet::V4)
                .chain(self.inet6_route_exclude_address.into_iter().map(IpNet::V6)),
        );
        self.include_interface.sort_unstable();
        self.exclude_interface.sort_unstable();
        self.include_uid.sort_unstable();
        self.include_uid_range.sort_unstable();
        self.exclude_uid.sort_unstable();
        self.exclude_uid_range.sort_unstable();
        let uid_exclusions = route::uid_exclusions(
            &self.include_uid,
            &self.include_uid_range,
            &self.exclude_uid,
            &self.exclude_uid_range,
        )?;
        Ok(Config {
            enable: true,
            device: self.device,
            stack: self.stack,
            dns_mode: self.dns_mode,
            mtu: self.mtu,
            ipv4: self.inet4_address,
            ipv6: self.inet6_address,
            dns_hijack: self.dns_hijack.unwrap_or_else(|| vec!["0.0.0.0:53".into()]),
            auto_route: self.auto_route.unwrap_or(false),
            auto_redirect: self.auto_redirect,
            auto_redirect_input_mark: self.auto_redirect_input_mark,
            auto_redirect_output_mark: self.auto_redirect_output_mark,
            auto_redirect_iproute2_fallback_rule_index: self
                .auto_redirect_iproute2_fallback_rule_index,
            auto_detect_interface: self.auto_detect_interface.unwrap_or(false),
            strict_route: self.strict_route,
            iproute2_table_index: self.iproute2_table_index,
            iproute2_rule_index: self.iproute2_rule_index,
            route_address: self.route_address,
            route_exclude_address: self.route_exclude_address,
            route_address_set: self.route_address_set,
            route_exclude_address_set: self.route_exclude_address_set,
            include_interface: self.include_interface,
            exclude_interface: self.exclude_interface,
            include_uid: self.include_uid,
            include_uid_range: self.include_uid_range,
            exclude_uid: self.exclude_uid,
            exclude_uid_range: self.exclude_uid_range,
            uid_exclusions,
        })
    }
}

pub(crate) struct Bound {
    redirect: Option<redirect::Redirect>,
    _routes: Option<route::Routes>,
    monitor: Option<Monitor>,
    _routing_mark: Option<RoutingMark>,
    device: Arc<AsyncDevice>,
    stack: Stack,
    runner: Runner,
    udp: UdpSocket,
    tcp: TcpListener,
    mtu: usize,
    drop_empty_udp: bool,
    dns_targets: Arc<[SocketAddr]>,
}

pub(crate) fn bind(
    config: &Config,
    providers: &HashMap<String, RuleProvider>,
) -> io::Result<Bound> {
    if !matches!(
        config.dns_mode.as_str(),
        "" | "disabled" | "native" | "hijack"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TUN dns-mode {:?}", config.dns_mode),
        ));
    }
    let mtu = if config.mtu == 0 {
        9000
    } else {
        u16::try_from(config.mtu)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN MTU"))?
    };
    if mtu < 576 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN MTU",
        ));
    }
    if config.auto_route && (253..=255).contains(&config.iproute2_table_index) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN iproute2-table-index is reserved by Linux",
        ));
    }
    if config.auto_route && config.iproute2_rule_index >= 32766 - route::PRIORITY_SPAN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN iproute2-rule-index must leave room before the main routing table rule",
        ));
    }
    if config.auto_redirect && !config.auto_route {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN auto-redirect requires auto-route",
        ));
    }
    if config.mark_mode() {
        for name in config
            .route_address_set
            .iter()
            .chain(&config.route_exclude_address_set)
        {
            if !providers.contains_key(name) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("TUN route rule provider {name:?} not found"),
                ));
            }
        }
    }
    let dns_targets = config.dns_targets()?;
    let name = if config.device.is_empty() {
        "Meta%d"
    } else {
        &config.device
    };
    let mut builder = DeviceBuilder::new().name(name).mtu(mtu);
    if let Some(first) = config.ipv4.first() {
        builder = builder.ipv4(first.addr(), first.prefix_len(), None);
    }
    for network in &config.ipv6 {
        builder = builder.ipv6(network.addr(), network.prefix_len());
    }
    let device = Arc::new(builder.build_async()?);
    for extra in config.ipv4.iter().skip(1) {
        device.add_address_v4(extra.addr(), extra.prefix_len())?;
    }
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(usize::from(mtu))
        .tcp_recv_buffer_size(64 * 1024)
        .tcp_send_buffer_size(64 * 1024)
        .build()?;
    let monitor = config
        .auto_detect_interface
        .then(|| Monitor::start(device.name()?))
        .transpose()?;
    let routes = config
        .auto_route
        .then(|| route::Routes::install(config, &device.name()?))
        .transpose()?;
    let redirect = config
        .auto_redirect
        .then(|| redirect::Redirect::install(config, &device.name()?, providers))
        .transpose()?;
    Ok(Bound {
        redirect,
        _routes: routes,
        monitor,
        _routing_mark: config
            .mark_mode()
            .then(|| RoutingMark::new(config.output_mark())),
        device,
        stack,
        runner: runner.ok_or_else(|| io::Error::other("missing TUN stack runner"))?,
        udp: udp.ok_or_else(|| io::Error::other("missing TUN UDP listener"))?,
        tcp: tcp.ok_or_else(|| io::Error::other("missing TUN TCP listener"))?,
        mtu: usize::from(mtu),
        drop_empty_udp: config.stack == StackMode::System,
        dns_targets,
    })
}

impl RelayStream for TcpStream {
    async fn transfer(
        mut client: BufReader<Self>,
        mut origin: Metered<TcpTunnel>,
    ) -> io::Result<()> {
        copy_bidirectional(&mut client, &mut origin).await?;
        Ok(())
    }
}

pub(crate) async fn serve(
    bound: Bound,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    listener_name: Option<Arc<str>>,
    stop: CancellationToken,
) -> io::Result<()> {
    let (mut input, mut output) = bound.stack.split();
    let mut tasks = JoinSet::new();
    let device = Arc::clone(&bound.device);
    tasks.spawn(async move {
        let mut buffer = vec![0; bound.mtu];
        loop {
            let size = device.recv(&mut buffer).await?;
            input.send(buffer[..size].to_vec()).await?;
        }
    });
    let device = Arc::clone(&bound.device);
    tasks.spawn(async move {
        while let Some(packet) = output.next().await {
            let packet = packet?;
            if device.send(&packet).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    });
    tasks.spawn(bound.runner);
    let context = ServeContext {
        runtime: Arc::clone(&runtime),
        manager: Arc::clone(&manager),
        listener_name: listener_name.clone(),
        dns_targets: Arc::clone(&bound.dns_targets),
    };
    tasks.spawn(serve_tcp(bound.tcp, context.clone()));
    if let Some(redirect) = bound.redirect {
        tasks.spawn(redirect.serve(runtime, manager, listener_name));
    }
    let udp = serve_udp(
        bound.udp,
        Arc::clone(&bound.device),
        context,
        bound.drop_empty_udp,
        stop.clone(),
    );
    let refresh = async {
        if let Some(monitor) = &bound.monitor {
            monitor.refresh().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(udp);
    let result = tokio::select! {
        _ = refresh => unreachable!(),
        result = &mut udp => result,
        result = tasks.join_next() => {
            stop.cancel();
            let _ = udp.await;
            match result {
                Some(Ok(result)) => result,
                Some(Err(error)) => Err(io::Error::other(error)),
                None => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    };
    tasks.shutdown().await;
    result
}

fn resolve_listener(snapshot: &crate::runtime::Snapshot, name: Option<&str>) -> Listener {
    name.and_then(|name| snapshot.config.named_listeners.get(name).cloned())
        .map_or(Listener::Default(Protocol::Tun), Listener::Named)
}

fn peer(source: SocketAddr, listener: Listener) -> Peer {
    Peer {
        source,
        inbound: SocketAddr::from(([0, 0, 0, 0], 0)),
        dscp: 0,
        listener,
    }
}

fn hijacks_dns(targets: &[SocketAddr], target: SocketAddr) -> bool {
    targets
        .iter()
        .any(|address| *address == target || (address.ip().is_unspecified() && target.port() == 53))
}

#[derive(Clone)]
struct ServeContext {
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    listener_name: Option<Arc<str>>,
    dns_targets: Arc<[SocketAddr]>,
}

async fn serve_tcp(mut listener: TcpListener, context: ServeContext) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    while let Some((stream, source, target)) = listener.next().await {
        while tasks.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        if hijacks_dns(&context.dns_targets, target) {
            let runtime = Arc::clone(&context.runtime);
            tasks.spawn(async move {
                let _permit = permit;
                dns::serve_connection(stream, &runtime, true).await;
            });
            continue;
        }
        let snapshot = context.runtime.snapshot();
        let manager = Arc::clone(&context.manager);
        let resolved = resolve_listener(&snapshot, context.listener_name.as_deref());
        tasks.spawn(async move {
            let _permit = permit;
            let inbound = peer(source, resolved);
            let _ = inbound
                .relay(
                    BufReader::new(stream),
                    transparent::target(target),
                    &snapshot,
                    &manager,
                    ("Tun", ""),
                    Vec::new(),
                )
                .await;
        });
    }
    Err(io::ErrorKind::BrokenPipe.into())
}

struct Reply {
    device: Arc<AsyncDevice>,
    peer: SocketAddr,
}

impl DatagramReply for Reply {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let builder = match (source, self.peer) {
            (SocketAddr::V4(source), SocketAddr::V4(peer)) => {
                PacketBuilder::ipv4(source.ip().octets(), peer.ip().octets(), 64)
                    .udp(source.port(), peer.port())
            }
            (SocketAddr::V6(source), SocketAddr::V6(peer)) => {
                PacketBuilder::ipv6(source.ip().octets(), peer.ip().octets(), 64)
                    .udp(source.port(), peer.port())
            }
            _ => return,
        };
        buffer.clear();
        if builder.write(buffer, payload).is_ok() {
            let _ = self.device.send(buffer).await;
        }
    }
}

async fn serve_udp(
    socket: UdpSocket,
    device: Arc<AsyncDevice>,
    context: ServeContext,
    drop_empty: bool,
    stop: CancellationToken,
) -> io::Result<()> {
    let (mut receiver, _writer) = socket.split();
    let sessions = Arc::new(Mutex::new(
        HashMap::<SocketAddr, mpsc::Sender<Packet>>::new(),
    ));
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let dns_slots = Arc::new(Semaphore::new(dns::MAX_CONCURRENT));
    let mut tasks = JoinSet::new();
    let result = loop {
        let received = tokio::select! {
            () = stop.cancelled() => break Ok(()),
            datagram = receiver.next() => datagram,
        };
        let Some((payload, source, target)) = received else {
            break Err(io::ErrorKind::BrokenPipe.into());
        };
        if drop_empty && payload.is_empty() {
            continue;
        }
        while tasks.try_join_next().is_some() {}
        if hijacks_dns(&context.dns_targets, target) {
            if let Ok(permit) = Arc::clone(&dns_slots).try_acquire_owned() {
                let snapshot = context.runtime.snapshot();
                let mut reply = Reply {
                    device: Arc::clone(&device),
                    peer: source,
                };
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(response) = dns::respond_hijacked(&payload, &snapshot, true).await {
                        reply.send(&mut Vec::new(), target, &response).await;
                    }
                });
            }
            continue;
        }
        let packet = Packet {
            target: transparent::target(target),
            payload,
        };
        let mut session_map = sessions.lock().await;
        let packet = if let Some(sender) = session_map.get(&source) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            }
        } else {
            packet
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
        let _ = sender.try_send(packet);
        session_map.insert(source, sender.clone());
        let sessions = Arc::clone(&sessions);
        let device = Arc::clone(&device);
        let snapshot = context.runtime.snapshot();
        let manager = Arc::clone(&context.manager);
        let resolved = resolve_listener(&snapshot, context.listener_name.as_deref());
        tasks.spawn(async move {
            let _permit = permit;
            let reply = Reply {
                device,
                peer: source,
            };
            run_session(
                receiver,
                reply,
                &snapshot,
                &peer(source, resolved),
                &manager,
                ("Tun", ""),
            )
            .await;
            let mut sessions = sessions.lock().await;
            if sessions
                .get(&source)
                .is_some_and(|current| current.same_channel(&sender))
            {
                sessions.remove(&source);
            }
        });
    };
    tasks.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_patch_keeps_omitted_fields_and_resets_enable() {
        let raw: RawTun = serde_json::from_value(serde_json::json!({
            "enable": false,
            "device": "utun-a",
            "stack": "gvisor",
            "mtu": 1400,
            "auto-route": false,
            "auto-detect-interface": false,
            "dns-hijack": ["198.18.0.2:53"],
        }))
        .unwrap();
        let initial = raw.parse(&RawDnsConfig::default(), false).unwrap();
        assert!(!initial.enable);
        assert_eq!(initial.controller()["enable"], false);
        assert_eq!(initial.controller()["device"], "utun-a");
        assert_eq!(initial.controller()["mtu"], 1400);

        let enabled = initial
            .patched(serde_json::from_value(serde_json::json!({"enable": true})).unwrap())
            .unwrap();
        assert!(enabled.enable);
        assert_eq!(enabled.device, "utun-a");
        assert_eq!(enabled.mtu, 1400);
        assert_eq!(enabled.stack, StackMode::Gvisor);

        let switched = enabled
            .patched(
                serde_json::from_value(serde_json::json!({
                    "enable": true,
                    "device": "utun-b",
                    "stack": "system",
                    "mtu": 1440,
                }))
                .unwrap(),
            )
            .unwrap();
        assert_eq!(switched.device, "utun-b");
        assert_eq!(switched.stack, StackMode::System);
        assert_eq!(switched.mtu, 1440);
        assert_eq!(switched.dns_hijack, vec!["198.18.0.2:53"]);

        // Omitting `enable` resets it to false while retaining patched fields.
        let disabled = switched
            .patched(serde_json::from_value(serde_json::json!({})).unwrap())
            .unwrap();
        assert!(!disabled.enable);
        assert_eq!(disabled.device, "utun-b");
        assert_eq!(disabled.mtu, 1440);
        assert_eq!(disabled.controller()["enable"], false);
        assert_eq!(disabled.controller()["stack"], "System");
    }
}
