use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use etherparse::PacketBuilder;
use futures_util::{SinkExt, StreamExt};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use netstack_smoltcp::{Runner, Stack, StackBuilder, TcpListener, TcpStream, UdpSocket};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::{
    io::BufReader,
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use super::{
    Listener, Peer, Protocol, RelayStream, run,
    socks5_udp::{DatagramReply, Packet, PacketQueue, run_session},
    transparent,
};
use crate::{
    dns::{self, RawDnsConfig},
    egress::{Monitor, default_interface_name, log_default_interface},
    rules::provider::RuleProvider,
    runtime::Runtime,
    tunnel::statistics::Manager,
};

#[cfg(any(target_os = "android", test))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod android;
#[cfg(any(target_os = "android", target_os = "macos", target_os = "linux"))]
mod descriptor;
mod icmp;
mod loopback;
mod networks;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod notifications;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod redirect;
#[cfg(target_os = "linux")]
mod resolved;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod route;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "tun/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "tun/macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "tun/windows.rs"]
mod platform;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
#[path = "tun/other.rs"]
mod platform;

use platform::AsyncDevice;

/// Policy routing and `auto-redirect` only exist there. mihomo ignores the latter elsewhere.
const LINUX: bool = cfg!(any(target_os = "linux", target_os = "android"));

const MAX_CLIENTS: usize = 1024;
const QUEUE_SIZE: usize = 128;
/// Keep the normal allowance per source. All sources together may queue
/// at most 8 MiB of extra payload and at most 8192 extra datagrams.
const BURST_BYTES: usize = 8 * 1024 * 1024;
const BURST_QUEUE: usize = 1024;
/// The TCP windows and receive bridge are large enough for separate mappings.
/// The send bridge has its own smaller cap and is allocated only on demand.
const TCP_BUFFER_SIZE: u32 = 40 * 1024;
const _: () = assert!(TCP_BUFFER_SIZE as usize > crate::memory::MAPPED_BLOCK);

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
#[serde(default, rename_all = "kebab-case")]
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
    inet6_address: Option<Vec<Ipv6Net>>,
    inet4_route_address: Vec<Ipv4Net>,
    inet6_route_address: Vec<Ipv6Net>,
    inet4_route_exclude_address: Vec<Ipv4Net>,
    inet6_route_exclude_address: Vec<Ipv6Net>,
    gso: bool,
    gso_max_size: u32,
    loopback_address: Vec<IpAddr>,
    exclude_src_port: Vec<u16>,
    exclude_src_port_range: Vec<String>,
    exclude_dst_port: Vec<u16>,
    exclude_dst_port_range: Vec<String>,
    include_android_user: Vec<i64>,
    include_package: Vec<String>,
    exclude_package: Vec<String>,
    include_mac_address: Vec<String>,
    exclude_mac_address: Vec<String>,
    endpoint_independent_nat: bool,
    udp_timeout: i64,
    icmp_timeout: i64,
    disable_icmp_forwarding: bool,
    congestion_controller: String,
    file_descriptor: i64,
    recvmsgx: Option<bool>,
    sendmsgx: bool,
    processors_per_channel: Option<i64>,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
struct RouteSelectors {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    loopback_address: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_src_port: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_src_port_range: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_dst_port: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_dst_port_range: Vec<String>,
}

/// 额外的 TUN 选项，按原配置在 `GET /configs` 中回显。
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct Extra {
    #[serde(skip_serializing_if = "is_false")]
    gso: bool,
    #[serde(skip_serializing_if = "is_zero")]
    gso_max_size: u32,
    #[serde(flatten)]
    selectors: RouteSelectors,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include_android_user: Vec<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include_package: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_package: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include_mac_address: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_mac_address: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    endpoint_independent_nat: bool,
    #[serde(skip_serializing_if = "is_zero")]
    udp_timeout: i64,
    #[serde(skip_serializing_if = "is_zero")]
    icmp_timeout: i64,
    #[serde(skip_serializing_if = "is_false")]
    disable_icmp_forwarding: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    congestion_controller: String,
    file_descriptor: i64,
    #[serde(skip_serializing_if = "is_false")]
    recvmsgx: bool,
    #[serde(skip_serializing_if = "is_false")]
    sendmsgx: bool,
    #[serde(skip_serializing_if = "is_zero")]
    processors_per_channel: i64,
}

impl Default for Extra {
    fn default() -> Self {
        Self {
            gso: false,
            gso_max_size: 0,
            selectors: RouteSelectors::default(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            endpoint_independent_nat: false,
            udp_timeout: 0,
            icmp_timeout: 0,
            disable_icmp_forwarding: false,
            congestion_controller: String::new(),
            file_descriptor: 0,
            recvmsgx: true,
            sendmsgx: false,
            processors_per_channel: 1,
        }
    }
}

impl Extra {
    fn sorted(mut self) -> Self {
        self.include_android_user.sort_unstable();
        self.include_package.sort_unstable();
        self.exclude_package.sort_unstable();
        self.include_mac_address.sort_unstable();
        self.exclude_mac_address.sort_unstable();
        self
    }

    fn patch(&mut self, patch: ExtraPatch) {
        macro_rules! set {
            ($($field:ident),*) => {
                $(if let Some(value) = patch.$field {
                    self.$field = value;
                })*
            };
        }
        set!(
            gso,
            gso_max_size,
            include_android_user,
            include_package,
            exclude_package,
            include_mac_address,
            exclude_mac_address,
            endpoint_independent_nat,
            udp_timeout,
            icmp_timeout,
            congestion_controller,
            file_descriptor,
            recvmsgx,
            sendmsgx,
            processors_per_channel
        );
        if let Some(addresses) = patch.loopback_address {
            self.selectors.loopback_address = addresses;
        }
        *self = std::mem::take(self).sorted();
    }
}

/// `PATCH /configs` 可更新的 [`Extra`] 字段；固定版不更新端口排除列表和 `disable-icmp-forwarding`。
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct ExtraPatch {
    gso: Option<bool>,
    gso_max_size: Option<u32>,
    loopback_address: Option<Vec<IpAddr>>,
    include_android_user: Option<Vec<i64>>,
    include_package: Option<Vec<String>>,
    exclude_package: Option<Vec<String>>,
    include_mac_address: Option<Vec<String>>,
    exclude_mac_address: Option<Vec<String>>,
    endpoint_independent_nat: Option<bool>,
    udp_timeout: Option<i64>,
    icmp_timeout: Option<i64>,
    congestion_controller: Option<String>,
    file_descriptor: Option<i64>,
    recvmsgx: Option<bool>,
    sendmsgx: Option<bool>,
    processors_per_channel: Option<i64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// 路由网段按配置原样保存，用于回显和 `PATCH` 整体替换；转发使用合并后的列表。
#[derive(Clone, Default, PartialEq, Eq)]
struct RouteLists {
    route_address: Vec<IpNet>,
    route_exclude_address: Vec<IpNet>,
    inet4_route_address: Vec<Ipv4Net>,
    inet6_route_address: Vec<Ipv6Net>,
    inet4_route_exclude_address: Vec<Ipv4Net>,
    inet6_route_exclude_address: Vec<Ipv6Net>,
}

impl RouteLists {
    fn merged(&self) -> (Vec<IpNet>, Vec<IpNet>) {
        let include = self
            .route_address
            .iter()
            .copied()
            .chain(self.inet4_route_address.iter().copied().map(IpNet::V4))
            .chain(self.inet6_route_address.iter().copied().map(IpNet::V6))
            .collect();
        let exclude = self
            .route_exclude_address
            .iter()
            .copied()
            .chain(
                self.inet4_route_exclude_address
                    .iter()
                    .copied()
                    .map(IpNet::V4),
            )
            .chain(
                self.inet6_route_exclude_address
                    .iter()
                    .copied()
                    .map(IpNet::V6),
            )
            .collect();
        (include, exclude)
    }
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
    #[serde(deserialize_with = "one_or_many")]
    loopback_address: Vec<IpAddr>,
    udp_timeout: i64,
    icmp_timeout: i64,
    disable_icmp_forwarding: bool,
    #[serde(deserialize_with = "one_or_many")]
    exclude_src_port: Vec<u16>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_src_port_range: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_dst_port: Vec<u16>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_dst_port_range: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    include_android_user: Vec<i64>,
    #[serde(deserialize_with = "one_or_many")]
    include_package: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    exclude_package: Vec<String>,
    file_descriptor: i64,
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
    /// 只在绑定设备时确定。不能让系统把查询交给没有解析器的 TUN。
    system_dns: bool,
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
    routes: RouteLists,
    extra: Extra,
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
    #[serde(flatten)]
    extra: ExtraPatch,
}

impl Config {
    /// 将系统 DNS 接管状态纳入设备配置比较。仅切换解析器时，未接管系统 DNS 的设备继续运行。
    pub(crate) fn for_device(&self, has_resolver: bool) -> Self {
        let mut config = self.clone();
        config.system_dns = self.enable && has_resolver && self.can_set_system_dns();
        config
    }

    /// 运行中的顶层 TUN 仅在其他设备参数变化时重建。固定版的设备比较不含
    /// 端口排除和回环地址列表，单改它们时内核选路和控制器均沿用设备已应用的列表。
    pub(crate) fn for_reload(&mut self, has_resolver: bool, active: Option<&Self>) -> Self {
        let mut next = self.for_device(has_resolver);
        if let Some(current) = active
            && self.enable
            && self.extra.selectors != current.extra.selectors
        {
            next.extra.selectors.clone_from(&current.extra.selectors);
            if next == *current {
                self.extra.selectors.clone_from(&current.extra.selectors);
            } else {
                next.extra.selectors.clone_from(&self.extra.selectors);
            }
        }
        next
    }

    fn uses_host_device(&self) -> bool {
        cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos"
        )) && self.extra.file_descriptor > 0
    }

    fn can_set_system_dns(&self) -> bool {
        if self.dns_mode_or_default() == "disabled" || self.dns_servers().is_empty() {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            self.extra.file_descriptor == 0 && resolved::installed()
        }
        #[cfg(not(target_os = "linux"))]
        {
            cfg!(windows) || (cfg!(target_os = "macos") && self.extra.file_descriptor == 0)
        }
    }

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
        let routes = &mut next.routes;
        if let Some(route_address) = patch.route_address {
            routes.route_address = route_address;
        }
        if let Some(v4) = patch.inet4_route_address {
            routes.inet4_route_address = v4;
        }
        if let Some(v6) = patch.inet6_route_address {
            routes.inet6_route_address = v6;
        }
        if let Some(route_exclude_address) = patch.route_exclude_address {
            routes.route_exclude_address = route_exclude_address;
        }
        if let Some(v4) = patch.inet4_route_exclude_address {
            routes.inet4_route_exclude_address = v4;
        }
        if let Some(v6) = patch.inet6_route_exclude_address {
            routes.inet6_route_exclude_address = v6;
        }
        (next.route_address, next.route_exclude_address) = routes.merged();
        next.extra.patch(patch.extra);
        if let Some(route_address_set) = patch.route_address_set {
            next.route_address_set = route_address_set;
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
        // 禁用时控制器仍保存并回显范围原文。启用时即使补丁没有再写 UID，
        // 也要先校验此前保存的各项，不能带着空的排除列表创建路由。
        if !next.enable {
            next.uid_exclusions.clear();
        } else if uid_changed || !self.enable {
            next.uid_exclusions = networks::uid_exclusions(
                &next.include_uid,
                &next.include_uid_range,
                &next.exclude_uid,
                &next.exclude_uid_range,
            )?;
        }
        Ok(next)
    }

    /// `running` 为运行中的顶层 TUN 网卡名；未设置 `device` 时与固定版一样回显实际名称。
    fn stack_label(&self) -> &'static str {
        match self.stack {
            StackMode::System => "System",
            StackMode::Gvisor => "gVisor",
            StackMode::Mixed => "Mixed",
            StackMode::Mips => "Mips",
        }
    }

    pub(crate) fn controller(&self, running: Option<&str>) -> serde_json::Value {
        let stack = self.stack_label();
        fn sorted<T: Clone + Ord>(items: &[T]) -> Vec<T> {
            let mut items = items.to_vec();
            items.sort();
            items
        }
        let mut config = serde_json::to_value(&self.extra).unwrap();
        for (key, value) in [
            ("enable", self.enable.into()),
            (
                "device",
                match running {
                    Some(name) if self.device.is_empty() && !self.uses_host_device() => name.into(),
                    _ => self.device.clone().into(),
                },
            ),
            ("stack", stack.into()),
            ("dns-mode", self.dns_mode.clone().into()),
            ("auto-route", self.auto_route.into()),
            ("auto-detect-interface", self.auto_detect_interface.into()),
            ("dns-hijack", serde_json::json!(sorted(&self.dns_hijack))),
        ] {
            config[key] = value;
        }
        // A running mihomo TUN echoes the GSO size it filled in.
        if running.is_some() && self.extra.gso_max_size == 0 {
            config["gso-max-size"] = 65536.into();
        }
        let routes = &self.routes;
        for (key, value) in [
            ("inet4-address", serde_json::json!(sorted(&self.ipv4))),
            ("inet6-address", serde_json::json!(sorted(&self.ipv6))),
            (
                "route-address",
                serde_json::json!(sorted(&routes.route_address)),
            ),
            (
                "route-exclude-address",
                serde_json::json!(sorted(&routes.route_exclude_address)),
            ),
            (
                "inet4-route-address",
                serde_json::json!(sorted(&routes.inet4_route_address)),
            ),
            (
                "inet6-route-address",
                serde_json::json!(sorted(&routes.inet6_route_address)),
            ),
            (
                "inet4-route-exclude-address",
                serde_json::json!(sorted(&routes.inet4_route_exclude_address)),
            ),
            (
                "inet6-route-exclude-address",
                serde_json::json!(sorted(&routes.inet6_route_exclude_address)),
            ),
        ] {
            if value.as_array().is_some_and(|entries| !entries.is_empty()) {
                config[key] = value;
            }
        }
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
        for (key, value) in [
            (
                "route-address-set",
                serde_json::json!(sorted(&self.route_address_set)),
            ),
            (
                "route-exclude-address-set",
                serde_json::json!(sorted(&self.route_exclude_address_set)),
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

    /// The configured `dns-mode`. mihomo treats an unknown one as empty.
    fn dns_mode(&self) -> &str {
        match self.dns_mode.as_str() {
            mode @ ("disabled" | "native" | "hijack") => mode,
            _ => "",
        }
    }

    fn dns_mode_or_default(&self) -> &str {
        match self.dns_mode() {
            "" if self.auto_route && !cfg!(target_os = "macos") => "hijack",
            "" => "disabled",
            mode => mode,
        }
    }

    /// The addresses behind the TUN that answer DNS queries.
    fn dns_servers(&self) -> Vec<IpAddr> {
        let networks = [
            self.ipv4.first().copied().map(IpNet::V4),
            self.ipv6.first().copied().map(IpNet::V6),
        ];
        networks
            .into_iter()
            .flatten()
            .filter_map(next_address)
            .collect()
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn table_index(&self) -> u32 {
        match self.iproute2_table_index {
            0 => networks::DEFAULT_TABLE,
            value => value,
        }
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn rule_index(&self) -> u32 {
        match self.iproute2_rule_index {
            0 => networks::DEFAULT_PRIORITY,
            value => value,
        }
    }

    fn mark_mode(&self) -> bool {
        self.auto_redirect
            && !(self.route_address_set.is_empty() && self.route_exclude_address_set.is_empty())
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn input_mark(&self) -> u32 {
        match self.auto_redirect_input_mark {
            0 => 0x2023,
            value => value,
        }
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn output_mark(&self) -> u32 {
        match self.auto_redirect_output_mark {
            0 => 0x2024,
            value => value,
        }
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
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

/// The address after that of the network, if the network has one.
fn next_address(network: IpNet) -> Option<IpAddr> {
    let next: IpAddr = match network.addr() {
        IpAddr::V4(address) => Ipv4Addr::from_bits(address.to_bits().checked_add(1)?).into(),
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits().checked_add(1)?).into(),
    };
    network.contains(&next).then_some(next)
}

impl RawTun {
    pub(crate) fn parse(
        mut self,
        dns: &RawDnsConfig,
        ipv6_enabled: bool,
    ) -> Result<Config, String> {
        let auto_route = self.auto_route.unwrap_or(true);
        if self.enable {
            if LINUX && auto_route && (253..=255).contains(&self.iproute2_table_index) {
                return Err("TUN iproute2-table-index is reserved by Linux".into());
            }
            if LINUX && auto_route && self.iproute2_rule_index >= 32766 - networks::PRIORITY_SPAN {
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
        // 固定版的顶层 TUN 不读取 `inet4-address`，地址总由 fake-IP 地址池的首个地址派生。
        let addr = match dns.tun_address() {
            Ok(addr) => addr,
            Err(_) if !self.enable => Ipv4Addr::new(198, 18, 0, 1),
            Err(error) => return Err(error),
        };
        let ipv4 = vec![Ipv4Net::new(addr, 30).unwrap()];
        let ipv6 = if ipv6_enabled {
            self.inet6_address
                .unwrap_or_else(|| vec!["fdfe:dcba:9876::1/126".parse().unwrap()])
        } else {
            Vec::new()
        };
        let routes = RouteLists {
            route_address: self.route_address,
            route_exclude_address: self.route_exclude_address,
            inet4_route_address: self.inet4_route_address,
            inet6_route_address: self.inet6_route_address,
            inet4_route_exclude_address: self.inet4_route_exclude_address,
            inet6_route_exclude_address: self.inet6_route_exclude_address,
        };
        let (route_address, route_exclude_address) = routes.merged();
        self.include_interface.sort_unstable();
        self.exclude_interface.sort_unstable();
        self.include_uid.sort_unstable();
        self.include_uid_range.sort_unstable();
        self.exclude_uid.sort_unstable();
        self.exclude_uid_range.sort_unstable();
        let uid_exclusions = if self.enable {
            networks::uid_exclusions(
                &self.include_uid,
                &self.include_uid_range,
                &self.exclude_uid,
                &self.exclude_uid_range,
            )?
        } else {
            Vec::new()
        };
        Ok(Config {
            enable: self.enable,
            device: self.device,
            stack: self.stack,
            dns_mode: self.dns_mode,
            system_dns: false,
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
            route_address,
            route_exclude_address,
            route_address_set: self.route_address_set,
            route_exclude_address_set: self.route_exclude_address_set,
            include_interface: self.include_interface,
            exclude_interface: self.exclude_interface,
            include_uid: self.include_uid,
            include_uid_range: self.include_uid_range,
            exclude_uid: self.exclude_uid,
            exclude_uid_range: self.exclude_uid_range,
            uid_exclusions,
            routes,
            extra: Extra {
                gso: self.gso,
                gso_max_size: self.gso_max_size,
                selectors: RouteSelectors {
                    loopback_address: self.loopback_address,
                    exclude_src_port: self.exclude_src_port,
                    exclude_src_port_range: self.exclude_src_port_range,
                    exclude_dst_port: self.exclude_dst_port,
                    exclude_dst_port_range: self.exclude_dst_port_range,
                },
                include_android_user: self.include_android_user,
                include_package: self.include_package,
                exclude_package: self.exclude_package,
                include_mac_address: self.include_mac_address,
                exclude_mac_address: self.exclude_mac_address,
                endpoint_independent_nat: self.endpoint_independent_nat,
                udp_timeout: self.udp_timeout,
                icmp_timeout: self.icmp_timeout,
                disable_icmp_forwarding: self.disable_icmp_forwarding,
                congestion_controller: self.congestion_controller,
                file_descriptor: self.file_descriptor,
                recvmsgx: self.recvmsgx.unwrap_or(true),
                sendmsgx: self.sendmsgx,
                processors_per_channel: self.processors_per_channel.unwrap_or(1),
            }
            .sorted(),
        })
    }
}

impl RawNamedTun {
    pub(super) fn parse(mut self) -> Result<Config, String> {
        if self.name.is_empty() {
            return Err("TUN listener requires a name".into());
        }
        let routes = RouteLists {
            route_address: self.route_address,
            route_exclude_address: self.route_exclude_address,
            inet4_route_address: self.inet4_route_address,
            inet6_route_address: self.inet6_route_address,
            inet4_route_exclude_address: self.inet4_route_exclude_address,
            inet6_route_exclude_address: self.inet6_route_exclude_address,
        };
        let (route_address, route_exclude_address) = routes.merged();
        self.include_interface.sort_unstable();
        self.exclude_interface.sort_unstable();
        self.include_uid.sort_unstable();
        self.include_uid_range.sort_unstable();
        self.exclude_uid.sort_unstable();
        self.exclude_uid_range.sort_unstable();
        let uid_exclusions = networks::uid_exclusions(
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
            system_dns: false,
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
            route_address,
            route_exclude_address,
            route_address_set: self.route_address_set,
            route_exclude_address_set: self.route_exclude_address_set,
            include_interface: self.include_interface,
            exclude_interface: self.exclude_interface,
            include_uid: self.include_uid,
            include_uid_range: self.include_uid_range,
            exclude_uid: self.exclude_uid,
            exclude_uid_range: self.exclude_uid_range,
            uid_exclusions,
            routes,
            extra: Extra {
                udp_timeout: self.udp_timeout,
                icmp_timeout: self.icmp_timeout,
                disable_icmp_forwarding: self.disable_icmp_forwarding,
                selectors: RouteSelectors {
                    loopback_address: self.loopback_address,
                    exclude_src_port: self.exclude_src_port,
                    exclude_src_port_range: self.exclude_src_port_range,
                    exclude_dst_port: self.exclude_dst_port,
                    exclude_dst_port_range: self.exclude_dst_port_range,
                },
                include_android_user: self.include_android_user,
                include_package: self.include_package,
                exclude_package: self.exclude_package,
                file_descriptor: self.file_descriptor,
                ..Extra::default()
            },
        })
    }
}

/// mihomo v1.19.35 names an unnamed TUN `Meta` and attaches to an idle device of that name.
#[cfg_attr(target_os = "macos", allow(dead_code))]
fn named_or_default(configured: &str) -> String {
    match configured {
        "" => "Meta",
        name => name,
    }
    .to_owned()
}

pub(crate) struct Bound {
    #[cfg(target_os = "linux")]
    _resolved: Option<resolved::Link>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    redirect: Option<redirect::Redirect>,
    routes: Option<platform::Routes>,
    monitor: Monitor,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    _routing_mark: Option<crate::egress::RoutingMark>,
    device: Arc<AsyncDevice>,
    // Keep the exclusion until the device, its routes and its system resolver have gone away.
    _excluded_servers: dns::ExcludedSystemServers,
    stack: Stack,
    runner: Runner,
    udp: UdpSocket,
    tcp: TcpListener,
    mtu: usize,
    drop_empty_udp: bool,
    loopback_addresses: Box<[IpAddr]>,
    icmp: icmp::Handler,
    dns_targets: Arc<[SocketAddr]>,
    address: String,
}

impl Bound {
    pub(crate) fn device_name(&self) -> io::Result<String> {
        platform::name(&self.device)
    }

    /// 与固定版 `[TUN] Tun adapter listening at:` 之后的文本相同。
    pub(crate) fn address(&self) -> &str {
        &self.address
    }
}

pub(crate) fn bind(
    config: &Config,
    providers: &HashMap<String, RuleProvider>,
) -> io::Result<Bound> {
    // mihomo v1.19.35 warns about an unknown `dns-mode` and treats it as empty.
    if config.dns_mode() != config.dns_mode {
        crate::logging::print(
            crate::config::LogLevel::Warning,
            &format!("[TUN] ignored invalid dns-mode: {}", config.dns_mode),
        );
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
    // A host-supplied descriptor never owns routes, even with IPv6 enabled.
    let install_routes =
        !LINUX || (!config.uses_host_device() && (config.auto_route || !config.ipv6.is_empty()));
    if LINUX && install_routes && (253..=255).contains(&config.iproute2_table_index) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN iproute2-table-index is reserved by Linux",
        ));
    }
    if LINUX && config.auto_route && config.iproute2_rule_index >= 32766 - networks::PRIORITY_SPAN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN iproute2-rule-index must leave room before the main routing table rule",
        ));
    }
    let auto_redirect = LINUX && config.auto_redirect;
    if auto_redirect && !config.auto_route {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN auto-redirect requires auto-route",
        ));
    }
    if LINUX && config.mark_mode() {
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
    #[cfg(target_os = "android")]
    let config = &android::with_package_rules(config)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let backend = auto_redirect.then(redirect::Backend::detect).transpose()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let config = &without_unsupported_sets(config, backend);
    // An embedding host owns the interface addresses, MTU and routing policy.
    let provided = config.uses_host_device();
    // 不安装端口选择器时仍需检查范围语法。普通策略路由在 install 内一起解析。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !config.auto_route || provided || config.mark_mode() {
        route::validate_port_ranges(config)?;
    }
    let dns_targets = config.dns_targets()?;
    // Windows can start using this resolver as soon as the adapter is opened.
    let excluded_servers = dns::exclude_system_servers(config.dns_servers());
    let device = Arc::new(platform::open(
        config,
        &platform::device_name(&config.device),
        mtu,
    )?);
    let builder = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(usize::from(mtu))
        .tcp_recv_buffer_size(TCP_BUFFER_SIZE)
        .tcp_send_buffer_size(TCP_BUFFER_SIZE);
    // Keep enough receive space for Wintun uploads even when many other
    // connections are idle. Limit extra windows and reader bridges per stack.
    #[cfg(windows)]
    let builder =
        builder.tcp_recv_tiers([(32, 160 * 1024), (160, 128 * 1024)], 40 * 1024, 16 * 1024);
    let (stack, runner, udp, tcp) = builder.build()?;
    let device_name = platform::name(&device)?;
    // mihomo starts its interface monitor for auto-route or auto-detect-interface and logs the
    // default interface it finds.
    if config.auto_route || config.auto_detect_interface {
        log_default_interface(default_interface_name(&device_name).as_deref());
    }
    let prefixes = |items: Vec<String>| format!("[{}]", items.join(" "));
    let descriptor = if provided {
        format!("(fd={})", config.extra.file_descriptor)
    } else {
        String::new()
    };
    let address = format!(
        "{device_name}{descriptor}({},{}), mtu: {mtu}, auto route: {}, auto redir: {}, ip stack: {}, dns mode: {}",
        prefixes(config.ipv4.iter().map(ToString::to_string).collect()),
        prefixes(config.ipv6.iter().map(ToString::to_string).collect()),
        config.auto_route,
        auto_redirect,
        config.stack_label(),
        config.dns_mode(),
    );
    let monitor = Monitor::start(&device_name, config.auto_detect_interface)?;
    let routes = install_routes
        .then(|| platform::Routes::install(config, &device))
        .transpose()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let redirect = backend
        .map(|backend| redirect::Redirect::install(config, &device_name, providers, backend))
        .transpose()?;
    #[cfg(target_os = "linux")]
    let resolved = if config.system_dns {
        resolved::Link::configure(&device_name, &config.dns_servers())
    } else {
        None
    };
    Ok(Bound {
        #[cfg(target_os = "linux")]
        _resolved: resolved,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        redirect,
        routes,
        monitor,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        _routing_mark: config
            .mark_mode()
            .then(|| crate::egress::RoutingMark::new(config.output_mark())),
        device,
        _excluded_servers: excluded_servers,
        stack,
        runner: runner.ok_or_else(|| io::Error::other("missing TUN stack runner"))?,
        udp: udp.ok_or_else(|| io::Error::other("missing TUN UDP listener"))?,
        tcp: tcp.ok_or_else(|| io::Error::other("missing TUN TCP listener"))?,
        mtu: usize::from(mtu),
        drop_empty_udp: config.stack == StackMode::System,
        icmp: icmp::Handler::new(config),
        loopback_addresses: config
            .extra
            .selectors
            .loopback_address
            .clone()
            .into_boxed_slice(),
        dns_targets,
        address,
    })
}

/// Rule sets select traffic by packet marks that only the nftables rules set. Without those marks
/// nothing would reach the TUN, so route everything into it instead.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn without_unsupported_sets(config: &Config, backend: Option<redirect::Backend>) -> Config {
    let mut config = config.clone();
    if config.mark_mode() && backend == Some(redirect::Backend::Iptables) {
        crate::logging::print(
            crate::config::LogLevel::Warning,
            "[TUN] route-address-set and route-exclude-address-set require nftables, ignoring them",
        );
        config.route_address_set.clear();
        config.route_exclude_address_set.clear();
    }
    config
}

impl RelayStream for TcpStream {}

async fn write_device(device: &AsyncDevice, packet: &[u8]) -> io::Result<()> {
    match device.send(packet).await {
        Ok(size) if size == packet.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        // Wintun has no room while the system does not fetch the packets. Dropping one is
        // what a slow network does as well.
        Err(error)
            if cfg!(windows)
                && matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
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
    let observer = Arc::clone(&runtime);
    let mut icmp = bound.icmp;
    tasks.spawn(async move {
        let mut buffer = vec![0; bound.mtu];
        loop {
            let size = device.recv(&mut buffer).await?;
            if size == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let packet = &mut buffer[..size];
            if icmp.handle(packet, &device, &observer) {
                continue;
            }
            if !bound.loopback_addresses.is_empty()
                && loopback::reflect(packet, &bound.loopback_addresses)
            {
                write_device(&device, packet).await?;
            } else {
                input.send(packet.to_vec()).await?;
            }
        }
    });
    let device = Arc::clone(&bound.device);
    tasks.spawn(async move {
        while let Some(packet) = output.next().await {
            let packet = packet?;
            write_device(&device, &packet).await?;
        }
        Err(io::ErrorKind::BrokenPipe.into())
    });
    tasks.spawn(bound.runner);
    let context = ServeContext {
        runtime,
        manager,
        listener_name,
        dns_targets: Arc::clone(&bound.dns_targets),
    };
    tasks.spawn(serve_tcp(bound.tcp, context.clone()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(redirect) = bound.redirect {
        tasks.spawn(redirect.serve(context.clone()));
    }
    let udp = serve_udp(
        bound.udp,
        Arc::clone(&bound.device),
        context,
        bound.drop_empty_udp,
        stop.clone(),
    );
    let refresh = bound.monitor.refresh();
    let watch = async {
        if let Some(routes) = &bound.routes
            && let Err(error) = routes.watch().await
        {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("[TUN] watch routing: {error}"),
            );
        }
        std::future::pending::<()>().await;
    };
    tokio::pin!(udp);
    let result = tokio::select! {
        _ = refresh => unreachable!(),
        () = watch => unreachable!(),
        result = &mut udp => result,
        result = tasks.join_next() => {
            stop.cancel();
            let _ = udp.await;
            match result {
                Some(Ok(Err(error))) => Err(error),
                Some(Err(error)) => Err(io::Error::other(error)),
                // 即使子任务正常结束，设备此时也已不能继续转发。
                Some(Ok(Ok(()))) | None => Err(io::ErrorKind::BrokenPipe.into()),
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
        accepted_tcp: false,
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
            let _ = run(Box::pin(async move {
                inbound
                    .relay(
                        BufReader::new(stream),
                        transparent::target(target),
                        &snapshot,
                        &manager,
                        ("Tun", ""),
                        Vec::new(),
                    )
                    .await
            }))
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

type Queued = (Packet, Option<OwnedSemaphorePermit>);

/// A stalled flow must not block unrelated traffic, including DNS.
fn enqueue(
    sender: &mpsc::Sender<Queued>,
    packet: Packet,
    budget: &Arc<Semaphore>,
) -> Result<(), Packet> {
    let slot = match sender.try_reserve() {
        Ok(slot) => slot,
        Err(mpsc::error::TrySendError::Full(())) => return Ok(()),
        Err(mpsc::error::TrySendError::Closed(())) => return Err(packet),
    };
    let permit = if sender.max_capacity() - sender.capacity() > QUEUE_SIZE {
        let charge = packet.payload.capacity().max(1024) as u32;
        let Ok(extra) = Arc::clone(budget).try_acquire_many_owned(charge) else {
            return Ok(());
        };
        Some(extra)
    } else {
        None
    };
    slot.send((packet, permit));
    Ok(())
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
        HashMap::<SocketAddr, mpsc::Sender<Queued>>::new(),
    ));
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let budget = Arc::new(Semaphore::new(BURST_BYTES));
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
            match enqueue(sender, packet, &budget) {
                Ok(()) => continue,
                Err(packet) => packet,
            }
        } else {
            packet
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let (sender, receiver) = mpsc::channel(BURST_QUEUE);
        let _ = sender.try_send((packet, None));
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
                PacketQueue::Tun(receiver),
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

    fn udp_packet(size: usize) -> Packet {
        Packet {
            target: transparent::target(([127, 0, 0, 1], 10000).into()),
            payload: vec![0x42; size],
        }
    }

    #[tokio::test]
    async fn udp_bursts_share_space_without_using_another_sources_normal_slots() {
        let budget = Arc::new(Semaphore::new(8192));
        let (first, rx) = mpsc::channel(BURST_QUEUE);
        let mut first_rx = PacketQueue::Tun(rx);
        for _ in 0..QUEUE_SIZE {
            assert!(enqueue(&first, udp_packet(1), &budget).is_ok());
        }
        assert_eq!(budget.available_permits(), 8192);
        assert!(enqueue(&first, udp_packet(8192), &budget).is_ok());
        assert_eq!(budget.available_permits(), 0);

        let (second, second_rx) = mpsc::channel(BURST_QUEUE);
        for _ in 0..=QUEUE_SIZE {
            assert!(enqueue(&second, udp_packet(1), &budget).is_ok());
        }
        assert_eq!(second_rx.len(), QUEUE_SIZE);
        for _ in 0..QUEUE_SIZE {
            assert_eq!(first_rx.recv().await.unwrap().payload, [0x42]);
        }
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(first_rx.recv().await.unwrap().payload.len(), 8192);
        assert_eq!(budget.available_permits(), 8192);

        assert!(enqueue(&second, udp_packet(0), &budget).is_ok());
        assert_eq!(second_rx.len(), QUEUE_SIZE + 1);
        assert_eq!(budget.available_permits(), 8192 - 1024);
        drop(second_rx);
        assert_eq!(budget.available_permits(), 8192);
        let retry = enqueue(&second, udp_packet(9), &budget).unwrap_err();
        assert_eq!(retry.payload.len(), 9);
    }

    #[test]
    fn full_udp_queue_preserves_the_oldest_datagrams_and_releases_permits_on_drop() {
        let budget = Arc::new(Semaphore::new(BURST_BYTES));
        let (sender, mut receiver) = mpsc::channel(BURST_QUEUE);
        assert!(enqueue(&sender, udp_packet(7), &budget).is_ok());
        for _ in 0..BURST_QUEUE {
            assert!(enqueue(&sender, udp_packet(1), &budget).is_ok());
        }
        assert_eq!(receiver.len(), BURST_QUEUE);
        assert_eq!(
            budget.available_permits(),
            BURST_BYTES - (BURST_QUEUE - QUEUE_SIZE) * 1024
        );
        assert_eq!(receiver.try_recv().unwrap().0.payload.len(), 7);
        drop(receiver);
        assert_eq!(budget.available_permits(), BURST_BYTES);
    }

    #[test]
    fn port_filters_change_only_when_the_top_level_device_is_rebuilt() {
        let config = |mtu, port| {
            let raw: RawTun = serde_json::from_value(serde_json::json!({
                "enable": true, "mtu": mtu, "exclude-dst-port": [port],
            }))
            .unwrap();
            raw.parse(&RawDnsConfig::default(), false).unwrap()
        };
        let running = config(1400, 443);
        let mut only_ports = config(1400, 80);
        assert!(only_ports.for_reload(false, Some(&running)) == running);
        assert_eq!(
            only_ports.controller(None)["exclude-dst-port"],
            serde_json::json!([443])
        );
        let mut next = config(1500, 80);
        assert!(next.for_reload(false, Some(&running)) == config(1500, 80));
        assert_eq!(
            next.controller(None)["exclude-dst-port"],
            serde_json::json!([80])
        );
    }

    #[test]
    fn disabled_ranges_are_retained_and_rechecked_on_enable() {
        fn patch(data: serde_json::Value) -> Patch {
            serde_json::from_value(data).unwrap()
        }

        for key in ["include-uid-range", "exclude-uid-range"] {
            let raw: RawTun = serde_json::from_value(serde_json::json!({key: [""]})).unwrap();
            let initial = raw.parse(&RawDnsConfig::default(), false).unwrap();
            let enable = || patch(serde_json::json!({"enable": true}));
            assert!(initial.patched(enable()).is_err());
            let saved = initial
                .patched(patch(serde_json::json!({key: ["1008:1012", ""]})))
                .unwrap();
            assert_eq!(
                saved.controller(None)[key],
                serde_json::json!(["", "1008:1012"])
            );
            assert!(saved.patched(enable()).is_err());
            let fixed = saved
                .patched(patch(serde_json::json!({key: ["1008:1012"]})))
                .unwrap();
            assert!(!fixed.patched(enable()).unwrap().uid_exclusions.is_empty());
        }
    }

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
        assert_eq!(initial.controller(None)["enable"], false);
        assert_eq!(initial.controller(None)["device"], "utun-a");
        assert_eq!(initial.controller(None)["mtu"], 1400);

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
        assert_eq!(disabled.controller(None)["enable"], false);
        assert_eq!(disabled.controller(None)["stack"], "System");
    }
}
