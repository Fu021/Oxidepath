use std::net::SocketAddr;

use serde::Deserialize;

use crate::egress::{AddressFamily, SocketOptions};

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Dialing {
    interface_name: String,
    routing_mark: i64,
    ip_version: String,
    tfo: bool,
    mptcp: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) enum IpVersion {
    #[default]
    Any,
    Ipv4,
    Ipv6,
    PreferIpv4,
    PreferIpv6,
}

impl IpVersion {
    pub(crate) fn order_addresses(self, addresses: &mut Vec<SocketAddr>) {
        match self {
            Self::Ipv4 => addresses.retain(SocketAddr::is_ipv4),
            Self::Ipv6 => addresses.retain(SocketAddr::is_ipv6),
            Self::PreferIpv4 => addresses.sort_by_key(SocketAddr::is_ipv6),
            Self::PreferIpv6 => addresses.sort_by_key(SocketAddr::is_ipv4),
            Self::Any => {}
        }
    }
}

impl Dialing {
    pub(crate) fn ip_version(&self) -> IpVersion {
        match self.ip_version.as_str() {
            "ipv4" => IpVersion::Ipv4,
            "ipv6" => IpVersion::Ipv6,
            "ipv4-prefer" => IpVersion::PreferIpv4,
            "ipv6-prefer" => IpVersion::PreferIpv6,
            _ => IpVersion::Any,
        }
    }

    pub(crate) fn socket_options(&self) -> SocketOptions<'_> {
        SocketOptions {
            interface: (!self.interface_name.is_empty()).then_some(self.interface_name.as_str()),
            mark: self.routing_mark as u32,
            fast_open: self.tfo,
            multipath: self.mptcp,
            preferred_family: match self.ip_version() {
                IpVersion::PreferIpv4 => Some(AddressFamily::Ipv4),
                IpVersion::PreferIpv6 => Some(AddressFamily::Ipv6),
                _ => None,
            },
        }
    }

    pub(crate) fn datagram(self) -> Self {
        Self {
            tfo: false,
            mptcp: false,
            ..self
        }
    }

    /// 控制器保留配置中的有符号标记，不使用套接字设置里的 u32 转换结果。
    pub(crate) fn view(&self) -> (&str, i64, bool, bool) {
        (
            &self.interface_name,
            self.routing_mark,
            self.tfo,
            self.mptcp,
        )
    }

    pub(crate) fn order_addresses(&self, addresses: &mut Vec<SocketAddr>) {
        self.ip_version().order_addresses(addresses);
    }

    pub(super) fn address_family(&self) -> Option<AddressFamily> {
        match self.ip_version() {
            IpVersion::Ipv4 => Some(AddressFamily::Ipv4),
            IpVersion::Ipv6 => Some(AddressFamily::Ipv6),
            _ => None,
        }
    }
}
