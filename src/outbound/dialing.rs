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

impl Dialing {
    pub(crate) fn socket_options(&self) -> SocketOptions<'_> {
        SocketOptions {
            interface: (!self.interface_name.is_empty()).then_some(self.interface_name.as_str()),
            mark: self.routing_mark as u32,
            fast_open: self.tfo,
            multipath: self.mptcp,
            preferred_family: match self.ip_version.as_str() {
                "ipv4-prefer" => Some(AddressFamily::Ipv4),
                "ipv6-prefer" => Some(AddressFamily::Ipv6),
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

    pub(crate) fn view(&self, view: &mut serde_json::Value) {
        view["interface"] = serde_json::json!(self.interface_name);
        view["routing-mark"] = self.routing_mark.into();
        view["tfo"] = self.tfo.into();
        view["mptcp"] = self.mptcp.into();
    }

    pub(crate) fn order_addresses(&self, addresses: &mut Vec<SocketAddr>) {
        match self.ip_version.as_str() {
            "ipv4" => addresses.retain(SocketAddr::is_ipv4),
            "ipv6" => addresses.retain(SocketAddr::is_ipv6),
            "ipv4-prefer" => addresses.sort_by_key(SocketAddr::is_ipv6),
            "ipv6-prefer" => addresses.sort_by_key(SocketAddr::is_ipv4),
            _ => {}
        }
    }

    pub(super) fn address_family(&self) -> Option<AddressFamily> {
        match self.ip_version.as_str() {
            "ipv4" => Some(AddressFamily::Ipv4),
            "ipv6" => Some(AddressFamily::Ipv6),
            _ => None,
        }
    }
}
