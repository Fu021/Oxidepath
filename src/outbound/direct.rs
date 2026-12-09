use std::{io, net::SocketAddr};

use serde::Deserialize;

use crate::{egress::SocketOptions, tunnel::statistics::make_id};

use super::HealthHistory;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    name: String,
    interface_name: String,
    routing_mark: i64,
    ip_version: String,
    tfo: bool,
    mptcp: bool,
}

pub(crate) struct Direct {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    interface: String,
    mark: i64,
    ip_version: String,
    fast_open: bool,
    multipath: bool,
}

impl Direct {
    pub(super) fn new(options: Options) -> io::Result<Self> {
        if options.name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct requires a name",
            ));
        }
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            interface: options.interface_name,
            mark: options.routing_mark,
            ip_version: options.ip_version,
            fast_open: options.tfo,
            multipath: options.mptcp,
        })
    }

    pub(crate) fn socket_options(&self) -> SocketOptions<'_> {
        SocketOptions {
            interface: (!self.interface.is_empty()).then_some(self.interface.as_str()),
            mark: self.mark as u32,
            fast_open: self.fast_open,
            multipath: self.multipath,
        }
    }

    pub(crate) fn view(&self, view: &mut serde_json::Value) {
        view["interface"] = serde_json::json!(self.interface);
        view["routing-mark"] = self.mark.into();
        view["tfo"] = self.fast_open.into();
        view["mptcp"] = self.multipath.into();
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
}
