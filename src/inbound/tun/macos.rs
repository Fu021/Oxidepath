use std::{
    io::{self, Write},
    mem,
    net::IpAddr,
    os::fd::{FromRawFd, OwnedFd},
    process::Command,
};

use ipnet::IpNet;
use system_configuration::{
    core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        propertylist::CFPropertyList,
        string::CFString,
    },
    dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder},
};
use tun_rs::{AsyncDevice, DeviceBuilder};

use super::{Config, networks};
use crate::{config::LogLevel, logging};

/// The system only accepts `utun` with a number.
pub(super) fn device_name(configured: &str) -> String {
    if !configured.is_empty() {
        if configured
            .strip_prefix("utun")
            .is_some_and(|number| number.parse::<i16>().is_ok())
        {
            return configured.to_owned();
        }
        logging::print(
            LogLevel::Warning,
            &format!(
                "[TUN] Unsupported tunName({configured}) in darwin, force regenerate by ourselves."
            ),
        );
    }
    // mihomo takes the first number that no interface uses.
    (0..)
        .map(|number| format!("utun{number}"))
        .find(|name| crate::egress::interface_index(name).is_err())
        .unwrap()
}

pub(super) fn open(config: &Config, name: &str, mtu: u16) -> io::Result<AsyncDevice> {
    let provided = i32::try_from(config.extra.file_descriptor).unwrap_or_default();
    if provided > 0 {
        // SAFETY: the configuration names an open utun descriptor that nothing else uses.
        return unsafe { AsyncDevice::from_fd(provided) };
    }
    let mut builder = DeviceBuilder::new().name(name).mtu(mtu).with(|options| {
        options.associate_route(false);
    });
    if let Some(first) = config.ipv4.first() {
        builder = builder.ipv4(first.addr(), first.prefix_len(), Some(first.addr()));
    }
    for network in &config.ipv6 {
        builder = builder.ipv6(network.addr(), network.prefix_len());
    }
    let device = builder.build_async()?;
    for extra in config.ipv4.iter().skip(1) {
        device.add_address_v4(extra.addr(), extra.prefix_len())?;
    }
    Ok(device)
}

/// The routes leave with the device, only the name server needs an owner.
pub(super) struct Routes {
    _dns: Option<Resolver>,
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        if config.auto_route {
            let gateways = [
                config
                    .ipv4
                    .first()
                    .map(|network| IpAddr::V4(network.addr())),
                config
                    .ipv6
                    .first()
                    .map(|network| IpAddr::V6(network.addr())),
            ];
            for gateway in gateways.into_iter().flatten() {
                for network in routed(config, gateway.is_ipv4()) {
                    add_route(network, gateway).map_err(|error| {
                        io::Error::new(error.kind(), format!("add route: {network}: {error}"))
                    })?;
                }
            }
        }
        let dns = match config.dns_mode_or_default() {
            "disabled" => None,
            _ => Some(Resolver::register(&device.name()?, &config.dns_servers())?),
        };
        flush_dns_cache();
        Ok(Self { _dns: dns })
    }

    pub(super) async fn watch(&self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        self._dns = None;
        flush_dns_cache();
    }
}

/// The primary interface keeps its default route, more specific ones lead into the TUN.
fn routed(config: &Config, ipv4: bool) -> Vec<IpNet> {
    let configured = config
        .route_address
        .iter()
        .any(|network| network.addr().is_ipv4() == ipv4);
    let mut networks = networks::routed(config, ipv4);
    if configured {
        // The kernel does not route the network of the device itself.
        networks.extend(
            config
                .ipv4
                .iter()
                .filter(|network| ipv4 && network.prefix_len() < 32)
                .map(|network| IpNet::V4(network.trunc())),
        );
    } else {
        networks = networks
            .into_iter()
            .flat_map(|network| {
                if network.prefix_len() == 0 {
                    without_first(network)
                } else {
                    vec![network]
                }
            })
            .collect();
    }
    IpNet::aggregate(&networks)
        .into_iter()
        .filter(|network| network.prefix_len() > 0)
        .collect()
}

/// Everything except the first eighth-bit network, `0.0.0.0/8` or `::/8`, which stays local.
fn without_first(network: IpNet) -> Vec<IpNet> {
    let mut rest = network;
    let mut networks = Vec::with_capacity(8);
    while rest.prefix_len() < 8 {
        let mut halves = rest.subnets(rest.prefix_len() + 1).unwrap();
        rest = halves.next().unwrap();
        networks.extend(halves);
    }
    networks
}

fn socket_address(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => {
            let mut data = vec![0; 16];
            data[..2].copy_from_slice(&[16, libc::AF_INET as u8]);
            data[4..8].copy_from_slice(&address.octets());
            data
        }
        IpAddr::V6(address) => {
            let mut data = vec![0; 28];
            data[..2].copy_from_slice(&[28, libc::AF_INET6 as u8]);
            data[8..24].copy_from_slice(&address.octets());
            data
        }
    }
}

fn add_route(network: IpNet, gateway: IpAddr) -> io::Result<()> {
    // SAFETY: all-zero is a valid header.
    let mut header: libc::rt_msghdr = unsafe { mem::zeroed() };
    let addresses = [network.network(), gateway, network.netmask()]
        .map(socket_address)
        .concat();
    let size = mem::size_of_val(&header);
    header.rtm_msglen = (size + addresses.len()) as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_ADD as u8;
    header.rtm_flags = libc::RTF_UP | libc::RTF_STATIC | libc::RTF_GATEWAY;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK;
    header.rtm_seq = 1;
    // SAFETY: the header is plain data of this size.
    let header = unsafe { std::slice::from_raw_parts((&raw const header).cast::<u8>(), size) };
    let message = [header, &addresses].concat();
    // SAFETY: the new descriptor has no other owner.
    let socket = unsafe {
        let socket = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0);
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(socket)
    };
    // The kernel reports the result of the change as the result of the write.
    std::fs::File::from(socket).write_all(&message)
}

fn flush_dns_cache() {
    std::thread::spawn(|| {
        let result = Command::new("dscacheutil").arg("-flushcache").output();
        if let Err(error) = result {
            logging::print(
                LogLevel::Warning,
                &format!("[TUN] flush DNS cache: {error}"),
            );
        }
    });
}

/// A resolver in the system's dynamic store. It disappears together with this session, even if
/// the process is killed.
struct Resolver(#[allow(dead_code, reason = "keeps the session open")] SCDynamicStore);

// SAFETY: the store is only created and released, and Core Foundation counts references
// atomically.
unsafe impl Send for Resolver {}
unsafe impl Sync for Resolver {}

impl Resolver {
    fn register(device: &str, servers: &[IpAddr]) -> io::Result<Self> {
        let failed = || io::Error::other("set DNS: the system refused the resolver");
        let store = SCDynamicStoreBuilder::<()>::new(format!("oxidepath {device}"))
            .session_keys(true)
            .build()
            .ok_or_else(failed)?;
        let servers = servers
            .iter()
            .map(|server| CFString::new(&server.to_string()))
            .collect::<Vec<_>>();
        // The empty domain matches every name, and the order puts this resolver first.
        let settings: CFDictionary<CFString, CFType> = CFDictionary::from_CFType_pairs(&[
            (
                CFString::new("ServerAddresses"),
                CFArray::from_CFTypes(&servers).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchDomains"),
                CFArray::from_CFTypes(&[CFString::new("")]).as_CFType(),
            ),
            (
                CFString::new("SupplementalMatchOrders"),
                CFArray::from_CFTypes(&[CFNumber::from(1)]).as_CFType(),
            ),
        ]);
        // SAFETY: a dictionary is a property list, and the wrapper takes its own reference.
        let settings =
            unsafe { CFPropertyList::wrap_under_get_rule(settings.as_concrete_TypeRef().cast()) };
        let key = format!(
            "State:/Network/Service/oxidepath-{}/DNS",
            uuid::Uuid::new_v4().simple()
        );
        if store.set_raw(key.as_str(), &settings) {
            Ok(Self(store))
        } else {
            Err(failed())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_routes_leave_out_the_first_network() {
        let networks = without_first("0.0.0.0/0".parse().unwrap());
        let networks = networks.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            networks,
            [
                "128.0.0.0/1",
                "64.0.0.0/2",
                "32.0.0.0/3",
                "16.0.0.0/4",
                "8.0.0.0/5",
                "4.0.0.0/6",
                "2.0.0.0/7",
                "1.0.0.0/8"
            ]
        );
    }
}
