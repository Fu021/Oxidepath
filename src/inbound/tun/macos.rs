use std::{
    io::{self, Write},
    mem,
    net::IpAddr,
    os::fd::{FromRawFd, OwnedFd},
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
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
pub(super) use tun_rs::AsyncDevice;
use tun_rs::DeviceBuilder;

use super::{Config, networks};
use crate::{config::LogLevel, egress, logging};

/// How long the routes of a device that was just closed may take to disappear.
const RELEASE: Duration = Duration::from_secs(2);
const CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// The system only accepts `utun` with a number.
pub(super) fn device_name(configured: &str) -> String {
    if !configured.is_empty() {
        if configured.strip_prefix("utun").is_some_and(|number| {
            number.bytes().all(|byte| byte.is_ascii_digit()) && number.parse::<i16>().is_ok()
        }) {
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
        .find(|name| egress::interface_index(name).is_err())
        .unwrap()
}

pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    device.name()
}

pub(super) fn open(config: &Config, name: &str, mtu: u16) -> io::Result<AsyncDevice> {
    if let Some(device) = super::descriptor::open(config.extra.file_descriptor)? {
        return Ok(device);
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

/// The routes leave with the device, even if the process is killed.
#[derive(Default)]
pub(super) struct Routes {
    device: String,
    index: u32,
    taken: Vec<(IpNet, IpAddr)>,
    servers: Vec<IpAddr>,
    dns: Mutex<Option<Resolver>>,
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        if config.extra.file_descriptor > 0 {
            // Whoever opened the device also routes traffic into it.
            return Ok(Self::default());
        }
        let device = name(device)?;
        let mut taken = Vec::new();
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
                    let result = if networks::own_networks(config).any(|own| own == network) {
                        // The kernel may route the network of the device by itself.
                        add_route(network, gateway).or_else(|error| match error.kind() {
                            io::ErrorKind::AlreadyExists => Ok(()),
                            _ => Err(error),
                        })
                    } else {
                        add_released_route(network, gateway)
                    };
                    result.map_err(|error| {
                        io::Error::new(error.kind(), format!("add route: {network}: {error}"))
                    })?;
                    taken.push((network, gateway));
                }
            }
        }
        let servers = match config.dns_mode_or_default() {
            "disabled" => Vec::new(),
            _ => config.dns_servers(),
        };
        let dns = if servers.is_empty() {
            None
        } else {
            Some(Resolver::register(&device, &servers)?)
        };
        flush_dns_cache();
        Ok(Self {
            index: egress::interface_index(&device)?.get(),
            device,
            taken,
            servers,
            dns: Mutex::new(dns),
        })
    }

    /// Other programs may flush the routing table, and waking up or changing networks may rebuild
    /// it. Without the routes, traffic would silently bypass the TUN.
    pub(super) async fn watch(&self) -> io::Result<()> {
        let mut blocked = false;
        loop {
            tokio::time::sleep(CHECK_INTERVAL).await;
            self.restore_routes(&mut blocked);
            self.restore_resolver();
        }
    }

    fn restore_routes(&self, blocked: &mut bool) {
        if self.taken.is_empty() {
            return;
        }
        let Ok(present) = egress::networks_through(self.index) else {
            return;
        };
        let missing = self
            .taken
            .iter()
            .filter(|(network, _)| !present.contains(network))
            .collect::<Vec<_>>();
        if missing.is_empty() {
            *blocked = false;
            return;
        }
        let result = missing
            .into_iter()
            .map(|(network, gateway)| add_route(*network, *gateway))
            .fold(Ok(()), Result::and);
        match result {
            Ok(()) => {
                *blocked = false;
                logging::print(
                    LogLevel::Warning,
                    "[TUN] routes were removed by another program, restored them",
                );
            }
            // Report a lasting failure once instead of on every check.
            Err(error) if !*blocked => {
                *blocked = true;
                logging::print(LogLevel::Error, &format!("[TUN] restore routes: {error}"));
            }
            Err(_) => {}
        }
    }

    /// The system forgets the resolver if its configuration service restarts.
    fn restore_resolver(&self) {
        let mut dns = self.dns.lock().unwrap();
        if self.servers.is_empty() || dns.as_ref().is_some_and(Resolver::registered) {
            return;
        }
        let lost = dns.take().is_some();
        match Resolver::register(&self.device, &self.servers) {
            Ok(resolver) => {
                *dns = Some(resolver);
                flush_dns_cache();
                logging::print(LogLevel::Warning, "[TUN] restored the DNS server");
            }
            Err(error) if lost => {
                logging::print(LogLevel::Error, &format!("[TUN] restore DNS: {error}"));
            }
            Err(_) => {}
        }
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if self.taken.is_empty() && self.servers.is_empty() {
            return;
        }
        *self.dns.get_mut().unwrap() = None;
        flush_dns_cache();
    }
}

/// The primary interface keeps its default route, more specific ones lead into the TUN.
fn routed(config: &Config, ipv4: bool) -> Vec<IpNet> {
    // Do not combine the networks again afterwards. That could bring back a default route, which
    // conflicts with the one of the primary interface.
    networks::routed(config, ipv4)
        .into_iter()
        .flat_map(without_first)
        .collect()
}

/// The network except the first eight-bit one, `0.0.0.0/8` or `::/8`, which stays local.
fn without_first(network: IpNet) -> Vec<IpNet> {
    if network.prefix_len() >= 8 || !network.network().is_unspecified() {
        return vec![network];
    }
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

/// Reloading the configuration may open the next device before the kernel removed the last one.
fn add_released_route(network: IpNet, gateway: IpAddr) -> io::Result<()> {
    let deadline = Instant::now() + RELEASE;
    loop {
        match add_route(network, gateway) {
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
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
struct Resolver {
    store: SCDynamicStore,
    key: String,
}

// SAFETY: a mutex guards every use of the store, which is not tied to a thread, and Core
// Foundation counts references atomically.
unsafe impl Send for Resolver {}

impl Resolver {
    fn registered(&self) -> bool {
        self.store.get(self.key.as_str()).is_some()
    }

    fn register(device: &str, servers: &[IpAddr]) -> io::Result<Self> {
        let failed = || io::Error::other("set DNS: the system refused the resolver");
        let store = SCDynamicStoreBuilder::<()>::new(format!("oxidepath {device}").as_str())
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
            Ok(Self { store, key })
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
        for network in ["10.0.0.0/7", "0.0.0.0/8", "8000::/1"] {
            let network: IpNet = network.parse().unwrap();
            assert_eq!(without_first(network), [network]);
        }
    }

    #[test]
    fn explicit_exclusions_also_apply_to_the_devices_own_networks() {
        let raw: super::super::RawTun = serde_json::from_value(serde_json::json!({
            "enable": true,
            "route-address": ["192.0.2.0/24", "2001:db8::/64"],
            "route-exclude-address": ["198.18.0.2/32", "fdfe:dcba:9876::2/128"],
        }))
        .unwrap();
        let config = raw.parse(&Default::default(), true).unwrap();
        for (ipv4, excluded, included) in [
            (true, "198.18.0.2", "198.18.0.1"),
            (false, "fdfe:dcba:9876::2", "fdfe:dcba:9876::1"),
        ] {
            let networks = routed(&config, ipv4);
            let contains = |ip: &str| {
                let ip = ip.parse::<IpAddr>().unwrap();
                networks.iter().any(|network| network.contains(&ip))
            };
            assert!(!contains(excluded));
            assert!(contains(included));
        }
    }

    #[test]
    fn two_halves_do_not_combine_into_a_default_route() {
        let raw: super::super::RawTun = serde_json::from_value(serde_json::json!({
            "enable": true,
            "route-address": ["0.0.0.0/1", "128.0.0.0/1", "2000::/3"],
        }))
        .unwrap();
        let config = raw.parse(&Default::default(), true).unwrap();
        let ipv4 = routed(&config, true);
        assert_eq!(ipv4.len(), 8);
        assert!(ipv4.iter().all(|network| network.prefix_len() > 0));
        let networks = routed(&config, false);
        let networks = networks.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(networks, ["2000::/3", "fdfe:dcba:9876::/126"]);
    }
}
