use std::{
    collections::HashMap,
    io, mem,
    net::{IpAddr, Ipv4Addr},
    os::windows::io::AsRawSocket,
    ptr,
    sync::Arc,
};

use ipnet::IpNet;
use socket2::SockRef;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable,
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
            GetAdaptersAddresses, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
            IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
            MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6,
        IPV6_UNICAST_IF, SOCKADDR_INET, SOCKET, setsockopt,
    },
};

use super::Route;

/// ZeroTier installs a default route through this address that carries no traffic.
const ZEROTIER_GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(25, 255, 255, 254));

pub(super) fn uses_mark() -> bool {
    false
}

pub(super) fn mark(_: &SockRef<'_>, _: u32) -> io::Result<()> {
    Ok(())
}

pub(super) fn ignore_unreachable_peers(socket: &SockRef<'_>) {
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};
    // _WSAIOW(IOC_VENDOR, 15), which the bindings lack.
    const SIO_UDP_NETRESET: u32 = 0x9800_000f;
    if !matches!(socket.r#type(), Ok(socket2::Type::DGRAM)) {
        return;
    }
    let handle = socket.as_raw_socket() as SOCKET;
    for request in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let disabled = 0u32;
        let mut returned = 0;
        // SAFETY: the input is a live 32-bit integer, and there is no output.
        unsafe {
            WSAIoctl(
                handle,
                request,
                (&raw const disabled).cast(),
                mem::size_of_val(&disabled) as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
                None,
            );
        }
    }
}

pub(crate) fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn text(units: &[u16]) -> String {
    let length = units.iter().position(|unit| *unit == 0);
    String::from_utf16_lossy(&units[..length.unwrap_or(units.len())])
}

/// The index of an interface, by the name shown in the network settings.
pub(crate) fn interface_index(name: &str) -> io::Result<u32> {
    let name = wide(name);
    let mut luid = NET_LUID_LH::default();
    let mut index = 0;
    // SAFETY: the name is NUL-terminated, and both results are written to live variables.
    unsafe {
        check(ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid))?;
        check(ConvertInterfaceLuidToIndex(&luid, &mut index))?;
    }
    Ok(index)
}

pub(super) fn bind(socket: &SockRef<'_>, address: IpAddr, name: &str) -> io::Result<()> {
    let index = interface_index(name)?;
    let handle = socket.as_raw_socket() as SOCKET;
    let set = |level: i32, option: i32, value: u32| {
        // SAFETY: the option value is a live 32-bit integer.
        let result = unsafe {
            setsockopt(
                handle,
                level,
                option,
                (&raw const value).cast(),
                mem::size_of_val(&value) as i32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // A dual-stack socket needs both options, a single-stack one refuses the other. Only the IPv4
    // option takes the index in network byte order.
    let ipv6 = set(IPPROTO_IPV6, IPV6_UNICAST_IF, index);
    let ipv4 = set(IPPROTO_IP, IP_UNICAST_IF, index.to_be());
    if address.is_ipv4() { ipv4 } else { ipv6 }
}

fn from_sockaddr(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member of the union is set, and all bits are valid addresses.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::from(
                address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            )),
            AF_INET6 => Some(IpAddr::from(address.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

fn forward_table() -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    let mut table = ptr::null_mut();
    // SAFETY: on success the call returns a table with `NumEntries` rows, which is copied before
    // it is released.
    unsafe {
        check(GetIpForwardTable2(AF_UNSPEC, &mut table))?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
        .to_vec();
        FreeMibTable(table.cast());
        Ok(rows)
    }
}

fn interface_metric(family: ADDRESS_FAMILY, luid: NET_LUID_LH) -> Option<u32> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: the row selects the interface and receives its settings.
    check(unsafe { GetIpInterfaceEntry(&mut row) }).ok()?;
    row.Connected.then_some(row.Metric)
}

struct Device {
    name: Arc<str>,
    kind: u32,
}

fn device(luid: NET_LUID_LH) -> Option<Device> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: the row selects the interface and receives its settings.
    check(unsafe { GetIfEntry2(&mut row) }).ok()?;
    (row.OperStatus == IfOperStatusUp).then(|| Device {
        name: text(&row.Alias).into(),
        kind: row.Type,
    })
}

pub(super) fn routes(tun: &str) -> io::Result<Vec<Route>> {
    let mut devices = HashMap::new();
    let mut metrics = HashMap::new();
    let mut routes = Vec::new();
    for row in forward_table()? {
        let (Some(address), next_hop) = (
            from_sockaddr(&row.DestinationPrefix.Prefix),
            from_sockaddr(&row.NextHop),
        ) else {
            continue;
        };
        let Ok(network) = IpNet::new(address, row.DestinationPrefix.PrefixLength) else {
            continue;
        };
        let luid = row.InterfaceLuid;
        let Some(Device { name, kind }) = devices
            .entry(row.InterfaceIndex)
            .or_insert_with(|| device(luid))
        else {
            continue;
        };
        if &**name == tun || *kind == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        // Like mihomo, never leave through another VPN's default route.
        if network.prefix_len() == 0
            && (*kind == IF_TYPE_PROP_VIRTUAL || next_hop == Some(ZEROTIER_GATEWAY))
        {
            continue;
        }
        let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
        let Some(metric) = *metrics
            .entry((family, row.InterfaceIndex))
            .or_insert_with(|| interface_metric(family, luid))
        else {
            continue;
        };
        routes.push(Route {
            network,
            device: Arc::clone(name),
            metric: row.Metric.saturating_add(metric),
        });
    }
    Ok(routes)
}

/// Route metrics on this interface. Two routes with the same destination can use different
/// gateways and only one of them belongs to the TUN.
pub(crate) fn networks_through(index: u32) -> io::Result<HashMap<(IpNet, IpAddr), u32>> {
    Ok(forward_table()?
        .iter()
        .filter(|row| row.InterfaceIndex == index)
        .filter_map(|row| {
            let address = from_sockaddr(&row.DestinationPrefix.Prefix)?;
            let network = IpNet::new(address, row.DestinationPrefix.PrefixLength).ok()?;
            let gateway = from_sockaddr(&row.NextHop)?;
            Some(((network.trunc(), gateway), row.Metric))
        })
        .collect())
}

/// A default route of a connected adapter that belongs to no VPN.
pub(crate) struct Uplink {
    pub(crate) device: Arc<str>,
    pub(crate) ipv6: bool,
    pub(crate) metric: u32,
}

pub(crate) fn uplinks(tun: &str) -> io::Result<Vec<Uplink>> {
    Ok(routes(tun)?
        .into_iter()
        .filter(|route| route.network.prefix_len() == 0)
        .map(|route| Uplink {
            ipv6: route.network.addr().is_ipv6(),
            device: route.device,
            metric: route.metric,
        })
        .collect())
}

/// Calls `visit` for every network adapter.
pub(crate) fn adapters(
    flags: u32,
    mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH),
) -> io::Result<()> {
    // Eight-byte elements keep the entries aligned. Microsoft recommends to start with 15 KB.
    let mut buffer = vec![0u64; 15_000 / 8];
    loop {
        let mut size = (buffer.len() * 8) as u32;
        // SAFETY: the buffer has `size` writable bytes.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match code {
            ERROR_BUFFER_OVERFLOW => buffer.resize((size as usize).div_ceil(8) + 128, 0),
            code => {
                check(code)?;
                break;
            }
        }
    }
    let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: the call linked the entries inside the buffer, which outlives the loop.
    while let Some(adapter) = unsafe { current.as_ref() } {
        visit(adapter);
        current = adapter.Next;
    }
    Ok(())
}

/// The friendly name of an adapter.
pub(crate) fn adapter_name(adapter: &IP_ADAPTER_ADDRESSES_LH) -> String {
    let mut length = 0;
    // SAFETY: the name is a NUL-terminated string inside the adapter list.
    unsafe {
        while *adapter.FriendlyName.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(adapter.FriendlyName, length))
    }
}

/// 已启用网卡的名称、地址和前缀。
pub(crate) fn interface_networks() -> Vec<(String, IpNet)> {
    read_networks(true).unwrap_or_default()
}

pub(super) fn read_networks(only_up: bool) -> io::Result<Vec<(String, IpNet)>> {
    let mut networks = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    adapters(flags, |adapter| {
        if only_up && adapter.OperStatus != IfOperStatusUp {
            return;
        }
        let name = adapter_name(adapter);
        let mut current = adapter.FirstUnicastAddress;
        // SAFETY: the addresses are linked inside the adapter list. A socket address has the
        // size that its family requires.
        while let Some(entry) = unsafe { current.as_ref() } {
            current = entry.Next;
            let Some(address) = (unsafe { socket_address(entry.Address.lpSockaddr.cast()) }) else {
                continue;
            };
            if let Ok(network) = IpNet::new(address, entry.OnLinkPrefixLength) {
                networks.push((name.clone(), network));
            }
        }
    })?;
    Ok(networks)
}

/// # Safety
///
/// `address` must be null or point to a socket address of its family's size.
pub(crate) unsafe fn socket_address(address: *const SOCKADDR_INET) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_IN, SOCKADDR_IN6};
    if address.is_null() {
        return None;
    }
    // SAFETY: only the family is read before the size is known.
    unsafe {
        match *address.cast::<ADDRESS_FAMILY>() {
            AF_INET => {
                let address = &*address.cast::<SOCKADDR_IN>();
                Some(IpAddr::from(address.sin_addr.S_un.S_addr.to_ne_bytes()))
            }
            AF_INET6 => {
                let address = &*address.cast::<SOCKADDR_IN6>();
                Some(IpAddr::from(address.sin6_addr.u.Byte))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_interface_of_the_default_route() {
        let routes = routes("oxidepath-test").unwrap();
        assert!(routes.iter().any(|route| route.network.prefix_len() == 0));
        for route in &routes {
            interface_index(&route.device).unwrap();
        }
        assert!(!uplinks("oxidepath-test").unwrap().is_empty());
        let index = interface_index(&routes[0].device).unwrap();
        assert!(!networks_through(index).unwrap().is_empty());
        let networks = interface_networks();
        assert!(
            networks
                .iter()
                .any(|(_, network)| network.addr().is_loopback())
        );
    }
}
