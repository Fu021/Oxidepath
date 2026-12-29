use std::{
    collections::HashMap,
    ffi::CString,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    ptr,
    sync::Arc,
};

use ipnet::IpNet;
use socket2::SockRef;

use super::Route;

pub(super) fn uses_mark() -> bool {
    false
}

pub(super) fn mark(_: &SockRef<'_>, _: u32) -> io::Result<()> {
    Ok(())
}

pub(super) fn bind(socket: &SockRef<'_>, _: IpAddr, name: &str) -> io::Result<()> {
    let index = Some(interface_index(name)?);
    // A dual-stack socket only takes the IPv6 option, which covers mapped IPv4 targets as well.
    if socket.local_addr()?.is_ipv6() {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}

pub(crate) fn interface_index(name: &str) -> io::Result<NonZeroU32> {
    let name = CString::new(name).map_err(io::Error::other)?;
    // SAFETY: the name is NUL-terminated and only read during the call.
    NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
        .ok_or_else(io::Error::last_os_error)
}

fn interface_name(index: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size the call requires and receives a NUL-terminated name.
    unsafe {
        if libc::if_indextoname(index, name.as_mut_ptr()).is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr(name.as_ptr())
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// Reads the whole routing table as routing socket messages.
fn table() -> io::Result<Vec<u8>> {
    let mut query = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    loop {
        let mut size = 0;
        // SAFETY: the first call only writes the size, the second at most `size` bytes.
        unsafe {
            if libc::sysctl(
                query.as_mut_ptr(),
                query.len() as _,
                ptr::null_mut(),
                &mut size,
                ptr::null_mut(),
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            // Leave room for routes added in between.
            size += size / 4 + 1024;
            let mut data = vec![0u8; size];
            if libc::sysctl(
                query.as_mut_ptr(),
                query.len() as _,
                data.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
                0,
            ) == 0
            {
                data.truncate(size);
                return Ok(data);
            }
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
}

/// One entry of the routing table, before its interface index is resolved.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    network: IpNet,
    index: u32,
    scoped: bool,
}

/// The size of `struct rt_msghdr`, which the socket addresses follow.
const HEADER: usize = 92;

fn parse(mut data: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    while data.len() >= HEADER {
        let length = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        if length < HEADER || length > data.len() {
            break;
        }
        let (message, rest) = data.split_at(length);
        data = rest;
        entries.extend(parse_entry(message));
    }
    entries
}

fn parse_entry(message: &[u8]) -> Option<Entry> {
    let number =
        |offset: usize| i32::from_ne_bytes(message[offset..offset + 4].try_into().unwrap());
    let flags = number(8);
    let ignored = libc::RTF_REJECT | libc::RTF_BLACKHOLE | libc::RTF_LLINFO | libc::RTF_WASCLONED;
    if flags & libc::RTF_UP == 0 || flags & ignored != 0 {
        return None;
    }
    let mut addresses = &message[HEADER..];
    let mut next = |present: i32| {
        (number(12) & present != 0).then(|| {
            let length = usize::from(*addresses.first().unwrap_or(&0));
            let value = addresses.get(..length).unwrap_or_default();
            let padded = length.next_multiple_of(4).max(4).min(addresses.len());
            addresses = &addresses[padded..];
            value
        })
    };
    let destination = next(libc::RTA_DST)?;
    let _gateway = next(libc::RTA_GATEWAY);
    let mask = next(libc::RTA_NETMASK);
    let network = match i32::from(*destination.get(1)?) {
        libc::AF_INET => {
            let address = Ipv4Addr::from(bytes::<4>(destination, 4));
            let mask = mask.map_or([0xff; 4], |mask| bytes(mask, 4));
            IpNet::new(address.into(), prefix(&mask)?).ok()?
        }
        libc::AF_INET6 => {
            let mut address = bytes::<16>(destination, 8);
            if address[0] == 0xfe && address[1] & 0xc0 == 0x80 {
                // The kernel keeps the interface index inside link-local addresses.
                address[2..4].fill(0);
            }
            let mask = mask.map_or([0xff; 16], |mask| bytes(mask, 8));
            IpNet::new(Ipv6Addr::from(address).into(), prefix(&mask)?).ok()?
        }
        _ => return None,
    };
    // Virtual interfaces also install default routes that lead nowhere.
    if network.prefix_len() == 0 && flags & libc::RTF_GATEWAY == 0 {
        return None;
    }
    Some(Entry {
        network,
        index: u32::from(u16::from_ne_bytes([message[4], message[5]])),
        scoped: flags & libc::RTF_IFSCOPE != 0,
    })
}

/// The kernel cuts trailing zeros off socket addresses, above all off netmasks.
fn bytes<const N: usize>(address: &[u8], offset: usize) -> [u8; N] {
    let mut value = [0; N];
    let present = address.get(offset..).unwrap_or_default();
    let length = present.len().min(N);
    value[..length].copy_from_slice(&present[..length]);
    value
}

fn prefix(mask: &[u8]) -> Option<u8> {
    let ones = mask.iter().take_while(|byte| **byte == 0xff).count();
    let partial = mask.get(ones).copied().unwrap_or(0);
    let length = ones as u32 * 8 + partial.leading_ones();
    let total: u32 = mask.iter().map(|byte| byte.count_ones()).sum();
    // Only contiguous masks describe a network.
    (total == length).then_some(length as u8)
}

pub(super) fn routes(tun: &str) -> io::Result<Vec<Route>> {
    // Looking up a name lists all interfaces, so do it once for each.
    let mut devices = HashMap::<u32, Option<Arc<str>>>::new();
    Ok(parse(&table()?)
        .into_iter()
        .filter_map(|entry| {
            let device = devices
                .entry(entry.index)
                .or_insert_with(|| {
                    interface_name(entry.index)
                        .filter(|name| name != tun && !name.starts_with("lo"))
                        .map(Arc::from)
                })
                .clone()?;
            // Scoped routes belong to an interface other than the primary one.
            Some(Route {
                network: entry.network,
                device,
                metric: entry.scoped.into(),
            })
        })
        .collect())
}

/// TUN installs unscoped routes. A route restricted to a specific interface
/// does not cover traffic from ordinary sockets, even for the same prefix.
pub(crate) fn networks_through(index: u32) -> io::Result<Vec<IpNet>> {
    Ok(unscoped_networks(&table()?, index))
}

fn unscoped_networks(data: &[u8], index: u32) -> Vec<IpNet> {
    parse(data)
        .into_iter()
        .filter(|entry| entry.index == index && !entry.scoped)
        .map(|entry| entry.network)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(flags: i32, index: u16, addresses: &[&[u8]], present: i32) -> Vec<u8> {
        let mut data = vec![0; HEADER];
        for address in addresses {
            data.extend_from_slice(address);
            data.resize(data.len().next_multiple_of(4), 0);
        }
        let length = data.len() as u16;
        data[..2].copy_from_slice(&length.to_ne_bytes());
        data[4..6].copy_from_slice(&index.to_ne_bytes());
        data[8..12].copy_from_slice(&flags.to_ne_bytes());
        data[12..16].copy_from_slice(&present.to_ne_bytes());
        data
    }

    #[test]
    fn reads_default_and_connected_routes_with_shortened_masks() {
        let up = libc::RTF_UP;
        let all = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK;
        let gateway = [16, 2, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let any = [16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lan = [16, 2, 0, 0, 192, 168, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let empty = [0, 0, 0, 0];
        let mask = [7, 0, 0, 0, 255, 255, 255];
        let mut data = message(up | libc::RTF_GATEWAY, 4, &[&any, &gateway, &empty], all);
        data.extend(message(up, 4, &[&lan, &gateway, &mask], all));
        // A default route without a gateway, as an idle utun installs it.
        data.extend(message(up, 9, &[&any, &gateway, &empty], all));
        assert_eq!(
            parse(&data),
            [
                Entry {
                    network: "0.0.0.0/0".parse().unwrap(),
                    index: 4,
                    scoped: false
                },
                Entry {
                    network: "192.168.1.0/24".parse().unwrap(),
                    index: 4,
                    scoped: false
                },
            ]
        );
    }

    #[test]
    fn scoped_route_does_not_mask_a_missing_tun_route() {
        let flags = libc::RTF_UP | libc::RTF_STATIC | libc::RTF_GATEWAY;
        let present = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK;
        let net = [16, 2, 0, 0, 198, 51, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gateway = [16, 2, 0, 0, 198, 18, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let mask = [7, 0, 0, 0, 255, 255, 255];
        let addresses: &[&[u8]] = &[&net, &gateway, &mask];
        let mut data = message(flags | libc::RTF_IFSCOPE, 5, addresses, present);
        data.extend(message(flags, 4, addresses, present));
        assert!(unscoped_networks(&data, 5).is_empty());
        data.extend(message(flags, 5, addresses, present));
        assert_eq!(
            unscoped_networks(&data, 5),
            ["198.51.100.0/24".parse::<IpNet>().unwrap()]
        );
    }

    #[test]
    fn finds_the_interface_of_the_default_route() {
        let routes = routes("utun99").unwrap();
        assert!(routes.iter().any(|route| route.network.prefix_len() == 0));
        for route in &routes {
            interface_index(&route.device).unwrap();
        }
    }
}
