//! macOS 与 FreeBSD 没有 `/proc/net/route`，默认网关从路由套接字消息中读取。
use std::{ffi::CStr, net::Ipv4Addr, ptr};

/// `struct rt_msghdr` 的长度，其后是各个套接字地址。
#[cfg(target_os = "macos")]
const HEADER: usize = 92;
#[cfg(target_os = "freebsd")]
const HEADER: usize = 32 + 15 * size_of::<libc::c_ulong>();
/// 套接字地址的对齐，长度为零的地址也占一格。
#[cfg(target_os = "macos")]
const ALIGNMENT: usize = 4;
#[cfg(target_os = "freebsd")]
const ALIGNMENT: usize = size_of::<libc::c_long>();
/// 只对某个网卡生效的路由，FreeBSD 没有这一类。
const SCOPED: i32 = 0x100_0000;

pub(super) fn default_route(interface: Option<&str>) -> Option<(String, Ipv4Addr)> {
    let table = table()?;
    let mut gateways = gateways(&table);
    // 主网卡的默认路由不带网卡限定，指定其他网卡时才用得到带限定的。
    gateways.sort_by_key(|(scoped, ..)| *scoped);
    gateways
        .into_iter()
        .filter(|(scoped, ..)| interface.is_some() || !scoped)
        .filter_map(|(_, index, gateway)| Some((interface_name(index)?, gateway)))
        .find(|(name, _)| interface.is_none_or(|only| only == name))
}

fn table() -> Option<Vec<u8>> {
    let mut query = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    loop {
        let mut size = 0;
        // SAFETY: 第一次调用只写入长度，第二次最多写入 `size` 字节。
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
                return None;
            }
            // 为两次调用之间新增的路由留出空间。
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
                return Some(data);
            }
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return None;
        }
    }
}

/// 各条 IPv4 默认路由是否限定网卡、网卡序号和网关。
fn gateways(mut data: &[u8]) -> Vec<(bool, u32, Ipv4Addr)> {
    let mut gateways = Vec::new();
    while data.len() >= HEADER {
        let length = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        if length < HEADER || length > data.len() {
            break;
        }
        let (message, rest) = data.split_at(length);
        data = rest;
        gateways.extend(gateway(message));
    }
    gateways
}

fn gateway(message: &[u8]) -> Option<(bool, u32, Ipv4Addr)> {
    let number =
        |offset: usize| i32::from_ne_bytes(message[offset..offset + 4].try_into().unwrap());
    let (flags, present) = (number(8), number(12));
    let required = libc::RTF_UP | libc::RTF_GATEWAY;
    if flags & required != required {
        return None;
    }
    let mut addresses = &message[HEADER..];
    let mut next = |kind: i32| {
        (present & kind != 0).then(|| {
            let length = usize::from(*addresses.first().unwrap_or(&0));
            let value = addresses.get(..length).unwrap_or_default();
            let padded = length.next_multiple_of(ALIGNMENT).max(ALIGNMENT);
            addresses = addresses.get(padded..).unwrap_or_default();
            value
        })
    };
    let destination = next(libc::RTA_DST)?;
    let gateway = next(libc::RTA_GATEWAY)?;
    let mask = next(libc::RTA_NETMASK)?;
    let inet = |address: &[u8]| address.get(1).copied().map(i32::from) == Some(libc::AF_INET);
    if !inet(destination)
        || !inet(gateway)
        || ipv4(destination) != Ipv4Addr::UNSPECIFIED
        || ipv4(mask) != Ipv4Addr::UNSPECIFIED
    {
        return None;
    }
    let index = u32::from(u16::from_ne_bytes([message[4], message[5]]));
    Some((flags & SCOPED != 0, index, ipv4(gateway)))
}

/// 内核会省去地址末尾的零，掩码尤其如此。
fn ipv4(address: &[u8]) -> Ipv4Addr {
    let mut octets = [0; 4];
    for (octet, byte) in octets.iter_mut().zip(address.iter().skip(4)) {
        *octet = *byte;
    }
    octets.into()
}

fn interface_name(index: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: 缓冲区达到要求的长度，成功时写入以 NUL 结尾的名称。
    unsafe {
        if libc::if_indextoname(index, name.as_mut_ptr()).is_null() {
            return None;
        }
        Some(CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(flags: i32, index: u16, addresses: [&[u8]; 3]) -> Vec<u8> {
        let mut data = vec![0; HEADER];
        for address in addresses {
            let start = data.len();
            data.extend_from_slice(address);
            let padded = address.len().next_multiple_of(ALIGNMENT).max(ALIGNMENT);
            data.resize(start + padded, 0);
        }
        let length = data.len() as u16;
        data[..2].copy_from_slice(&length.to_ne_bytes());
        data[4..6].copy_from_slice(&index.to_ne_bytes());
        data[8..12].copy_from_slice(&flags.to_ne_bytes());
        data[12..16].copy_from_slice(&7i32.to_ne_bytes());
        data
    }

    #[test]
    fn reads_the_gateways_of_default_routes_only() {
        let any = [16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let lan = [16, 2, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let router = [16, 2, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let link = [8, 18, 4, 0, 0, 0, 0, 0];
        let up = libc::RTF_UP | libc::RTF_GATEWAY;
        let mut data = message(up, 4, [&any, &router, &[]]);
        data.extend(message(up | SCOPED, 5, [&any, &router, &any]));
        data.extend(message(up, 4, [&lan, &router, &[5, 0, 0, 0, 255]]));
        // `0.0.0.0/1` 与默认路由只差掩码。
        data.extend(message(up, 9, [&any, &router, &[5, 0, 0, 0, 128]]));
        data.extend(message(libc::RTF_UP, 9, [&any, &link, &[]]));
        let router = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(gateways(&data), [(false, 4, router), (true, 5, router)]);
    }
}
