use std::{ffi::CStr, net::IpAddr, ptr};

/// 已启用网卡的名称、地址和前缀。
pub(crate) fn interface_networks() -> Vec<(String, ipnet::IpNet)> {
    // SAFETY: 地址族决定 address 实际指向的结构。
    unsafe fn read(address: *const libc::sockaddr) -> Option<IpAddr> {
        if address.is_null() {
            return None;
        }
        match i32::from(unsafe { (*address).sa_family }) {
            libc::AF_INET => {
                let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
                Some(IpAddr::from(address.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                let address = unsafe { &*address.cast::<libc::sockaddr_in6>() };
                Some(IpAddr::from(address.sin6_addr.s6_addr))
            }
            _ => None,
        }
    }

    let mut list = ptr::null_mut();
    // SAFETY: getifaddrs 成功时返回的链表由 freeifaddrs 释放。
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut networks = Vec::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: current 指向 getifaddrs 返回的有效节点。
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_flags & libc::IFF_UP as libc::c_uint == 0 {
            continue;
        }
        // SAFETY: 两个指针由 getifaddrs 填写，可能为空。
        let (address, mask) = unsafe { (read(entry.ifa_addr), read(entry.ifa_netmask)) };
        let Some(address) = address else {
            continue;
        };
        let network = mask
            .and_then(|mask| ipnet::IpNet::with_netmask(address, mask).ok())
            .unwrap_or_else(|| address.into());
        // SAFETY: ifa_name 是以 NUL 结尾的网卡名。
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        networks.push((name.into_owned(), network));
    }
    // SAFETY: list 由上面的 getifaddrs 分配。
    unsafe { libc::freeifaddrs(list) };
    networks
}
