use std::{ffi::CStr, net::IpAddr, ptr};

/// 已启用网卡的名称、地址和前缀。
pub(crate) fn interface_networks() -> Vec<(String, ipnet::IpNet)> {
    read_networks(true).unwrap_or_default()
}

pub(super) fn read_networks(only_up: bool) -> std::io::Result<Vec<(String, ipnet::IpNet)>> {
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe fn read_mask(mask: *const libc::sockaddr, _: IpAddr) -> Option<IpAddr> {
        unsafe { read(mask) }
    }
    /// BSD 会截掉掩码末尾的零字节，长度以 `sa_len` 为准，地址族也可能为空。
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    unsafe fn read_mask(mask: *const libc::sockaddr, address: IpAddr) -> Option<IpAddr> {
        if mask.is_null() {
            return None;
        }
        let bytes =
            unsafe { std::slice::from_raw_parts(mask.cast::<u8>(), usize::from((*mask).sa_len)) };
        let copy = |target: &mut [u8], offset: usize| {
            let bytes = bytes.get(offset..).unwrap_or_default();
            let length = bytes.len().min(target.len());
            target[..length].copy_from_slice(&bytes[..length]);
        };
        Some(match address {
            IpAddr::V4(_) => {
                let mut mask = [0; 4];
                copy(&mut mask, 4);
                mask.into()
            }
            IpAddr::V6(_) => {
                let mut mask = [0; 16];
                copy(&mut mask, 8);
                mask.into()
            }
        })
    }

    let mut list = ptr::null_mut();
    // SAFETY: getifaddrs 成功时返回的链表由 freeifaddrs 释放。
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut networks = Vec::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: current 指向 getifaddrs 返回的有效节点。
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if only_up && entry.ifa_flags & libc::IFF_UP as libc::c_uint == 0 {
            continue;
        }
        // SAFETY: 指针由 getifaddrs 填写，可能为空。
        let Some(address) = (unsafe { read(entry.ifa_addr) }) else {
            continue;
        };
        // SAFETY: 同上。
        let mask = unsafe { read_mask(entry.ifa_netmask, address) };
        let network = mask
            .and_then(|mask| ipnet::IpNet::with_netmask(address, mask).ok())
            .unwrap_or_else(|| address.into());
        // SAFETY: ifa_name 是以 NUL 结尾的网卡名。
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        networks.push((name.into_owned(), network));
    }
    // SAFETY: list 由上面的 getifaddrs 分配。
    unsafe { libc::freeifaddrs(list) };
    Ok(networks)
}
