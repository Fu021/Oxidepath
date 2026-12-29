use std::io;

use tun_rs::AsyncDevice;

use super::Config;

pub(super) use super::route::Routes;

pub(super) fn device_name(configured: &str) -> String {
    super::named_or_default(configured)
}

#[cfg(not(target_os = "android"))]
pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    device.name()
}

#[cfg(target_os = "android")]
pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    // SAFETY: all-zero is a valid value, and the kernel only writes the request in the call.
    let request = unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        let descriptor = std::os::fd::AsRawFd::as_raw_fd(device);
        if libc::ioctl(descriptor, libc::TUNGETIFF as _, &raw mut request) < 0 {
            return Err(io::Error::last_os_error());
        }
        request
    };
    let name = request.ifr_name.iter().map(|&byte| byte as u8);
    Ok(
        String::from_utf8_lossy(&name.take_while(|&byte| byte != 0).collect::<Vec<_>>())
            .into_owned(),
    )
}

#[cfg(not(target_os = "android"))]
pub(super) fn open(config: &Config, name: &str, mtu: u16) -> io::Result<AsyncDevice> {
    let mut builder = tun_rs::DeviceBuilder::new().name(name).mtu(mtu);
    if let Some(first) = config.ipv4.first() {
        builder = builder.ipv4(first.addr(), first.prefix_len(), None);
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

/// Android only lets the TUN library take over an open descriptor, so create the device here.
#[cfg(target_os = "android")]
pub(super) fn open(config: &Config, name: &str, mtu: u16) -> io::Result<AsyncDevice> {
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};

    use ipnet::IpNet;

    use crate::netlink;

    let provided = i32::try_from(config.extra.file_descriptor).unwrap_or_default();
    if provided > 0 {
        // The caller handed the descriptor over to this process, like `VpnService` does.
        // SAFETY: the configuration names an open TUN descriptor that nothing else uses.
        return unsafe { AsyncDevice::from_fd(provided) };
    }
    // SAFETY: the path is NUL-terminated, and the new descriptor has no other owner.
    let device = unsafe {
        let descriptor = libc::open(c"/dev/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(descriptor)
    };
    // SAFETY: all-zero is a valid value, and the kernel only accesses the request in the call.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        if name.len() >= request.ifr_name.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN device name is too long",
            ));
        }
        for (target, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = byte as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        let descriptor = std::os::fd::AsRawFd::as_raw_fd(&device);
        if libc::ioctl(descriptor, libc::TUNSETIFF as _, &raw mut request) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let index = netlink::device_index(name)?;
    netlink::enable_device(index, mtu.into())?;
    let networks = config.ipv4.iter().copied().map(IpNet::V4);
    for network in networks.chain(config.ipv6.iter().copied().map(IpNet::V6)) {
        netlink::add_address(index, network)?;
    }
    // SAFETY: the descriptor is an open TUN device, and its ownership moves to the result.
    unsafe { AsyncDevice::from_fd(device.into_raw_fd()) }
}
