//! The host keeps the original TUN descriptor across configuration reloads and restarts.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
};

use tun_rs::AsyncDevice;

pub(super) fn open(number: i64) -> io::Result<Option<AsyncDevice>> {
    if number == 0 {
        return Ok(None);
    }
    // Validate the copy, since the number from the configuration may have been reused since
    // the device was last opened. tun-rs sets nonblocking mode and takes ownership of the fd.
    let descriptor = duplicate(number)?;
    name(descriptor.as_raw_fd())?;
    // SAFETY: this is an owned, open TUN descriptor with the expected packet framing.
    unsafe { AsyncDevice::from_fd(descriptor.into_raw_fd()) }.map(Some)
}

fn duplicate(number: i64) -> io::Result<OwnedFd> {
    let descriptor = RawFd::try_from(number)
        .ok()
        .filter(|fd| *fd > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN descriptor"))?;
    // SAFETY: fcntl validates the number and returns a new descriptor on success.
    let copy = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the copy is open and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub(super) fn name(descriptor: RawFd) -> io::Result<String> {
    // SAFETY: all-zero is valid, and a successful TUNGETIFF fills in the name and flags.
    let request = unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        if libc::ioctl(descriptor, libc::TUNGETIFF as _, &raw mut request) < 0 {
            return Err(io::Error::last_os_error());
        }
        request
    };
    // SAFETY: TUNGETIFF selected the flags member of this union.
    let flags = i32::from(unsafe { request.ifr_ifru.ifru_flags });
    let required = libc::IFF_TUN | libc::IFF_NO_PI;
    if flags & (required | libc::IFF_VNET_HDR) != required {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a TUN descriptor without packet headers",
        ));
    }
    // The type of the characters depends on the processor.
    #[allow(clippy::unnecessary_cast)]
    let name = request.ifr_name.iter().map(|&byte| byte as u8);
    Ok(
        String::from_utf8_lossy(&name.take_while(|&byte| byte != 0).collect::<Vec<_>>())
            .into_owned(),
    )
}

#[cfg(target_os = "macos")]
fn name(descriptor: RawFd) -> io::Result<String> {
    let mut bytes = [0u8; 64];
    let mut length = bytes.len() as libc::socklen_t;
    // SAFETY: the output buffer has the indicated size and both pointers stay valid.
    let result = unsafe {
        libc::getsockopt(
            descriptor,
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            bytes.as_mut_ptr().cast(),
            &raw mut length,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&bytes)
        .ok()
        .and_then(|name| name.to_str().ok())
        .filter(|name| {
            name.strip_prefix("utun")
                .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a utun descriptor"))?;
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[test]
    fn only_zero_requests_a_new_device() {
        assert!(open(0).unwrap().is_none());
        for invalid in [-1, i64::from(i32::MAX) + 1, i64::MAX] {
            assert!(
                matches!(open(invalid), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
    }

    #[test]
    fn reopening_rejects_non_tun_descriptors_without_closing_them() {
        let (original, peer) = UnixDatagram::pair().unwrap();
        let number = i64::from(original.as_raw_fd());
        for _ in 0..2 {
            let copy = duplicate(number).unwrap();
            assert_ne!(copy.as_raw_fd(), original.as_raw_fd());
            drop(copy);
            assert!(open(number).is_err());
            original.send(b"ok").unwrap();
            let mut received = [0; 2];
            assert_eq!(peer.recv(&mut received).unwrap(), 2);
            assert_eq!(&received, b"ok");
        }
    }
}
