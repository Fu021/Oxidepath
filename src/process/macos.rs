use std::{
    ffi::CStr,
    io,
    net::{IpAddr, SocketAddr},
    ptr,
};

use super::Owner;
use crate::{logging::go_errno, tunnel::Network};

/// The kinds of records in a socket list, from `bsd/sys/socketvar.h`.
const SOCKET: u32 = 1;
const PROTOCOL_BLOCK: u32 = 0x10;

pub(super) fn find(
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
) -> Result<Owner, String> {
    let list = match network {
        Network::Tcp => c"net.inet.tcp.pcblist_n",
        Network::Udp => c"net.inet.udp.pcblist_n",
    };
    let list = sysctl(list).map_err(|error| go_errno(&error))?;
    let ip = source.ip().to_canonical();
    let pid = search(&list, ip, source.port(), network == Network::Udp, listener)
        .ok_or("process not found")?;
    let path = executable(pid).map_err(|error| go_errno(&error))?;
    Ok(Owner::at(path))
}

fn sysctl(name: &CStr) -> io::Result<Vec<u8>> {
    loop {
        let mut size = 0;
        // SAFETY: the first call only writes the size, the second at most `size` bytes.
        unsafe {
            if libc::sysctlbyname(
                name.as_ptr(),
                ptr::null_mut(),
                &mut size,
                ptr::null_mut(),
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            size += size / 8 + 4096;
            let mut data = vec![0u8; size];
            if libc::sysctlbyname(
                name.as_ptr(),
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

fn number(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..)?
        .first_chunk()
        .map(|value| u32::from_ne_bytes(*value))
}

/// Every socket is a series of records that start with their length and kind. The protocol block
/// comes first and holds the local address, the socket record then names the process.
fn search(
    list: &[u8],
    ip: IpAddr,
    port: u16,
    udp: bool,
    listener: Option<SocketAddr>,
) -> Option<u32> {
    let mut fallback = None;
    let mut matched = None;
    // The list starts with a header of its own.
    let mut rest = list.get(round(number(list, 0)?)..)?;
    while let (Some(length), Some(kind)) = (number(rest, 0), number(rest, 4)) {
        if length < 8 || length as usize > rest.len() {
            break;
        }
        let record = &rest[..length as usize];
        match kind {
            PROTOCOL_BLOCK => matched = local_address(record, ip, port, listener),
            SOCKET => match matched.take() {
                Some(true) => return number(record, 68),
                // An unconnected UDP socket is bound to no particular address.
                Some(false) if udp => fallback = number(record, 68),
                _ => {}
            },
            _ => {}
        }
        rest = rest.get(round(length)..).unwrap_or_default();
    }
    fallback
}

fn round(length: u32) -> usize {
    (length as usize).next_multiple_of(8)
}

/// Whether the socket uses the port at exactly this address, or at the unspecified one.
fn local_address(
    record: &[u8],
    ip: IpAddr,
    port: u16,
    listener: Option<SocketAddr>,
) -> Option<bool> {
    let record: &[u8; 80] = record.first_chunk()?;
    if u16::from_be_bytes([record[18], record[19]]) != port {
        return None;
    }
    if let Some(peer) = listener {
        let remote = if ip.is_ipv4() {
            &record[60..64]
        } else {
            &record[48..64]
        };
        if !super::peer_matches(peer, &record[16..18], remote) {
            return None;
        }
    }
    let flags = record[44];
    let local = if ip.is_ipv4() && flags & 1 != 0 {
        IpAddr::from(<[u8; 4]>::try_from(&record[76..]).ok()?)
    } else if ip.is_ipv6() && flags & 2 != 0 {
        IpAddr::from(<[u8; 16]>::try_from(&record[64..]).ok()?)
    } else {
        return None;
    };
    (local == ip || local.is_unspecified()).then_some(local == ip)
}

fn executable(pid: u32) -> io::Result<String> {
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer has the size passed along.
    let length =
        unsafe { libc::proc_pidpath(pid as i32, path.as_mut_ptr().cast(), path.len() as u32) };
    if length <= 0 {
        let error = io::Error::last_os_error();
        return started_from(pid).ok_or(error);
    }
    path.truncate(length as usize);
    Ok(String::from_utf8_lossy(&path).into_owned())
}

/// The path that the process was started with, which the system still knows after an update
/// removed or replaced the file.
fn started_from(pid: u32) -> Option<String> {
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as i32];
    let mut size = 0;
    // SAFETY: the first call only writes the size, the second at most `size` bytes.
    let data = unsafe {
        if libc::sysctl(
            name.as_mut_ptr(),
            name.len() as u32,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        let mut data = vec![0u8; size];
        if libc::sysctl(
            name.as_mut_ptr(),
            name.len() as u32,
            data.as_mut_ptr().cast(),
            &mut size,
            ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        data.truncate(size);
        data
    };
    // The number of arguments comes first, then the path and the arguments, each ending in NUL.
    let path = CStr::from_bytes_until_nul(data.get(4..)?).ok()?;
    (!path.is_empty()).then(|| path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_path_a_process_was_started_with() {
        let started = started_from(std::process::id()).unwrap();
        let current = std::env::current_exe().unwrap();
        assert_eq!(
            std::path::Path::new(&started).file_name(),
            current.file_name()
        );
    }
}
