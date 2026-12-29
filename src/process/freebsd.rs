use std::{
    ffi::CStr,
    io,
    net::{IpAddr, SocketAddr},
    ptr,
};

use super::Owner;
use crate::{logging::go_errno, tunnel::Network};

/// The size of `struct xinpgen`, which starts a socket list, and of its entries since FreeBSD 12.
const HEADER: usize = 64;
const TCP_ENTRY: usize = 744;
const UDP_ENTRY: usize = 400;
/// The size of `struct xfile`.
const FILE: usize = 128;

pub(super) fn find(
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
) -> Result<Owner, String> {
    let (list, size, offset) = match network {
        Network::Tcp => (c"net.inet.tcp.pcblist", TCP_ENTRY, 8),
        Network::Udp => (c"net.inet.udp.pcblist", UDP_ENTRY, 0),
    };
    let read = |name| sysctl(name).map_err(|error| go_errno(&error));
    let udp = network == Network::Udp;
    let socket =
        socket(&read(list)?, size, offset, source, udp, listener).ok_or("process not found")?;
    let files = read(c"kern.file")?;
    let pid = files
        .chunks_exact(FILE)
        .find(|file| file[56..64] == socket)
        .map(|file| i32::from_ne_bytes(file[8..12].try_into().unwrap()))
        .ok_or("process not found")?;
    let path = executable(pid).map_err(|error| go_errno(&error))?;
    Ok(Owner::at(path))
}

/// The kernel address of the socket bound to `source`. An unconnected UDP socket is bound to no
/// particular address.
fn socket(
    list: &[u8],
    size: usize,
    offset: usize,
    source: SocketAddr,
    udp: bool,
    listener: Option<SocketAddr>,
) -> Option<[u8; 8]> {
    let ip = source.ip().to_canonical();
    let mut unspecified = None;
    for entry in list.get(HEADER..)?.chunks_exact(size) {
        let entry = &entry[offset..];
        if u16::from_be_bytes([entry[254], entry[255]]) != source.port() {
            continue;
        }
        let flags = entry[392];
        let local = if ip.is_ipv4() && flags & 1 != 0 {
            IpAddr::from(<[u8; 4]>::try_from(&entry[284..288]).unwrap())
        } else if ip.is_ipv6() && flags & 2 != 0 {
            IpAddr::from(<[u8; 16]>::try_from(&entry[272..288]).unwrap())
        } else {
            continue;
        };
        // xinpcb.inp_inc.inc_ie holds the foreign port and address before the local ones.
        if let Some(peer) = listener {
            let remote = if ip.is_ipv4() {
                &entry[268..272]
            } else {
                &entry[256..272]
            };
            if !super::peer_matches(peer, &entry[252..254], remote) {
                continue;
            }
        }
        let socket = entry[16..24].try_into().unwrap();
        if local == ip {
            return Some(socket);
        }
        if udp && local.is_unspecified() {
            unspecified = Some(socket);
        }
    }
    unspecified
}

fn sysctl(name: &CStr) -> io::Result<Vec<u8>> {
    loop {
        let mut size = 0;
        // SAFETY: the first call only writes the size, the second at most `size` bytes.
        unsafe {
            if libc::sysctlbyname(name.as_ptr(), ptr::null_mut(), &mut size, ptr::null(), 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            size += size / 8 + 4096;
            let mut data = vec![0u8; size];
            if libc::sysctlbyname(
                name.as_ptr(),
                data.as_mut_ptr().cast(),
                &mut size,
                ptr::null(),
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

fn executable(pid: i32) -> io::Result<String> {
    let query = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PATHNAME,
        pid,
    ];
    let mut path = vec![0u8; libc::PATH_MAX as usize];
    let mut size = path.len();
    // SAFETY: the call writes at most `size` bytes into the buffer.
    let result = unsafe {
        libc::sysctl(
            query.as_ptr(),
            query.len() as _,
            path.as_mut_ptr().cast(),
            &mut size,
            ptr::null(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    path.truncate(size.saturating_sub(1));
    Ok(String::from_utf8_lossy(&path).into_owned())
}
