use std::{
    fs,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    os::{fd::OwnedFd, unix::fs::MetadataExt},
};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, netlink, recvmsg, sendto, socket,
};

use super::Owner;
use crate::{logging::go_errno, tunnel::Network};

#[cfg(any(target_os = "android", test))]
#[path = "android.rs"]
mod android;
#[path = "procfs.rs"]
mod procfs;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const HEADER: usize = 16;
const RESPONSE: usize = 72;

pub(super) fn find(
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
) -> Result<Owner, String> {
    let socket = socket_owner(network, source, listener);
    #[cfg(target_os = "linux")]
    let socket = socket.or_else(|error| {
        if error.raw_os_error() == Some(libc::EPROTONOSUPPORT)
            && matches!(network, Network::Tcp)
            && let Some(peer) = listener
            && let Some(owner) = procfs::connected_tcp(source, peer)
        {
            return Ok(owner);
        }
        Err(error)
    });
    #[cfg(target_os = "android")]
    let socket = android::socket_owner(socket, network, source, listener, "/proc/net".as_ref());
    let (uid, inode) = socket.map_err(|error| go_errno(&error))?;
    let path = process_path(inode, uid);
    #[cfg(target_os = "android")]
    let path = match path {
        Err(_) if uid != 0 => android::command_by_uid(uid, "/proc".as_ref()),
        result => result,
    };
    #[cfg(not(target_os = "android"))]
    let name_override = None;
    // Apps all run the same program, so rules match their package instead.
    #[cfg(target_os = "android")]
    let packages = crate::packages::Packages::load().ok();
    #[cfg(target_os = "android")]
    let name_override = packages.as_ref().and_then(|packages| packages.name(uid));
    Ok(owner(source, uid, path, name_override))
}

// A known socket UID remains useful even when procfs hides all process names.
fn owner(
    source: SocketAddr,
    uid: u32,
    path: Result<String, String>,
    package: Option<&str>,
) -> Owner {
    let path = path.unwrap_or_else(|error| {
        crate::logging::log(crate::config::LogLevel::Debug, || {
            format!("[Process] find process error for {source}: {error}")
        });
        String::new()
    });
    Owner {
        uid,
        path,
        name_override: package.map(|name| name.to_owned().into()),
    }
}

/// Without a known TCP listener, preserve the reference's fallback to the last socket.
fn socket_owner(
    network: Network,
    source: SocketAddr,
    listener: Option<SocketAddr>,
) -> io::Result<(u32, u32)> {
    let ip = source.ip().to_canonical();
    let socket = socket(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        Some(netlink::INET_DIAG),
    )?;
    let mut buffer = vec![0; 64 * 1024];
    select_owner(ip, listener.is_some(), |family| {
        dump_owner(
            &socket,
            &mut buffer,
            network,
            ip,
            source.port(),
            family,
            listener,
        )
    })
}

fn select_owner(
    ip: IpAddr,
    connected: bool,
    mut query: impl FnMut(u8) -> io::Result<Found>,
) -> io::Result<(u32, u32)> {
    let own = if ip.is_ipv4() {
        libc_family::AF_INET
    } else {
        libc_family::AF_INET6
    };
    let found = query(own)?;
    let exact = found.and_then(|(owner, matched)| matched.then_some(owner));
    // A device-bound mapped socket can coexist with an unbound IPv4 socket
    // using the same endpoints. Even idiag_if == 0 cannot rule it out.
    if ip.is_ipv4() && (connected || exact.is_none()) {
        match query(libc_family::AF_INET6) {
            Ok(Some((owner, true))) => return unique_tcp_owner(exact, owner),
            Ok(_) => {}
            // A kernel without the IPv6 diagnostic handler may return ENOENT.
            Err(error)
                if exact.is_some()
                    && matches!(
                        error.raw_os_error(),
                        Some(
                            libc::EAFNOSUPPORT
                                | libc::EPROTONOSUPPORT
                                | libc::EOPNOTSUPP
                                | libc::ENOENT
                        )
                    ) => {}
            Err(error) => return Err(error),
        }
    }
    found
        .filter(|(_, exact)| !connected || *exact)
        .map(|(entry, _)| entry)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "process not found"))
}

type Found = Option<((u32, u32), bool)>;

// Clients bound to different interfaces can share *both* TCP endpoints.
// Reject an ambiguous owner instead of using whichever socket was listed first.
fn unique_tcp_owner(previous: Option<(u32, u32)>, current: (u32, u32)) -> io::Result<(u32, u32)> {
    if previous.is_some_and(|owner| owner != current) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "multiple matching TCP sockets",
        ));
    }
    Ok(current)
}

/// The owner of a socket of one address family, and whether its address matched exactly.
fn dump_owner(
    socket: &OwnedFd,
    buffer: &mut [u8],
    network: Network,
    ip: IpAddr,
    port: u16,
    family: u8,
    listener: Option<SocketAddr>,
) -> io::Result<Found> {
    let protocol = match network {
        Network::Tcp => 6,
        Network::Udp => 17,
    };
    let mut request = Vec::with_capacity(HEADER + 56);
    request.extend_from_slice(&((HEADER + 56) as u32).to_ne_bytes());
    request.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(&[family, protocol, 0, 0]);
    request.extend_from_slice(&u32::MAX.to_ne_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&listener.map_or(0, |peer| peer.port()).to_be_bytes());
    let mut address = [0; 16];
    match ip {
        IpAddr::V4(ip) if family == libc_family::AF_INET => {
            address[..4].copy_from_slice(&ip.octets());
        }
        IpAddr::V4(ip) => address.copy_from_slice(&ip.to_ipv6_mapped().octets()),
        IpAddr::V6(ip) => address.copy_from_slice(&ip.octets()),
    }
    request.extend_from_slice(&address);
    request.extend_from_slice(&[0; 16]);
    request.extend_from_slice(&[0; 4]);
    request.extend_from_slice(&u32::MAX.to_ne_bytes());
    request.extend_from_slice(&u32::MAX.to_ne_bytes());

    sendto(
        socket,
        &request,
        SendFlags::empty(),
        &netlink::SocketAddrNetlink::new(0, 0),
    )?;

    let mut found = None;
    loop {
        let received = recvmsg(
            socket,
            &mut [IoSliceMut::new(buffer)],
            &mut Default::default(),
            RecvFlags::empty(),
        )?
        .bytes;
        if received < HEADER {
            return Err(io::Error::other("short inet_diag response"));
        }
        let mut messages = &buffer[..received];
        while messages.len() >= HEADER {
            let length = u32::from_ne_bytes(messages[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(messages[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(messages[6..8].try_into().unwrap());
            if flags & NLM_F_DUMP_INTR != 0 {
                // A partial table cannot establish unique ownership.
                return Err(io::Error::other("interrupted inet_diag dump"));
            }
            if length < HEADER || length > messages.len() {
                return Err(io::Error::other("invalid inet_diag message length"));
            }
            let data = &messages[HEADER..length];
            if matches!(kind, NLMSG_DONE | NLMSG_ERROR) {
                // Both multipart completion and explicit errors can carry a negative errno.
                if let Some(status) = data.first_chunk()
                    && let Some(errno) = i32::from_ne_bytes(*status).checked_neg()
                    && errno > 0
                {
                    return Err(io::Error::from_raw_os_error(errno));
                }
                if kind == NLMSG_DONE {
                    return Ok(found);
                }
                return Err(io::Error::other("inet_diag request failed"));
            }
            // Android can still look up an app by UID after its socket has closed.
            if data.len() >= RESPONSE
                && (data[68..72] != [0; 4] || cfg!(target_os = "android") && data[64..68] != [0; 4])
            {
                let field = |offset: usize| {
                    u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap())
                };
                let entry = (field(64), field(68));
                if listener.is_some() || found.is_none_or(|(_, exact)| !exact) {
                    let local_port = u16::from_be_bytes([data[4], data[5]]);
                    let local = match data[0] {
                        libc_family::AF_INET => {
                            Some(IpAddr::from(<[u8; 4]>::try_from(&data[8..12]).unwrap()))
                        }
                        libc_family::AF_INET6 => Some(
                            IpAddr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap())
                                .to_canonical(),
                        ),
                        _ => None,
                    };
                    let exact = local_port == port
                        && local == Some(ip)
                        && listener.is_none_or(|peer| {
                            let remote = if data[0] == libc_family::AF_INET {
                                &data[24..28]
                            } else {
                                &data[24..40]
                            };
                            super::peer_matches(peer, &data[6..8], remote)
                        });
                    if listener.is_none() {
                        found = Some((entry, exact));
                    } else if exact {
                        let previous = found.map(|(owner, _)| owner);
                        found = Some((unique_tcp_owner(previous, entry)?, true));
                    }
                }
            }
            messages = &messages[length.next_multiple_of(4).min(messages.len())..];
        }
    }
}

fn process_path(inode: u32, uid: u32) -> Result<String, String> {
    // A closed Android socket can still supply a UID. No open descriptor
    // refers to inode zero, so go directly to the UID fallback.
    if inode == 0 {
        return Err(format!("process of uid({uid}),inode(0) not found"));
    }
    let socket = format!("socket:[{inode}]");
    // Processes may exit during the scan; skip them instead of giving up.
    let processes =
        fs::read_dir("/proc").map_err(|error| format!("open /proc: {}", go_errno(&error)))?;
    for entry in processes.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        {
            continue;
        }
        if entry
            .metadata()
            .map_or(true, |metadata| metadata.uid() != uid)
        {
            continue;
        }
        let Ok(descriptors) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            if fs::read_link(descriptor.path())
                .is_ok_and(|target| target.as_os_str() == socket.as_str())
            {
                #[cfg(target_os = "android")]
                return android::command(&entry.path());
                #[cfg(not(target_os = "android"))]
                {
                    let executable = entry.path().join("exe");
                    return fs::read_link(&executable)
                        .map(|path| path.to_string_lossy().into_owned())
                        .map_err(|error| {
                            format!("readlink {}: {}", executable.display(), go_errno(&error))
                        });
                }
            }
        }
    }
    Err(format!("process of uid({uid}),inode({inode}) not found"))
}

mod libc_family {
    pub const AF_INET: u8 = 2;
    pub const AF_INET6: u8 = 10;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_ipv4_checks_mapped_sockets_even_when_unbound() {
        let ip = "198.18.66.1".parse().unwrap();
        let first = (0, 42);
        let lookup = |connected, mapped: Result<Found, i32>| {
            select_owner(ip, connected, |family| {
                if family == libc_family::AF_INET {
                    Ok(Some((first, true)))
                } else {
                    assert_eq!(family, libc_family::AF_INET6);
                    mapped.map_err(io::Error::from_raw_os_error)
                }
            })
        };
        let conflict = Ok(Some(((0, 43), true)));
        assert_eq!(
            lookup(true, conflict).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(lookup(true, Ok(None)).unwrap(), first);
        assert_eq!(lookup(true, Ok(Some((first, true)))).unwrap(), first);
        for errno in [
            libc::EAFNOSUPPORT,
            libc::EPROTONOSUPPORT,
            libc::EOPNOTSUPP,
            libc::ENOENT,
        ] {
            assert_eq!(lookup(true, Err(errno)).unwrap(), first);
        }
        assert!(lookup(true, Err(libc::EACCES)).is_err());
        // Without a known TCP peer the exact native match is still sufficient.
        assert_eq!(lookup(false, Err(libc::EACCES)).unwrap(), first);
    }
}
