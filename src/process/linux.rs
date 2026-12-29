use std::{
    fs,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, netlink, recvmsg, sendto, socket,
};

use super::Owner;
use crate::{logging::go_errno, tunnel::Network};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const HEADER: usize = 16;
const RESPONSE: usize = 72;

pub(super) fn find(network: Network, source: SocketAddr) -> Result<Owner, String> {
    let (uid, inode) = socket_owner(network, source).map_err(|error| go_errno(&error))?;
    // The owner is still good for UID rules if the program cannot be found.
    let path = process_path(inode, uid).unwrap_or_else(|error| {
        crate::logging::log(crate::config::LogLevel::Debug, || {
            format!("[Process] find process error for {source}: {error}")
        });
        String::new()
    });
    #[cfg(not(target_os = "android"))]
    let name_override = None;
    // Apps all run the same program, so rules match their package instead.
    #[cfg(target_os = "android")]
    let name_override = crate::packages::Packages::load()
        .ok()
        .and_then(|packages| packages.name(uid).map(|name| name.to_owned().into()));
    Ok(Owner {
        uid,
        path,
        name_override,
    })
}

/// Dumps the family's sockets and picks the one bound to `source`. Like
/// mihomo, the last socket reported is used when none matches exactly.
fn socket_owner(network: Network, source: SocketAddr) -> io::Result<(u32, u32)> {
    let ip = source.ip().to_canonical();
    let own = if ip.is_ipv4() {
        libc_family::AF_INET
    } else {
        libc_family::AF_INET6
    };
    let found = dump_owner(network, ip, source.port(), own)?;
    let exact = found.is_some_and(|(_, exact)| exact);
    if !exact && ip.is_ipv4() {
        // A dual-stack socket counts as IPv6 even when it talks to an IPv4 address.
        let mapped = dump_owner(network, ip, source.port(), libc_family::AF_INET6)?;
        if let Some((entry, true)) = mapped {
            return Ok(entry);
        }
    }
    found
        .map(|(entry, _)| entry)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "process not found"))
}

type Found = Option<((u32, u32), bool)>;

/// The owner of a socket of one address family, and whether its address matched exactly.
fn dump_owner(network: Network, ip: IpAddr, port: u16, family: u8) -> io::Result<Found> {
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
    request.extend_from_slice(&[0; 2]);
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

    let socket = socket(
        AddressFamily::NETLINK,
        SocketType::DGRAM,
        Some(netlink::INET_DIAG),
    )?;
    sendto(
        &socket,
        &request,
        SendFlags::empty(),
        &netlink::SocketAddrNetlink::new(0, 0),
    )?;

    let mut found = None;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let received = recvmsg(
            &socket,
            &mut [IoSliceMut::new(&mut buffer)],
            &mut Default::default(),
            RecvFlags::empty(),
        )?
        .bytes;
        let mut messages = &buffer[..received];
        while messages.len() >= HEADER {
            let length = u32::from_ne_bytes(messages[..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(messages[4..6].try_into().unwrap());
            if length < HEADER || length > messages.len() {
                return Ok(found);
            }
            match kind {
                NLMSG_DONE => return Ok(found),
                NLMSG_ERROR => return Err(io::Error::other("inet_diag request failed")),
                _ => {}
            }
            let data = &messages[HEADER..length];
            // Connections in TIME-WAIT have no owner any more.
            if data.len() >= RESPONSE && data[68..72] != [0; 4] {
                let field = |offset: usize| {
                    u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap())
                };
                let entry = (field(64), field(68));
                if found.is_none_or(|(_, exact)| !exact) {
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
                    let exact = local_port == port && local == Some(ip);
                    found = Some((entry, exact));
                }
            }
            messages = &messages[length.next_multiple_of(4).min(messages.len())..];
        }
    }
}

fn process_path(inode: u32, uid: u32) -> Result<String, String> {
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
                let executable = entry.path().join("exe");
                return fs::read_link(&executable)
                    .map(|path| path.to_string_lossy().into_owned())
                    .map_err(|error| {
                        format!("readlink {}: {}", executable.display(), go_errno(&error))
                    });
            }
        }
    }
    Err(format!("process of uid({uid}),inode({inode}) not found"))
}

mod libc_family {
    pub const AF_INET: u8 = 2;
    pub const AF_INET6: u8 = 10;
}
