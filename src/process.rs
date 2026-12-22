//! Finds the local process that owns a client socket, for process and UID
//! rules. Linux asks the kernel through `NETLINK_INET_DIAG` for the socket's
//! UID and inode, then searches `/proc/<pid>/fd` for that inode.

use std::{net::SocketAddr, path::Path};

use serde::{Deserialize, Deserializer, Serialize};

use crate::tunnel::Network;

pub(crate) struct Owner {
    pub uid: u32,
    pub path: String,
    name_override: Option<&'static str>,
}

impl Owner {
    pub(crate) fn inner() -> Self {
        Self {
            uid: 0,
            path: String::new(),
            name_override: Some("oxidepath"),
        }
    }

    pub(crate) fn name(&self) -> &str {
        if let Some(name) = self.name_override {
            return name;
        }
        Path::new(&self.path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&self.path)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FindMode {
    #[default]
    Strict,
    Always,
    Off,
}

impl<'de> Deserialize<'de> for FindMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.to_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "always" => Ok(Self::Always),
            "off" => Ok(Self::Off),
            _ => Err(serde::de::Error::custom("invalid find process mode")),
        }
    }
}

/// Blocks while scanning `/proc`; call from a blocking task. Errors carry mihomo's text.
pub(crate) fn find(network: Network, source: SocketAddr) -> Result<Owner, String> {
    platform::find(network, source)
}

#[cfg(target_os = "linux")]
mod platform {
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
        let path = process_path(inode, uid)?;
        Ok(Owner {
            uid,
            path,
            name_override: None,
        })
    }

    /// Dumps the family's sockets and picks the one bound to `source`. Like
    /// mihomo, the last socket reported is used when none matches exactly.
    fn socket_owner(network: Network, source: SocketAddr) -> io::Result<(u32, u32)> {
        let ip = source.ip().to_canonical();
        let family = if ip.is_ipv4() {
            libc_family::AF_INET
        } else {
            libc_family::AF_INET6
        };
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
        request.extend_from_slice(&source.port().to_be_bytes());
        request.extend_from_slice(&[0; 2]);
        let mut address = [0; 16];
        match ip {
            IpAddr::V4(ip) => address[..4].copy_from_slice(&ip.octets()),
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
                    return finish(found);
                }
                match kind {
                    NLMSG_DONE => return finish(found),
                    NLMSG_ERROR => return Err(io::Error::other("inet_diag request failed")),
                    _ => {}
                }
                let data = &messages[HEADER..length];
                if data.len() >= RESPONSE {
                    let field = |offset: usize| {
                        u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap())
                    };
                    let entry = (field(64), field(68));
                    if found.is_none_or(|(_, exact)| !exact) {
                        let port = u16::from_be_bytes([data[4], data[5]]);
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
                        let exact = port == source.port() && local == Some(ip);
                        found = Some((entry, exact));
                    }
                }
                messages = &messages[length.next_multiple_of(4).min(messages.len())..];
            }
        }
    }

    fn finish(found: Option<((u32, u32), bool)>) -> io::Result<(u32, u32)> {
        found
            .map(|(entry, _)| entry)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "process not found"))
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
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::net::SocketAddr;

    use super::Owner;
    use crate::tunnel::Network;

    pub(super) fn find(_: Network, _: SocketAddr) -> Result<Owner, String> {
        Err("not support on this platform".to_owned())
    }
}
