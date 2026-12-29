//! Decode the socket tables exported by the kernel in /proc/net.

use std::net::{IpAddr, SocketAddr};

#[cfg(target_os = "linux")]
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
};

pub(super) fn parse(
    line: &str,
    ipv6: bool,
    port: u16,
    listener: Option<SocketAddr>,
    little: bool,
) -> Option<(IpAddr, u32, u32)> {
    let mut fields = line.split_ascii_whitespace();
    let (local, local_port) = fields.nth(1)?.split_once(':')?;
    if u16::from_str_radix(local_port, 16).ok()? != port {
        return None;
    }
    let address = |text: &str| -> Option<IpAddr> {
        if ipv6 {
            Some(IpAddr::from(words::<16>(text, little)?).to_canonical())
        } else {
            Some(IpAddr::from(words::<4>(text, little)?))
        }
    };
    let remote = fields.next()?;
    if let Some(peer) = listener {
        let (ip, port) = remote.split_once(':')?;
        if u16::from_str_radix(port, 16).ok()? != peer.port()
            || address(ip)? != peer.ip().to_canonical()
        {
            return None;
        }
    }
    let uid = fields.nth(4)?.parse().ok()?;
    let inode = fields.nth(1)?.parse().ok()?;
    Some((address(local)?, uid, inode))
}

/// procfs prints each 32-bit word of an IP address in native byte order.
fn words<const N: usize>(text: &str, little: bool) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    if little {
        for word in bytes.chunks_exact_mut(4) {
            word.reverse();
        }
    }
    Some(bytes)
}

// Most kernels implement INET_DIAG. In particular, Linux user-mode emulation
// can reject that protocol and expose a host whose byte order differs from
// the guest's. Establish procfs byte order once from a socket we own. No
// datagram is sent. Never guess by reversing an unrelated client's address.
#[cfg(target_os = "linux")]
fn kernel_little_endian() -> Option<bool> {
    use std::{
        net::{Ipv4Addr, UdpSocket},
        os::{fd::OwnedFd, unix::fs::MetadataExt},
    };

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let port = socket.local_addr().ok()?.port();
    let socket = fs::File::from(OwnedFd::from(socket));
    let inode = socket.metadata().ok()?.ino();
    let reader = BufReader::new(fs::File::open("/proc/net/udp").ok()?);
    for line in reader.lines() {
        let line = line.ok()?;
        let Some((IpAddr::V4(address), _, owner)) = parse(&line, false, port, None, true) else {
            continue;
        };
        if u64::from(owner) == inode {
            return match address.octets() {
                [127, 0, 0, 1] => Some(true),
                [1, 0, 0, 127] => Some(false),
                _ => None,
            };
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(super) fn connected_tcp(source: SocketAddr, peer: SocketAddr) -> Option<(u32, u32)> {
    static LITTLE: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    connected_in(
        Path::new("/proc/net"),
        source,
        peer,
        (*LITTLE.get_or_init(kernel_little_endian))?,
    )
}

#[cfg(target_os = "linux")]
fn connected_in(
    root: &Path,
    source: SocketAddr,
    peer: SocketAddr,
    little: bool,
) -> Option<(u32, u32)> {
    let ip = source.ip().to_canonical();
    let mut found = None;
    for (name, ipv6) in [("tcp", false), ("tcp6", true)] {
        if !ipv6 && ip.is_ipv6() {
            continue;
        }
        let file = match fs::File::open(root.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        while reader.read_line(&mut line).ok()? != 0 {
            if let Some((address, uid, inode)) =
                parse(&line, ipv6, source.port(), Some(peer), little)
                && address == ip
                && inode != 0
            {
                found = Some(super::unique_tcp_owner(found, (uid, inode)).ok()?);
            }
            line.clear();
        }
    }
    found
}

#[cfg(all(target_os = "linux", test))]
mod tests {
    use super::*;

    #[test]
    fn procfs_matches_both_endpoints_in_kernel_byte_order_only() {
        let root = tempfile::tempdir().unwrap();
        let tcp = root.path().join("tcp");
        let source = "127.0.0.1:8080".parse().unwrap();
        let peer = "127.0.0.2:7890".parse().unwrap();
        let lookup = |little| connected_in(root.path(), source, peer, little);
        for (local, remote, little) in [
            ("0100007F", "0200007F", true),
            ("7F000001", "7F000002", false),
        ] {
            let row = |to: &str, inode: u32| {
                format!("  0: {local}:1F90 {to}:1ED2 01 0:0 00:0 0 1001 0 {inode}\n")
            };
            let rows = [
                row(local, 31),
                row(remote, 0),
                row(remote, 44),
                row(remote, 45),
            ];
            fs::write(&tcp, rows[..2].concat()).unwrap();
            assert_eq!(lookup(little), None);
            fs::write(&tcp, rows[..3].concat()).unwrap();
            assert_eq!(lookup(little), Some((1001, 44)));
            assert_eq!(lookup(!little), None);
            fs::write(&tcp, rows.concat()).unwrap();
            assert_eq!(lookup(little), None);
        }
    }

    #[test]
    fn real_connected_socket_survives_missing_diag() {
        use std::{
            net::{TcpListener, TcpStream},
            os::{fd::OwnedFd, unix::fs::MetadataExt},
        };
        let server = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = server.local_addr().unwrap();
        let stream = TcpStream::connect(peer).unwrap();
        let (_incoming, source) = server.accept().unwrap();
        let stream = fs::File::from(OwnedFd::from(stream));
        let metadata = stream.metadata().unwrap();
        assert_eq!(
            connected_tcp(source, peer),
            Some((metadata.uid(), metadata.ino() as u32))
        );
    }
}
