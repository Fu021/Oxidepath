//! Transparent proxy inbounds for `redir-port` and, only on Linux, `tproxy-port`.
//!
//! Redirected TCP connections report their target through `SO_ORIGINAL_DST`, on macOS through
//! the packet filter.
//! TPROXY TCP connections are accepted on a transparent socket whose local
//! address is the target. TPROXY UDP datagrams carry the target in an
//! `IP_ORIGDSTADDR` control message, and replies leave from transparent
//! sockets bound to that target, like mihomo's `listener/tproxy`.

use std::{
    io,
    net::{SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use lru::LruCache;
use socket2::{Domain, Socket, Type};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_util::task::AbortOnDropHandle;

use super::socks5_udp::{DatagramReply, IDLE_TIMEOUT, Packet};
use crate::tunnel::Target;

const MAX_PACKET: usize = u16::MAX as usize;
/// Reply sockets one client may keep. A P2P client talks to about a hundred peers from one port,
/// which should not make the sockets take turns, while a scan or a DHT crawl must not use up the
/// descriptors. Each one costs a descriptor and a small task, and no buffer while it is idle.
const MAX_REPLY_SOCKETS: usize = 128;

/// Prepares a listening socket for TPROXY before it is bound.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn prepare(socket: &Socket, ipv6: bool, udp: bool) -> io::Result<()> {
    socket.set_reuse_address(true)?;
    socket.set_ip_transparent_v4(true)?;
    if ipv6 {
        socket.set_ip_transparent_v6(true)?;
    }
    if udp {
        platform::receive_original_destination(socket, ipv6)?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn prepare(_: &Socket, _: bool, _: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Returns the target of a connection redirected by netfilter NAT.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn redirected_address(stream: &TcpStream) -> io::Result<SocketAddr> {
    let socket = socket2::SockRef::from(stream);
    let address = if stream.local_addr()?.ip().to_canonical().is_ipv4() {
        socket.original_dst_v4()?
    } else {
        socket.original_dst_v6()?
    };
    address
        .as_socket()
        .ok_or_else(|| io::Error::other("invalid original destination"))
}

/// Asks the packet filter for the target that a `rdr` rule replaced.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) fn redirected_address(stream: &TcpStream) -> io::Result<SocketAddr> {
    use std::{net::IpAddr, os::fd::AsRawFd};

    /// `union pf_state_xport` on macOS, a plain port on FreeBSD.
    #[cfg(target_os = "macos")]
    type Port = [u8; 4];
    #[cfg(target_os = "freebsd")]
    type Port = [u8; 2];
    /// `struct pfioc_natlook` of `net/pfvar.h`. The addresses contain 32-bit integers.
    #[repr(C, align(4))]
    #[derive(Default)]
    struct Lookup {
        source: [u8; 16],
        destination: [u8; 16],
        translated_source: [u8; 16],
        translated_destination: [u8; 16],
        source_port: Port,
        destination_port: Port,
        translated_source_port: Port,
        translated_destination_port: Port,
        family: u8,
        protocol: u8,
        #[cfg(target_os = "macos")]
        variant: u8,
        direction: u8,
    }
    const _: () = assert!(size_of::<Lookup>() == if cfg!(target_os = "macos") { 84 } else { 76 });
    const PF_OUT: u8 = 2;
    // _IOWR('D', 23, struct pfioc_natlook)
    const DIOCNATLOOK: libc::c_ulong = 0xc000_0000
        | (size_of::<Lookup>() as libc::c_ulong) << 16
        | (b'D' as libc::c_ulong) << 8
        | 23;

    let source = canonical(stream.peer_addr()?);
    let local = canonical(stream.local_addr()?);
    let mut lookup = Lookup {
        family: if local.is_ipv4() {
            libc::AF_INET as u8
        } else {
            libc::AF_INET6 as u8
        },
        protocol: libc::IPPROTO_TCP as u8,
        direction: PF_OUT,
        ..Lookup::default()
    };
    let write = |target: &mut [u8; 16], address: IpAddr| match address {
        IpAddr::V4(address) => target[..4].copy_from_slice(&address.octets()),
        IpAddr::V6(address) => *target = address.octets(),
    };
    write(&mut lookup.source, source.ip());
    write(&mut lookup.destination, local.ip());
    lookup.source_port[..2].copy_from_slice(&source.port().to_be_bytes());
    lookup.destination_port[..2].copy_from_slice(&local.port().to_be_bytes());
    let found = std::fs::File::open("/dev/pf").and_then(|filter| {
        // SAFETY: the structure matches the request, which encodes its size.
        match unsafe { libc::ioctl(filter.as_raw_fd(), DIOCNATLOOK, &raw mut lookup) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    });
    if let Err(error) = found {
        // A `fwd` rule of ipfw leaves the target in place, so the socket seems to have an address
        // that this host does not own.
        let own = || {
            crate::egress::interface_networks()
                .iter()
                .any(|(_, network)| network.addr() == local.ip())
        };
        return if cfg!(target_os = "freebsd") && !own() {
            Ok(local)
        } else {
            Err(error)
        };
    }
    let target = lookup.translated_destination;
    let target = if local.is_ipv4() {
        IpAddr::from([target[0], target[1], target[2], target[3]])
    } else {
        IpAddr::from(target)
    };
    let port = lookup.translated_destination_port;
    Ok((target, u16::from_be_bytes([port[0], port[1]])).into())
}

#[cfg(windows)]
pub(super) fn redirected_address(_: &TcpStream) -> io::Result<SocketAddr> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn target(address: SocketAddr) -> Target {
    Target {
        host: address.ip().to_canonical().to_string(),
        port: address.port(),
    }
}

/// Receives one datagram with its client and original destination.
pub(super) async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, u8)> {
    loop {
        socket.readable().await?;
        match socket.try_io(tokio::io::Interest::READABLE, || {
            platform::receive(socket, buffer)
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

/// Sends replies to one TPROXY client from sockets bound to each remote
/// address it contacted. The client's later datagrams to that address reach
/// these connected sockets, so each one also feeds the session.
///
/// mihomo keeps every socket until the whole session ends. Here the least recently used
/// one makes room for a new address, and a socket idle for as long as a session may be is closed.
/// The client's datagrams to a closed one arrive at the listener again and join the same session.
pub(super) struct Reply {
    client: SocketAddr,
    sockets: LruCache<SocketAddr, Bound>,
    sender: mpsc::Sender<Packet>,
}

struct Bound {
    /// Owned by the reader. A socket nobody reads would swallow the client's datagrams, so it
    /// closes when the reader stops.
    remote: Weak<Remote>,
    _reader: AbortOnDropHandle<()>,
}

struct Remote {
    socket: UdpSocket,
    last_sent: Mutex<Instant>,
}

impl Reply {
    pub(super) fn new(client: SocketAddr, sender: mpsc::Sender<Packet>) -> Self {
        Self {
            client,
            sockets: LruCache::unbounded(),
            sender,
        }
    }

    fn remote(&mut self, source: SocketAddr) -> io::Result<Arc<Remote>> {
        if let Some(remote) = self
            .sockets
            .get(&source)
            .and_then(|bound| bound.remote.upgrade())
        {
            return Ok(remote);
        }
        let (local, remote) = match (canonical(source), canonical(self.client)) {
            (local @ SocketAddr::V4(_), remote @ SocketAddr::V4(_)) => (local, remote),
            (local, remote) => (mapped(local), mapped(remote)),
        };
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, None)?;
        prepare(&socket, local.is_ipv6(), false)?;
        socket.bind(&local.into())?;
        socket.connect(&remote.into())?;
        socket.set_nonblocking(true)?;
        Ok(self.keep(source, UdpSocket::from_std(socket.into())?))
    }

    fn keep(&mut self, source: SocketAddr, socket: UdpSocket) -> Arc<Remote> {
        let remote = Arc::new(Remote {
            socket,
            last_sent: Mutex::new(Instant::now()),
        });
        let reader = feed(
            Arc::clone(&remote),
            source,
            self.sender.clone(),
            IDLE_TIMEOUT,
        );
        let bound = Bound {
            remote: Arc::downgrade(&remote),
            _reader: AbortOnDropHandle::new(tokio::spawn(reader)),
        };
        self.sockets.put(source, bound);
        if self.sockets.len() > MAX_REPLY_SOCKETS {
            self.sockets.pop_lru();
        }
        remote
    }
}

/// Passes the client's datagrams to the session until neither side has used the socket for `idle`.
async fn feed(
    remote: Arc<Remote>,
    source: SocketAddr,
    sender: mpsc::Sender<Packet>,
    idle: Duration,
) {
    let mut expires = Instant::now() + idle;
    loop {
        match timeout_at(expires, remote.socket.readable()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return,
            Err(_) => {
                expires = *remote.last_sent.lock().unwrap() + idle;
                if expires <= Instant::now() {
                    return;
                }
                continue;
            }
        }
        // Allocated once a datagram is waiting, so that idle sockets hold no buffer.
        let mut buffer = Vec::with_capacity(MAX_PACKET);
        match remote.socket.try_recv_buf(&mut buffer) {
            Ok(_) => {
                expires = Instant::now() + idle;
                let packet = Packet {
                    target: target(source),
                    payload: buffer.as_slice().to_vec(),
                };
                drop(buffer);
                if sender.send(packet).await.is_err() {
                    return;
                }
            }
            // An ICMP error for an earlier reply is reported once and leaves the socket usable.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                ) => {}
            Err(_) => return,
        }
    }
}

impl DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        if let Ok(remote) = self.remote(source) {
            *remote.last_sent.lock().unwrap() = Instant::now();
            let _ = remote.socket.send(payload).await;
        }
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

fn mapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(address) => {
            SocketAddrV6::new(address.ip().to_ipv6_mapped(), address.port(), 0, 0).into()
        }
        address => address,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::{
        io, mem,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::AsRawFd,
        ptr,
    };

    use socket2::Socket;
    use tokio::net::UdpSocket;

    pub(super) fn receive_original_destination(socket: &Socket, ipv6: bool) -> io::Result<()> {
        set(socket, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?;
        let _ = set(socket, libc::SOL_IP, libc::IP_RECVTOS);
        if ipv6 {
            set(socket, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
            let _ = set(socket, libc::SOL_IPV6, libc::IPV6_RECVTCLASS);
        }
        Ok(())
    }

    fn set(socket: &Socket, level: libc::c_int, name: libc::c_int) -> io::Result<()> {
        let value: libc::c_int = 1;
        // SAFETY: the option value is a valid `c_int` for the call's duration.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                ptr::from_ref(&value).cast(),
                mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn receive(
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, u8)> {
        // SAFETY: zeroed `sockaddr_storage` and `msghdr` are valid values.
        let mut name: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut control = [0u64; 64];
        let mut vector = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_name = ptr::from_mut(&mut name).cast();
        message.msg_namelen = mem::size_of_val(&name) as libc::socklen_t;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = mem::size_of_val(&control) as _;
        // SAFETY: every pointer in `message` refers to a live buffer above.
        let size = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        if message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated transparent datagram",
            ));
        }
        // SAFETY: the kernel wrote a socket address of `msg_namelen` bytes.
        let source = unsafe { address(ptr::from_ref(&name).cast(), message.msg_namelen as usize) }
            .ok_or_else(|| io::Error::other("unsupported datagram source"))?;
        let mut destination = None;
        let mut dscp = 0;
        // SAFETY: the control buffer was filled by `recvmsg`, and the CMSG
        // macros only walk headers within `msg_controllen`.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                let data = libc::CMSG_DATA(header);
                let offset = data as usize - header as usize;
                let length = ((*header).cmsg_len as usize).saturating_sub(offset);
                match ((*header).cmsg_level, (*header).cmsg_type) {
                    (libc::SOL_IP, libc::IP_ORIGDSTADDR)
                    | (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR) => {
                        destination = address(data.cast(), length);
                    }
                    (libc::SOL_IP, libc::IP_TOS) if length >= 1 => {
                        dscp = *data >> 2;
                    }
                    (libc::SOL_IPV6, libc::IPV6_TCLASS)
                        if length >= mem::size_of::<libc::c_int>() =>
                    {
                        dscp = (ptr::read_unaligned(data.cast::<libc::c_int>()) as u8) >> 2;
                    }
                    _ => {}
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }
        Ok((size as usize, source, destination, dscp))
    }

    /// # Safety
    ///
    /// `data` must point to `length` readable bytes holding a socket address.
    unsafe fn address(data: *const libc::sockaddr, length: usize) -> Option<SocketAddr> {
        if length < mem::size_of::<libc::sa_family_t>() {
            return None;
        }
        // SAFETY: the caller guarantees `length` readable bytes; reads are
        // unaligned because control message data has no alignment promise.
        unsafe {
            match i32::from((*data).sa_family) {
                libc::AF_INET if length >= mem::size_of::<libc::sockaddr_in>() => {
                    let address = ptr::read_unaligned(data.cast::<libc::sockaddr_in>());
                    Some(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
                        u16::from_be(address.sin_port),
                    )))
                }
                libc::AF_INET6 if length >= mem::size_of::<libc::sockaddr_in6>() => {
                    let address = ptr::read_unaligned(data.cast::<libc::sockaddr_in6>());
                    Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(address.sin6_addr.s6_addr),
                        u16::from_be(address.sin6_port),
                        address.sin6_flowinfo,
                        address.sin6_scope_id,
                    )))
                }
                _ => None,
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod platform {
    use std::{io, net::SocketAddr};

    use tokio::net::UdpSocket;

    pub(super) fn receive(
        _: &UdpSocket,
        _: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, u8)> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::{sleep, timeout};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(5);

    fn reply() -> (Reply, mpsc::Receiver<Packet>) {
        let (sender, receiver) = mpsc::channel(8);
        (Reply::new(([127, 0, 0, 1], 9).into(), sender), receiver)
    }

    fn remote(index: u16) -> SocketAddr {
        ([192, 0, 2, 1], index).into()
    }

    async fn closed(socket: &Weak<Remote>) {
        timeout(LIMIT, async {
            while socket.strong_count() != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the socket stayed open");
    }

    #[tokio::test]
    async fn reply_sockets_survive_an_unreachable_client() {
        let (mut reply, mut packets) = reply();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = client.local_addr().unwrap();
        drop(client);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let kept = reply.keep(remote(53), socket);
        kept.socket.send(b"refused").await.unwrap();
        sleep(Duration::from_millis(50)).await;

        let client = UdpSocket::bind(address).await.unwrap();
        let local = kept.socket.local_addr().unwrap();
        client.send_to(b"again", local).await.unwrap();
        let packet = timeout(LIMIT, packets.recv()).await.unwrap().unwrap();
        assert!(packet.target == target(remote(53)));
        assert_eq!(packet.payload, b"again");
    }

    #[tokio::test]
    async fn the_least_recently_used_reply_socket_makes_room() {
        let (mut reply, _packets) = reply();
        let mut sockets = Vec::new();
        for index in 0..=MAX_REPLY_SOCKETS as u16 {
            if usize::from(index) == MAX_REPLY_SOCKETS {
                // 0 has just been used again, which leaves 1 as the oldest.
                assert!(reply.remote(remote(0)).is_ok());
            }
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sockets.push(Arc::downgrade(&reply.keep(remote(index), socket)));
        }
        assert_eq!(reply.sockets.len(), MAX_REPLY_SOCKETS);
        closed(&sockets[1]).await;
        assert_eq!(sockets[0].strong_count(), 1);
        assert_eq!(sockets[2].strong_count(), 1);
    }

    #[tokio::test]
    async fn idle_reply_sockets_close() {
        let (sender, mut packets) = mpsc::channel(1);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kept = Arc::new(Remote {
            socket,
            last_sent: Mutex::new(Instant::now()),
        });
        let watched = Arc::downgrade(&kept);
        tokio::spawn(feed(kept, remote(53), sender, Duration::from_millis(50)));
        closed(&watched).await;
        assert!(packets.recv().await.is_none());
    }
}
