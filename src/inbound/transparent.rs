//! Linux transparent proxy inbounds for `redir-port` and `tproxy-port`.
//!
//! Redirected TCP connections report their target through `SO_ORIGINAL_DST`.
//! TPROXY TCP connections are accepted on a transparent socket whose local
//! address is the target. TPROXY UDP datagrams carry the target in an
//! `IP_ORIGDSTADDR` control message, and replies leave from transparent
//! sockets bound to that target, like mihomo's `listener/tproxy`.

use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, SocketAddrV6},
    sync::Arc,
};

use socket2::{Domain, Socket, Type};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};

use super::socks5_udp::{DatagramReply, Packet};
use crate::tunnel::Target;

const MAX_PACKET: usize = u16::MAX as usize;

/// Prepares a listening socket for TPROXY before it is bound.
#[cfg(target_os = "linux")]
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

#[cfg(not(target_os = "linux"))]
pub(crate) fn prepare(_: &Socket, _: bool, _: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Returns the target of a connection redirected by netfilter NAT.
#[cfg(target_os = "linux")]
pub(super) fn redirected_target(stream: &TcpStream) -> io::Result<Target> {
    let socket = socket2::SockRef::from(stream);
    let address = if stream.local_addr()?.ip().to_canonical().is_ipv4() {
        socket.original_dst_v4()?
    } else {
        socket.original_dst_v6()?
    };
    let address = address
        .as_socket()
        .ok_or_else(|| io::Error::other("invalid original destination"))?;
    Ok(target(address))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn redirected_target(_: &TcpStream) -> io::Result<Target> {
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
pub(super) struct Reply {
    client: SocketAddr,
    sockets: HashMap<SocketAddr, Arc<UdpSocket>>,
    sender: mpsc::Sender<Packet>,
    readers: JoinSet<()>,
}

impl Reply {
    pub(super) fn new(client: SocketAddr, sender: mpsc::Sender<Packet>) -> Self {
        Self {
            client,
            sockets: HashMap::new(),
            sender,
            readers: JoinSet::new(),
        }
    }

    fn socket(&mut self, source: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        if let Some(socket) = self.sockets.get(&source) {
            return Ok(Arc::clone(socket));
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
        let socket = Arc::new(UdpSocket::from_std(socket.into())?);
        let reader = Arc::clone(&socket);
        let sender = self.sender.clone();
        self.readers.spawn(async move {
            let mut buffer = vec![0; MAX_PACKET];
            while let Ok(size) = reader.recv(&mut buffer).await {
                let packet = Packet {
                    target: target(source),
                    payload: buffer[..size].to_vec(),
                };
                if sender.send(packet).await.is_err() {
                    break;
                }
            }
        });
        self.sockets.insert(source, Arc::clone(&socket));
        Ok(socket)
    }
}

impl DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        if let Ok(socket) = self.socket(source) {
            let _ = socket.send(payload).await;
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

#[cfg(target_os = "linux")]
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

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::{io, net::SocketAddr};

    use socket2::Socket;
    use tokio::net::UdpSocket;

    pub(super) fn receive_original_destination(_: &Socket, _: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn receive(
        _: &UdpSocket,
        _: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, u8)> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
