//! QUIC packets dressed as the segments of one established TCP connection.
//!
//! The kernel only performs the handshake. Afterwards a filter hides every incoming segment from
//! that connection, so that it neither acknowledges nor resets anything, and a raw socket carries
//! the packets. This needs no firewall rules, unlike mihomo, which drops the answers of its kernel
//! by their TTL.

use std::{
    fmt, io,
    io::IoSliceMut,
    mem::MaybeUninit,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::{Domain, Protocol, SockFilter, SockRef, Type};
use tokio::{
    io::{Interest, unix::AsyncFd},
    net::TcpStream,
};

use crate::egress;

const HEADER: usize = 20;
const MAX_SEGMENT: usize = u16::MAX as usize;

const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// Opens the connection and waits until the raw socket has seen its handshake.
pub(super) async fn open(
    address: SocketAddr,
    options: egress::SocketOptions<'_>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let raw = socket2::Socket::new(Domain::for_address(address), Type::RAW, Some(Protocol::TCP))?;
    raw.set_nonblocking(true)?;
    egress::configure_socket(SockRef::from(&raw), address, options)?;
    raw.connect(&SocketAddr::new(address.ip(), 0).into())?;

    let (stream, _) = egress::connect_with(&[address], options).await?;
    let local = stream.local_addr()?;
    let tcp = SockRef::from(&stream);
    tcp.attach_filter(&[SockFilter::new(bpf::RETURN, 0, 0, 0)])?;
    // The answers to keep-alive probes would be hidden as well.
    tcp.set_keepalive(false)?;
    raw.attach_filter(&port_filter(address, local.port()))?;

    let socket = Socket {
        // The socket owns its descriptor and stays inside the `AsyncFd` until both are dropped.
        raw: unsafe { AsyncFd::register(raw) }?,
        _stream: stream,
        local,
        remote: address,
        flow: Mutex::new(Flow::default()),
        incoming: Mutex::new(vec![0; MAX_SEGMENT]),
    };
    while !socket.flow.lock().unwrap().established {
        std::future::poll_fn(|context| socket.poll_segment(context, &mut [])).await?;
    }
    Ok(Arc::new(socket))
}

/// The parts of filter instructions, which `libc` lacks for Android.
mod bpf {
    pub(super) const LOAD: u16 = 0x00;
    pub(super) const LOAD_INDEX: u16 = 0x01;
    pub(super) const JUMP: u16 = 0x05;
    pub(super) const RETURN: u16 = 0x06;
    pub(super) const HALF: u16 = 0x08;
    pub(super) const BYTE: u16 = 0x10;
    pub(super) const EQUAL: u16 = 0x10;
    pub(super) const ABSOLUTE: u16 = 0x20;
    pub(super) const INDIRECT: u16 = 0x40;
    pub(super) const HEADER_LENGTH: u16 = 0xa0;
}

/// Accepts the segments of this connection only. IPv4 raw sockets see the IP header as well.
fn port_filter(remote: SocketAddr, local: u16) -> Vec<SockFilter> {
    const MATCH: u16 = bpf::JUMP | bpf::EQUAL;
    let load = bpf::LOAD | bpf::HALF;
    let (header, load) = if remote.is_ipv4() {
        let skip = bpf::LOAD_INDEX | bpf::BYTE | bpf::HEADER_LENGTH;
        (Some(SockFilter::new(skip, 0, 0, 0)), load | bpf::INDIRECT)
    } else {
        (None, load | bpf::ABSOLUTE)
    };
    header
        .into_iter()
        .chain([
            SockFilter::new(load, 0, 0, 0),
            SockFilter::new(MATCH, 0, 3, remote.port().into()),
            SockFilter::new(load, 0, 0, 2),
            SockFilter::new(MATCH, 0, 1, local.into()),
            SockFilter::new(bpf::RETURN, 0, 0, u32::MAX),
            SockFilter::new(bpf::RETURN, 0, 0, 0),
        ])
        .collect()
}

/// The numbers that both sides expect next, tracked the way mihomo does.
#[derive(Default)]
struct Flow {
    established: bool,
    sequence: u32,
    acknowledgment: u32,
}

impl Flow {
    fn observe(&mut self, segment: &Segment<'_>) {
        if segment.flags & ACK != 0 {
            self.sequence = segment.acknowledgment;
        }
        if segment.flags & SYN != 0 {
            self.acknowledgment = segment.sequence.wrapping_add(1);
            self.established = true;
        }
        if segment.flags & PSH != 0 && self.acknowledgment == segment.sequence {
            self.acknowledgment = segment.sequence.wrapping_add(segment.payload.len() as u32);
        }
    }
}

struct Segment<'a> {
    source: u16,
    destination: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    payload: &'a [u8],
}

impl<'a> Segment<'a> {
    fn parse(packet: &'a [u8], ipv4: bool) -> Option<Self> {
        let segment = if ipv4 {
            packet.get(usize::from(packet.first()? & 0x0f) * 4..)?
        } else {
            packet
        };
        let header = segment.first_chunk::<HEADER>()?;
        let word = |at: usize| u32::from_be_bytes(*header[at..].first_chunk().unwrap());
        Some(Self {
            source: u16::from_be_bytes([header[0], header[1]]),
            destination: u16::from_be_bytes([header[2], header[3]]),
            sequence: word(4),
            acknowledgment: word(8),
            flags: header[13],
            payload: segment.get(usize::from(header[12] >> 4) * 4..)?,
        })
    }
}

struct Socket {
    raw: AsyncFd<socket2::Socket>,
    _stream: TcpStream,
    local: SocketAddr,
    remote: SocketAddr,
    flow: Mutex<Flow>,
    incoming: Mutex<Vec<u8>>,
}

impl Socket {
    fn encode(&self, flow: &Flow, payload: &[u8]) -> Vec<u8> {
        let mut segment = Vec::with_capacity(HEADER + payload.len());
        segment.extend_from_slice(&self.local.port().to_be_bytes());
        segment.extend_from_slice(&self.remote.port().to_be_bytes());
        segment.extend_from_slice(&flow.sequence.to_be_bytes());
        segment.extend_from_slice(&flow.acknowledgment.to_be_bytes());
        segment.extend_from_slice(&[(HEADER as u8 / 4) << 4, PSH | ACK]);
        segment.extend_from_slice(&(rand::random::<u16>() | 0x8000).to_be_bytes());
        segment.extend_from_slice(&[0; 4]);
        segment.extend_from_slice(payload);
        let checksum = checksum(self.local.ip(), self.remote.ip(), &segment);
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        segment
    }

    /// Receives one segment and copies its packet, if any, into `buffer`.
    fn poll_segment(
        &self,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().unwrap();
        let size = loop {
            let mut guard = ready!(self.raw.poll_read_ready(context))?;
            match guard.try_io(|raw| recv(raw.get_ref(), &mut incoming)) {
                Ok(Ok(size)) => break size,
                Ok(Err(error)) if is_transient(&error) => {}
                Ok(Err(error)) => return Poll::Ready(Err(error)),
                Err(_) => {}
            }
        };
        let Some(segment) =
            Segment::parse(&incoming[..size], self.remote.is_ipv4()).filter(|segment| {
                segment.source == self.remote.port() && segment.destination == self.local.port()
            })
        else {
            return Poll::Ready(Ok(0));
        };
        self.flow.lock().unwrap().observe(&segment);
        if segment.flags & PSH == 0 {
            return Poll::Ready(Ok(0));
        }
        let Some(buffer) = buffer.get_mut(..segment.payload.len()) else {
            return Poll::Ready(Ok(0));
        };
        buffer.copy_from_slice(segment.payload);
        Poll::Ready(Ok(buffer.len()))
    }
}

fn recv(socket: &socket2::Socket, buffer: &mut [u8]) -> io::Result<usize> {
    // The kernel only ever writes initialized bytes into the buffer.
    let buffer = unsafe { &mut *(std::ptr::from_mut(buffer) as *mut [MaybeUninit<u8>]) };
    socket.recv(buffer)
}

/// ICMP errors about earlier packets, which UDP sockets of quinn do not report either.
fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::EMSGSIZE
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
                | libc::EINTR
        )
    )
}

fn checksum(source: IpAddr, destination: IpAddr, segment: &[u8]) -> u16 {
    fn sum(bytes: &[u8]) -> u64 {
        let mut words = bytes.chunks_exact(2);
        let total: u64 = words
            .by_ref()
            .map(|word| u64::from(u16::from_be_bytes([word[0], word[1]])))
            .sum();
        total
            + words
                .remainder()
                .first()
                .map_or(0, |&last| u64::from(last) << 8)
    }
    let address = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => sum(&ip.octets()),
        IpAddr::V6(ip) => sum(&ip.octets()),
    };
    let mut total = address(source)
        + address(destination)
        + libc::IPPROTO_TCP as u64
        + segment.len() as u64
        + sum(segment);
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeTcpSocket")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Writable(Arc<Socket>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.raw.poll_write_ready(context).map_ok(|_| ())
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut flow = self.flow.lock().unwrap();
        let segment = self.encode(&flow, transmit.contents);
        match self
            .raw
            .try_io(Interest::WRITABLE, |raw| raw.send(&segment))
        {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(error),
            // Like a UDP socket of quinn, leave everything else to loss recovery.
            _ => {}
        }
        flow.sequence = flow.sequence.wrapping_add(transmit.contents.len() as u32);
        Ok(())
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let size = ready!(self.poll_segment(context, &mut buffers[0]))?;
            if size != 0 {
                metadata[0] = RecvMeta {
                    addr: self.remote,
                    len: size,
                    stride: size,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_the_numbers_of_a_flow() {
        let mut flow = Flow::default();
        let segment = |flags, sequence, acknowledgment, payload| Segment {
            source: 0,
            destination: 0,
            sequence,
            acknowledgment,
            flags,
            payload,
        };
        flow.observe(&segment(SYN | ACK, u32::MAX, 7, b""));
        assert!(flow.established);
        assert_eq!((flow.sequence, flow.acknowledgment), (7, 0));
        flow.observe(&segment(PSH | ACK, 0, 9, b"abc"));
        assert_eq!((flow.sequence, flow.acknowledgment), (9, 3));
        // A segment after a lost one does not advance the acknowledgment.
        flow.observe(&segment(PSH | ACK, 10, 12, b"abc"));
        assert_eq!((flow.sequence, flow.acknowledgment), (12, 3));
    }

    #[test]
    fn checksum_covers_the_pseudo_header() {
        // An odd length covers the padding of the last byte.
        let source = "10.90.0.1".parse().unwrap();
        let destination = "10.90.0.2".parse().unwrap();
        let mut segment = vec![0u8; HEADER];
        segment[0..2].copy_from_slice(&40000u16.to_be_bytes());
        segment[2..4].copy_from_slice(&443u16.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = SYN;
        segment.extend_from_slice(b"odd");
        let value = checksum(source, destination, &segment);
        segment[16..18].copy_from_slice(&value.to_be_bytes());
        assert_eq!(checksum(source, destination, &segment), 0);
    }

    #[test]
    fn parses_behind_ip_options() {
        let mut packet = vec![0u8; 24 + HEADER];
        packet[0] = 0x46;
        packet[24 + 12] = 0x50;
        packet[24 + 13] = PSH;
        packet.extend_from_slice(b"payload");
        assert_eq!(Segment::parse(&packet, true).unwrap().payload, b"payload");
        assert!(Segment::parse(&packet[..30], true).is_none());
    }
}
