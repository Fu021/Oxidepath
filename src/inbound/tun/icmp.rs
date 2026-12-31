//! Echo requests through a TUN. Only type/code pairs for Echo are accepted.
//! A reply for an ordinary address is returned only after the destination answers.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use etherparse::{
    IcmpEchoHeader, Icmpv4Header, Icmpv4Type, Icmpv6Header, Icmpv6Type, IpNumber, IpSlice,
    PacketBuilder,
};
use ipnet::IpNet;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::{net::UdpSocket, task::JoinSet, time::timeout};

use super::{AsyncDevice, Config, Runtime, write_device};
use crate::{dns, egress};

const MAX_PENDING: usize = 128;
const DEFAULT_TIMEOUT: u64 = 10;

pub(super) struct Handler {
    local: Box<[IpNet]>,
    disabled: bool,
    timeout: Duration,
    pending: JoinSet<()>,
}

impl Handler {
    pub(super) fn new(config: &Config) -> Self {
        let ipv4 = config.ipv4.iter().copied().map(IpNet::V4);
        let ipv6 = config.ipv6.iter().copied().map(IpNet::V6);
        let seconds = u64::try_from(config.extra.icmp_timeout)
            .ok()
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_TIMEOUT);
        Self {
            local: ipv4.chain(ipv6).collect(),
            disabled: config.extra.disable_icmp_forwarding,
            timeout: Duration::from_secs(seconds),
            pending: JoinSet::new(),
        }
    }

    pub(super) fn handle(
        &mut self,
        packet: &[u8],
        device: &Arc<AsyncDevice>,
        runtime: &Runtime,
    ) -> bool {
        let Some((echo, payload)) = Echo::parse(packet) else {
            return false;
        };
        while self.pending.try_join_next().is_some() {}
        if self.pending.len() == MAX_PENDING {
            return true;
        }
        let local = self.disabled
            || self
                .local
                .iter()
                .any(|network| network.contains(&echo.target))
            || runtime
                .snapshot()
                .resolver
                .as_ref()
                .is_some_and(|resolver| resolver.is_fake_ip(echo.target));
        let direct = if local {
            None
        } else {
            let Ok(socket) = echo.connect(&self.local) else {
                return true;
            };
            Some(socket)
        };
        let payload = payload.to_vec();
        let device = Arc::clone(device);
        let deadline = self.timeout;
        self.pending.spawn(async move {
            if let Some((socket, raw)) = direct
                && !matches!(
                    timeout(deadline, echo.probe(socket, raw, &payload)).await,
                    Ok(Ok(()))
                )
            {
                return;
            }
            if let Some(reply) = echo.reply(&payload) {
                let _ = write_device(&device, &reply).await;
            }
        });
        true
    }
}

#[derive(Clone, Copy)]
struct Echo {
    source: IpAddr,
    target: IpAddr,
    header: IcmpEchoHeader,
}

impl Echo {
    fn parse(packet: &[u8]) -> Option<(Self, &[u8])> {
        // Avoid running the IP parser for TCP and UDP on the normal path.
        match packet.first()? >> 4 {
            4 if packet.get(9) == Some(&1) => {}
            6 if !matches!(packet.get(6).copied(), Some(6 | 17)) => {}
            _ => return None,
        }
        let ip = IpSlice::from_slice(packet).ok()?;
        if ip.is_fragmenting_payload() {
            return None;
        }
        let (bytes, payload) = ip.payload().payload.split_first_chunk::<8>()?;
        match (ip.payload_ip_number(), bytes[0], bytes[1]) {
            (IpNumber::ICMP, 8, 0) | (IpNumber::IPV6_ICMP, 128, 0) => {}
            _ => return None,
        }
        let echo = Self {
            source: ip.source_addr(),
            target: ip.destination_addr(),
            header: IcmpEchoHeader::from_bytes(bytes[4..].try_into().ok()?),
        };
        if !dns::is_unicast(echo.source)
            || !dns::is_unicast(echo.target)
            || echo.request_header(echo.source, echo.header.id, payload)? != *bytes
        {
            return None;
        }
        Some((echo, payload))
    }

    fn request_header(self, source: IpAddr, id: u16, payload: &[u8]) -> Option<[u8; 8]> {
        let echo = IcmpEchoHeader { id, ..self.header };
        match (source, self.target) {
            (IpAddr::V4(_), IpAddr::V4(_)) => {
                Icmpv4Header::with_checksum(Icmpv4Type::EchoRequest(echo), payload)
                    .to_bytes()
                    .as_slice()
                    .try_into()
                    .ok()
            }
            (IpAddr::V6(source), IpAddr::V6(target)) => Icmpv6Header::with_checksum(
                Icmpv6Type::EchoRequest(echo),
                source.octets(),
                target.octets(),
                payload,
            )
            .ok()?
            .to_bytes()
            .as_slice()
            .try_into()
            .ok(),
            _ => None,
        }
    }

    fn reply(self, payload: &[u8]) -> Option<Vec<u8>> {
        let mut result =
            Vec::with_capacity(payload.len() + if self.target.is_ipv4() { 28 } else { 48 });
        let IcmpEchoHeader { id, seq } = self.header;
        match (self.source, self.target) {
            (IpAddr::V4(source), IpAddr::V4(target)) => {
                PacketBuilder::ipv4(target.octets(), source.octets(), 64)
                    .icmpv4_echo_reply(id, seq)
                    .write(&mut result, payload)
                    .ok()?
            }
            (IpAddr::V6(source), IpAddr::V6(target)) => {
                PacketBuilder::ipv6(target.octets(), source.octets(), 64)
                    .icmpv6_echo_reply(id, seq)
                    .write(&mut result, payload)
                    .ok()?
            }
            _ => return None,
        }
        Some(result)
    }

    fn connect(self, local: &[IpNet]) -> io::Result<(UdpSocket, bool)> {
        let target = SocketAddr::new(self.target, 0);
        let domain = Domain::for_address(target);
        let protocol = if self.target.is_ipv4() {
            Protocol::ICMPV4
        } else {
            Protocol::ICMPV6
        };
        // Some hosts allow ping sockets only for a specific ping_group_range.
        let (socket, raw) = match Socket::new(domain, Type::DGRAM, Some(protocol)) {
            Ok(socket) => (socket, false),
            Err(_) => (Socket::new(domain, Type::RAW, Some(protocol))?, true),
        };
        egress::configure_socket(
            SockRef::from(&socket),
            target,
            egress::SocketOptions::default(),
        )?;
        socket.connect(&target.into())?;
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket.into())?;
        let source = socket.local_addr()?.ip();
        // A manual route without an egress interface can point back at this TUN.
        if local.iter().any(|network| network.addr() == source) {
            return Err(io::Error::other("ICMP egress loops back to TUN"));
        }
        Ok((socket, raw))
    }

    async fn probe(self, socket: UdpSocket, raw: bool, payload: &[u8]) -> io::Result<()> {
        let local = socket.local_addr()?;
        // A ping socket uses its local port as the Echo identifier. Raw sockets
        // receive other outstanding replies as well, so assign each a distinct ID.
        let id = if raw || local.port() == 0 {
            rand::random()
        } else {
            local.port()
        };
        let header = self
            .request_header(local.ip(), id, payload)
            .ok_or_else(|| io::Error::other("invalid ICMP address family"))?;
        let mut buffer = Vec::with_capacity(payload.len() + 72);
        buffer.extend_from_slice(&header);
        buffer.extend_from_slice(payload);
        socket.send(&buffer).await?;
        buffer.resize(payload.len() + 72, 0);
        loop {
            let (size, peer) = socket.recv_from(&mut buffer).await?;
            if peer.ip() != self.target {
                continue;
            }
            let mut message = &buffer[..size];
            // Raw IPv4 sockets include an IP header, unlike Linux ping sockets.
            if message
                .first()
                .is_some_and(|first| matches!(first >> 4, 4 | 6))
            {
                let Ok(ip) = IpSlice::from_slice(message) else {
                    continue;
                };
                message = ip.payload().payload;
            }
            let kind = if self.target.is_ipv4() { 0 } else { 129 };
            if let Some((head, body)) = message.split_first_chunk::<8>()
                && head[0..2] == [kind, 0]
                && head[4..8] == header[4..8]
                && body == payload
            {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_replies_keep_the_identifier_sequence_and_data() {
        let mut prompts = [Vec::new(), Vec::new()];
        let data = b"odd-sized echo data";
        PacketBuilder::ipv4([198, 18, 0, 1], [192, 0, 2, 2], 63)
            .icmpv4_echo_request(73, 100)
            .write(&mut prompts[0], data)
            .unwrap();
        PacketBuilder::ipv6(
            "fdfe::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            "2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            63,
        )
        .icmpv6_echo_request(73, 100)
        .write(&mut prompts[1], data)
        .unwrap();
        for mut request in prompts {
            let (echo, payload) = Echo::parse(&request).unwrap();
            assert_eq!(payload, data);
            let packet = echo.reply(payload).unwrap();
            let reply = IpSlice::from_slice(&packet).unwrap();
            assert_eq!(reply.source_addr(), echo.target);
            assert_eq!(reply.destination_addr(), echo.source);
            let bytes = reply.payload().payload;
            assert_eq!(bytes[0], if echo.target.is_ipv4() { 0 } else { 129 });
            assert_eq!(&bytes[4..8], &[0, 73, 0, 100]);
            assert_eq!(&bytes[8..], data);
            assert!(Echo::parse(&packet).is_none());
            *request.last_mut().unwrap() ^= 1;
            assert!(Echo::parse(&request).is_none());
            assert!(Echo::parse(&request[..20]).is_none());
        }
    }
}
