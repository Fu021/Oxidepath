//! TCP/IP packet parsing and construction for the tunnel TCP engine.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Range,
};

pub(super) const FIN: u8 = 0x01;
pub(super) const SYN: u8 = 0x02;
pub(super) const RST: u8 = 0x04;
pub(super) const PSH: u8 = 0x08;
pub(super) const ACK: u8 = 0x10;

const TCP: u8 = 6;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const TCP_HEADER: usize = 20;
/// Blocks that fit beside no other option.
pub(super) const MAX_SACK_BLOCKS: usize = 4;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Segment {
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) flags: u8,
    pub(super) window: u16,
    pub(super) mss: Option<u16>,
    pub(super) scale: Option<u8>,
    pub(super) sack_permitted: bool,
    pub(super) sack: [(u32, u32); MAX_SACK_BLOCKS],
    pub(super) sack_blocks: usize,
    /// Position of the payload in the packet.
    pub(super) payload: Range<usize>,
}

impl Segment {
    pub(super) fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Why the network could not deliver one of our segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Trouble {
    /// The largest packet the path carries, zero when not told.
    TooBig(usize),
    Refused,
    Unreachable,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Inbound {
    Tcp {
        source: SocketAddr,
        destination: SocketAddr,
        segment: Segment,
    },
    /// An ICMP error quoting the segment `seq` sent from `source`.
    Trouble {
        source: SocketAddr,
        destination: SocketAddr,
        seq: u32,
        trouble: Trouble,
    },
    /// A damaged TCP segment.
    Invalid,
    /// Not ours, left to the UDP stack.
    Other,
}

pub(super) fn parse(packet: &[u8]) -> Inbound {
    let Some((source, destination, protocol, body)) = network(packet) else {
        return Inbound::Other;
    };
    match protocol {
        TCP => {
            let bytes = &packet[body.clone()];
            if fold(pseudo(source, destination, TCP, bytes.len()) + sum(bytes)) != 0xffff {
                return Inbound::Invalid;
            }
            tcp(source, destination, bytes, body.start).unwrap_or(Inbound::Invalid)
        }
        ICMP | ICMPV6 => trouble(protocol, &packet[body]).unwrap_or(Inbound::Other),
        _ => Inbound::Other,
    }
}

/// Addresses, transport protocol and the transport bytes of an unfragmented packet.
fn network(packet: &[u8]) -> Option<(IpAddr, IpAddr, u8, Range<usize>)> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            if header < 20 || total < header || packet.len() < total {
                return None;
            }
            // More fragments, or not the first one.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            let (source, destination) = v4_addresses(packet)?;
            Some((source, destination, packet[9], header..total))
        }
        6 => {
            let (source, destination) = v6_addresses(packet)?;
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if packet.len() < total {
                return None;
            }
            let (mut next, mut at) = (packet[6], 40);
            // Hop-by-hop, routing and destination options.
            while matches!(next, 0 | 43 | 60) {
                let extension = packet.get(at..at + 8)?;
                next = extension[0];
                at += 8 + usize::from(extension[1]) * 8;
            }
            (at <= total).then_some((source, destination, next, at..total))
        }
        _ => None,
    }
}

fn v4_addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let destination: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    Some((
        Ipv4Addr::from(source).into(),
        Ipv4Addr::from(destination).into(),
    ))
}

fn v6_addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
    let destination: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    Some((
        Ipv6Addr::from(source).into(),
        Ipv6Addr::from(destination).into(),
    ))
}

fn tcp(source: IpAddr, destination: IpAddr, bytes: &[u8], offset: usize) -> Option<Inbound> {
    let header = usize::from(bytes.get(12)? >> 4) * 4;
    if header < TCP_HEADER || bytes.len() < header {
        return None;
    }
    let mut segment = Segment {
        seq: be32(&bytes[4..]),
        ack: be32(&bytes[8..]),
        flags: bytes[13],
        window: be16(&bytes[14..]),
        payload: offset + header..offset + bytes.len(),
        ..Default::default()
    };
    let mut options = &bytes[TCP_HEADER..header];
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 => break,
            1 => {
                options = rest;
                continue;
            }
            _ => {}
        }
        let Some(&length) = rest.first() else { break };
        let length = usize::from(length);
        if length < 2 || length > options.len() {
            break;
        }
        let value = &options[2..length];
        match (kind, value.len()) {
            (2, 2) => segment.mss = Some(be16(value)),
            (3, 1) => segment.scale = Some(value[0].min(14)),
            (4, 0) => segment.sack_permitted = true,
            (5, _) => {
                for block in value.chunks_exact(8).take(MAX_SACK_BLOCKS) {
                    segment.sack[segment.sack_blocks] = (be32(block), be32(&block[4..]));
                    segment.sack_blocks += 1;
                }
            }
            _ => {}
        }
        options = &options[length..];
    }
    Some(Inbound::Tcp {
        source: SocketAddr::new(source, be16(bytes)),
        destination: SocketAddr::new(destination, be16(&bytes[2..])),
        segment,
    })
}

/// An ICMP error about a TCP segment of ours.
fn trouble(protocol: u8, bytes: &[u8]) -> Option<Inbound> {
    let trouble = match (protocol, *bytes.first()?, *bytes.get(1)?) {
        (ICMP, 3, 4) => Trouble::TooBig(usize::from(be16(bytes.get(6..8)?))),
        (ICMP, 3, 2 | 3) => Trouble::Refused,
        (ICMP, 3, _) => Trouble::Unreachable,
        (ICMPV6, 2, _) => Trouble::TooBig(be32(bytes.get(4..8)?) as usize),
        (ICMPV6, 1, 4) => Trouble::Refused,
        (ICMPV6, 1, _) => Trouble::Unreachable,
        _ => return None,
    };
    // Only the head of the packet is quoted, so its length fields may exceed it.
    let quoted = bytes.get(8..)?;
    let ((source, destination), transport) = match quoted.first()? >> 4 {
        4 if *quoted.get(9)? == TCP => (
            v4_addresses(quoted)?,
            quoted.get(usize::from(quoted[0] & 15) * 4..)?,
        ),
        6 if *quoted.get(6)? == TCP => (v6_addresses(quoted)?, quoted.get(40..)?),
        _ => return None,
    };
    let transport = transport.get(..8)?;
    Some(Inbound::Trouble {
        source: SocketAddr::new(source, be16(transport)),
        destination: SocketAddr::new(destination, be16(&transport[2..])),
        seq: be32(&transport[4..]),
        trouble,
    })
}

/// The ICMP error telling the sender of the TCP packet `packet` that the path
/// carries at most `mtu` bytes.
pub(crate) fn too_big(packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let (source, destination, TCP, _) = network(packet)? else {
        return None;
    };
    let ipv4 = source.is_ipv4();
    // The headers and the ports and sequence number after them.
    let quoted = &packet[..ip_header(ipv4) + 8];
    let mut reply = Vec::with_capacity(ip_header(ipv4) + 8 + quoted.len());
    reply.extend_from_slice(&packet[..ip_header(ipv4)]);
    let length = 8 + quoted.len();
    if ipv4 {
        reply[..12].copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, ICMP, 0, 0]);
        reply[2..4].copy_from_slice(&((20 + length) as u16).to_be_bytes());
        reply[12..16].copy_from_slice(&packet[16..20]);
        reply[16..20].copy_from_slice(&packet[12..16]);
        let checksum = !fold(sum(&reply));
        reply[10..12].copy_from_slice(&checksum.to_be_bytes());
        reply.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
        reply.extend_from_slice(&(mtu.min(0xffff) as u16).to_be_bytes());
    } else {
        reply[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, length as u8, ICMPV6, 64]);
        reply[8..24].copy_from_slice(&packet[24..40]);
        reply[24..40].copy_from_slice(&packet[8..24]);
        reply.extend_from_slice(&[2, 0, 0, 0]);
        reply.extend_from_slice(&(mtu as u32).to_be_bytes());
    }
    reply.extend_from_slice(quoted);
    let body = ip_header(ipv4);
    let mut total = sum(&reply[body..]);
    if !ipv4 {
        total += pseudo(source, destination, ICMPV6, length);
    }
    reply[body + 2..body + 4].copy_from_slice(&(!fold(total)).to_be_bytes());
    Some(reply)
}

/// Everything of an outgoing segment except its payload.
pub(super) struct Header<'a> {
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) flags: u8,
    pub(super) window: u16,
    /// Padded to a multiple of four bytes.
    pub(super) options: &'a [u8],
}

impl Header<'_> {
    pub(super) fn build(&self, length: usize, payload: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let transport = TCP_HEADER + self.options.len() + length;
        let network = ip_header(self.source.is_ipv4());
        let mut packet = Vec::with_capacity(network + transport);
        match (self.source.ip(), self.destination.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                packet.extend_from_slice(&[0x45, 0]);
                packet.extend_from_slice(&((network + transport) as u16).to_be_bytes());
                // Not fragmentable, so the identification stays zero.
                packet.extend_from_slice(&[0, 0, 0x40, 0, 64, TCP, 0, 0]);
                packet.extend_from_slice(&source.octets());
                packet.extend_from_slice(&destination.octets());
                let checksum = !fold(sum(&packet));
                packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            (source, destination) => {
                let octets = |address| match address {
                    IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
                    IpAddr::V6(address) => address.octets(),
                };
                packet.extend_from_slice(&[0x60, 0, 0, 0]);
                packet.extend_from_slice(&(transport as u16).to_be_bytes());
                packet.extend_from_slice(&[TCP, 64]);
                packet.extend_from_slice(&octets(source));
                packet.extend_from_slice(&octets(destination));
            }
        }
        packet.extend_from_slice(&self.source.port().to_be_bytes());
        packet.extend_from_slice(&self.destination.port().to_be_bytes());
        packet.extend_from_slice(&self.seq.to_be_bytes());
        packet.extend_from_slice(&self.ack.to_be_bytes());
        packet.push(((TCP_HEADER + self.options.len()) as u8 / 4) << 4);
        packet.push(self.flags);
        packet.extend_from_slice(&self.window.to_be_bytes());
        packet.extend_from_slice(&[0; 4]);
        packet.extend_from_slice(self.options);
        payload(&mut packet);
        debug_assert_eq!(packet.len(), network + transport);
        let checksum = !fold(
            pseudo(self.source.ip(), self.destination.ip(), TCP, transport)
                + sum(&packet[network..]),
        );
        packet[network + 16..network + 18].copy_from_slice(&checksum.to_be_bytes());
        packet
    }
}

pub(super) fn ip_header(ipv4: bool) -> usize {
    if ipv4 { 20 } else { 40 }
}

/// Headers without options in front of each payload.
pub(super) fn headers(ipv4: bool) -> usize {
    ip_header(ipv4) + TCP_HEADER
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn pseudo(source: IpAddr, destination: IpAddr, protocol: u8, length: usize) -> u64 {
    let address = |address| match address {
        IpAddr::V4(address) => sum(&Ipv4Addr::octets(&address)),
        IpAddr::V6(address) => sum(&Ipv6Addr::octets(&address)),
    };
    address(source) + address(destination) + u64::from(protocol) + length as u64
}

/// The one's complement sum of big-endian 16-bit words, not yet folded.
fn sum(bytes: &[u8]) -> u64 {
    // Summing in native order and swapping once afterwards gives the same
    // result and lets the compiler vectorise the loop.
    let mut chunks = bytes.chunks_exact(4);
    let mut total: u64 = chunks
        .by_ref()
        .map(|word| u64::from(u32::from_ne_bytes([word[0], word[1], word[2], word[3]])))
        .sum();
    for word in chunks.remainder().chunks(2) {
        total += u64::from(u16::from_ne_bytes([
            word[0],
            word.get(1).copied().unwrap_or(0),
        ]));
    }
    u64::from(u16::from_be(fold(total)))
}

fn fold(mut total: u64) -> u16 {
    while total > 0xffff {
        total = (total >> 16) + (total & 0xffff);
    }
    total as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(source: &str, destination: &str, options: &[u8]) -> Vec<u8> {
        Header {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
            seq: 0x0102_0304,
            ack: 0x0506_0708,
            flags: ACK | PSH,
            window: 513,
            options,
        }
        .build(5, |packet| packet.extend_from_slice(b"hello"))
    }

    #[test]
    fn a_built_segment_parses_back() {
        for (source, destination) in [
            ("10.0.0.2:4000", "10.0.0.1:80"),
            ("[fd00::2]:4000", "[fd00::1]:80"),
        ] {
            let sack = [1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 9];
            let mut packet = header(source, destination, &sack);
            let Inbound::Tcp {
                source: from,
                destination: to,
                segment,
            } = parse(&packet)
            else {
                panic!("not parsed");
            };
            assert_eq!(from, source.parse().unwrap());
            assert_eq!(to, destination.parse().unwrap());
            assert_eq!((segment.seq, segment.ack), (0x0102_0304, 0x0506_0708));
            assert_eq!((segment.window, segment.sack_blocks), (513, 1));
            assert_eq!(segment.sack[0], (1, 9));
            assert_eq!(&packet[segment.payload], b"hello");
            // Trailing link padding is ignored, damage is not.
            packet.push(7);
            assert!(matches!(parse(&packet), Inbound::Tcp { .. }));
            let last = packet.len() - 2;
            packet[last] ^= 1;
            assert_eq!(parse(&packet), Inbound::Invalid);
        }
    }

    #[test]
    fn icmp_errors_name_the_segment_they_quote() {
        let quoted = header("10.0.0.2:4000", "10.0.0.1:80", &[]);
        let mut icmp = vec![
            0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 9, 10, 0, 0, 2,
        ];
        icmp.extend_from_slice(&[3, 4, 0, 0, 0, 0, 5, 0]);
        icmp.extend_from_slice(&quoted[..28]);
        assert_eq!(
            parse(&icmp),
            Inbound::Trouble {
                source: "10.0.0.2:4000".parse().unwrap(),
                destination: "10.0.0.1:80".parse().unwrap(),
                seq: 0x0102_0304,
                trouble: Trouble::TooBig(1280),
            }
        );
        icmp[20] = 8;
        assert_eq!(parse(&icmp), Inbound::Other);

        for (source, destination) in [
            ("10.0.0.2:4000", "10.0.0.1:80"),
            ("[fd00::2]:4000", "[fd00::1]:80"),
        ] {
            let reply = too_big(&header(source, destination, &[]), 1300).unwrap();
            assert_eq!(
                parse(&reply),
                Inbound::Trouble {
                    source: source.parse().unwrap(),
                    destination: destination.parse().unwrap(),
                    seq: 0x0102_0304,
                    trouble: Trouble::TooBig(1300),
                }
            );
            let (from, to, protocol, body) = network(&reply).unwrap();
            let total = sum(&reply[body.clone()]);
            let total = match protocol {
                ICMP => total,
                _ => total + pseudo(from, to, ICMPV6, body.len()),
            };
            assert_eq!(fold(total), 0xffff);
        }
    }

    #[test]
    fn truncated_packets_are_rejected() {
        for source in [
            ("10.0.0.2:4000", "10.0.0.1:80"),
            ("[fd00::2]:1", "[fd00::1]:2"),
        ] {
            let packet = header(source.0, source.1, &[]);
            for length in 0..packet.len() {
                assert!(!matches!(parse(&packet[..length]), Inbound::Tcp { .. }));
            }
        }
    }
}
