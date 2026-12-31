//! TUN loopback addresses deliver TCP to a listener on the connecting host.
//! This also applies to forwarded packets. A listener on the router is not involved.

use std::net::IpAddr;

use etherparse::{IpNumber, IpSlice, TcpSlice};

/// Keep the TCP ports, sequence space and flags intact. Both peers see the configured
/// address, so replies to that address take the same path back through the TUN.
pub(super) fn reflect(packet: &mut [u8], addresses: &[IpAddr]) -> bool {
    let Ok(ip) = IpSlice::from_slice(packet) else {
        return false;
    };
    if ip.payload_ip_number() != IpNumber::TCP || !addresses.contains(&ip.destination_addr()) {
        return false;
    }

    // Swapping the two IPs preserves the IPv4 checksum and the TCP pseudo-header sum.
    // On a full segment also finish partial checksums from the host. Fragments keep
    // their original TCP checksum for reassembly by the receiving host.
    let ipv4 = ip.destination_addr().is_ipv4();
    if !ip.is_fragmenting_payload() {
        let Ok(tcp) = TcpSlice::from_slice(ip.payload().payload) else {
            return false;
        };
        let checksum = match ip {
            IpSlice::Ipv4(v4) => {
                tcp.calc_checksum_ipv4(v4.header().source(), v4.header().destination())
            }
            IpSlice::Ipv6(v6) => {
                tcp.calc_checksum_ipv6(v6.header().source(), v6.header().destination())
            }
        };
        let Ok(checksum) = checksum else {
            return false;
        };
        // The parser has validated this TCP header, including IP options and extension headers.
        let offset = tcp.slice().as_ptr().addr() - packet.as_ptr().addr();
        packet[offset + 16..offset + 18].copy_from_slice(&checksum.to_be_bytes());
    }
    if ipv4 {
        packet[12..20].rotate_left(4);
    } else {
        packet[8..40].rotate_left(16);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn only_selected_tcp_packets_return_to_the_source() {
        let loopbacks = ["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        for (src, dst) in [
            ("192.0.2.1".parse::<IpAddr>().unwrap(), loopbacks[0]),
            ("2001:db8::1".parse().unwrap(), loopbacks[1]),
        ] {
            let build = |src: IpAddr, dst: IpAddr| match (src, dst) {
                (IpAddr::V4(src), IpAddr::V4(dst)) => {
                    PacketBuilder::ipv4(src.octets(), dst.octets(), 63)
                }
                (IpAddr::V6(src), IpAddr::V6(dst)) => {
                    PacketBuilder::ipv6(src.octets(), dst.octets(), 63)
                }
                _ => unreachable!(),
            };
            let segment = |src, dst| {
                let mut bytes = Vec::new();
                build(src, dst)
                    .tcp(2049, 80, 128, 2048)
                    .ack(1)
                    .fin()
                    .write(&mut bytes, b"reply")
                    .unwrap();
                bytes
            };
            let mut packet = segment(src, dst);
            for n in 0..packet.len() {
                assert!(!reflect(&mut packet[..n], &loopbacks));
            }
            assert!(!reflect(&mut packet, &[src]));
            assert_eq!(packet, segment(src, dst));
            let checksum = if dst.is_ipv4() { 36 } else { 56 };
            packet[checksum..checksum + 2].fill(0);
            assert!(reflect(&mut packet, &loopbacks));
            assert_eq!(packet, segment(dst, src));
            assert!(!reflect(&mut packet, &loopbacks));
            let mut udp = Vec::new();
            build(src, dst)
                .udp(2049, 80)
                .write(&mut udp, b"reply")
                .unwrap();
            let before = udp.clone();
            assert!(!reflect(&mut udp, &loopbacks));
            assert_eq!(udp, before);
        }
    }
}
