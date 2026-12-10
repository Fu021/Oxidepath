//! Wire details shared by the TrustTunnel client and listener.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// CONNECT authorities that select the UDP, ICMP and health-check channels.
pub(crate) const UDP_HOST: &str = "_udp2";
pub(crate) const ICMP_HOST: &str = "_icmp";
pub(crate) const CHECK_HOST: &str = "_check";
/// Source and destination address/port pairs that follow each UDP frame length.
pub(crate) const UDP_HEADER: usize = 16 + 2 + 16 + 2;

/// IPv4 addresses travel in the low four bytes of a zeroed 16-byte field.
pub(crate) fn encode_address(address: IpAddr) -> [u8; 16] {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let mut encoded = [0; 16];
            encoded[12..].copy_from_slice(&address.octets());
            encoded
        }
        IpAddr::V6(address) => address.octets(),
    }
}

/// A zero prefix means IPv4, except for `::1`, which mihomo keeps as IPv6.
pub(crate) fn decode_address(encoded: [u8; 16]) -> IpAddr {
    let address = Ipv6Addr::from(encoded);
    if encoded[..12] == [0; 12] && address != Ipv6Addr::LOCALHOST {
        IpAddr::V4(Ipv4Addr::new(
            encoded[12],
            encoded[13],
            encoded[14],
            encoded[15],
        ))
    } else {
        IpAddr::V6(address)
    }
}
