use std::{
    hash::{BuildHasher, RandomState},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::OnceLock,
};

use super::vless::encode_ip;

/// The first XUDP frame identifies the original UDP endpoint across new
/// streams. A process-local seed gives stable IDs without a per-source cache.
fn global_id(source: &SocketAddr) -> [u8; 8] {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    SEED.get_or_init(RandomState::new)
        .hash_one((source.ip().to_canonical(), source.port()))
        .max(1)
        .to_ne_bytes()
}

pub(crate) fn encode(
    address: SocketAddr,
    payload: &[u8],
    first: bool,
    source: Option<&SocketAddr>,
) -> io::Result<Vec<u8>> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XUDP packet too large"))?;
    let id = source
        .filter(|peer| first && peer.port() != 0)
        .map(global_id);
    let header_len: u16 =
        if address.is_ipv4() { 12 } else { 24 } + if id.is_some() { 8 } else { 0 };
    let mut output = Vec::with_capacity(4 + usize::from(header_len) + payload.len());
    output.extend_from_slice(&header_len.to_be_bytes());
    output.extend_from_slice(&[0, 0, if first { 1 } else { 2 }, 1, 2]);
    output.extend_from_slice(&address.port().to_be_bytes());
    encode_ip(address.ip(), &mut output);
    if let Some(id) = id {
        output.extend_from_slice(&id);
    }
    output.extend_from_slice(&payload_len.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

pub(crate) fn decode(
    buffer: &[u8],
    destination: SocketAddr,
) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(length) = buffer.get(..2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
    if length < 4 {
        return Err(invalid("invalid XUDP frame"));
    }
    let Some(header) = buffer.get(2..2 + length) else {
        return Ok(None);
    };
    if header[2] == 3 || header[3] & 2 != 0 {
        return Err(io::ErrorKind::ConnectionReset.into());
    }
    if !matches!(header[2], 2 | 4) {
        return Err(invalid("invalid XUDP status"));
    }
    let address = if header[2] == 2 && length > 4 {
        decode_address(
            header
                .get(5..)
                .ok_or_else(|| invalid("invalid XUDP address"))?,
        )?
    } else {
        destination
    };
    if header[3] & 1 == 0 {
        return Ok(Some((address, 2 + length, &[])));
    }
    let Some(payload_length) = buffer.get(2 + length..4 + length) else {
        return Ok(None);
    };
    let payload_length = usize::from(u16::from_be_bytes(payload_length.try_into().unwrap()));
    let Some(payload) = buffer.get(4 + length..4 + length + payload_length) else {
        return Ok(None);
    };
    Ok(Some((address, 4 + length + payload_length, payload)))
}

fn decode_address(packet: &[u8]) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes(
        packet
            .get(..2)
            .ok_or_else(|| invalid("short XUDP port"))?
            .try_into()
            .unwrap(),
    );
    let ip = match packet.get(2) {
        Some(1) => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(
                packet
                    .get(3..7)
                    .ok_or_else(|| invalid("short XUDP address"))?,
            )
            .unwrap(),
        )),
        Some(3) => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(
                packet
                    .get(3..19)
                    .ok_or_else(|| invalid("short XUDP address"))?,
            )
            .unwrap(),
        )),
        _ => return Err(invalid("invalid XUDP address")),
    };
    Ok(SocketAddr::new(ip.to_canonical(), port))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_id_follows_the_source_only_on_open() {
        let source = "127.0.0.1:5011".parse().unwrap();
        let target = "192.0.2.2:53".parse().unwrap();
        let target6 = "[2001:db8::2]:5353".parse().unwrap();
        let first = encode(target, b"one", true, Some(&source)).unwrap();
        let next = encode(target6, b"two", false, Some(&source)).unwrap();
        let reopened = encode(target6, b"three", true, Some(&source)).unwrap();
        assert_eq!(&first[..2], &20u16.to_be_bytes());
        assert_eq!(&next[..2], &24u16.to_be_bytes());
        assert_eq!(&reopened[..2], &32u16.to_be_bytes());
        assert_ne!(&first[14..22], &[0; 8]);
        assert_eq!(&first[14..22], &reopened[26..34]);
        assert_eq!(
            global_id(&source),
            global_id(&"[::ffff:127.0.0.1]:5011".parse().unwrap())
        );
        for peer in ["127.0.0.1:5012", "127.0.0.2:5011"] {
            assert_ne!(global_id(&source), global_id(&peer.parse().unwrap()));
        }
        let missing = encode(target, b"one", true, None).unwrap();
        let no_port = SocketAddr::new(source.ip(), 0);
        assert_eq!(&missing[..2], &12u16.to_be_bytes());
        assert_eq!(
            missing,
            encode(target, b"one", true, Some(&no_port)).unwrap()
        );
        assert_eq!(&next[26..], b"\x00\x03two");
    }
}
