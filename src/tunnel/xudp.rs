use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use super::vless::encode_ip;

/// Session identifier sent in the first XUDP frame, nonzero like mihomo's per-source ID.
pub(crate) fn global_id() -> [u8; 8] {
    loop {
        let id: [u8; 8] = rand::random();
        if id != [0; 8] {
            return id;
        }
    }
}

pub(crate) fn encode(
    address: SocketAddr,
    payload: &[u8],
    first: bool,
    global_id: Option<&[u8; 8]>,
    output: &mut Vec<u8>,
) -> io::Result<()> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XUDP packet too large"))?;
    let start = output.len();
    output.extend_from_slice(&[0, 0, 0, 0, if first { 1 } else { 2 }, 1, 2]);
    output.extend_from_slice(&address.port().to_be_bytes());
    encode_ip(address.ip(), output);
    if let Some(global_id) = global_id.filter(|_| first) {
        output.extend_from_slice(global_id);
    }
    let header_len = (output.len() - start - 2) as u16;
    output[start..start + 2].copy_from_slice(&header_len.to_be_bytes());
    output.extend_from_slice(&payload_len.to_be_bytes());
    output.extend_from_slice(payload);
    Ok(())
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
