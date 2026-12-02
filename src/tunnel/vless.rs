use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use super::Target;

pub(crate) const PACKET_ADDR_HOST: &str = "sp.packet-addr.v2fly.arpa";

#[derive(Default)]
pub(crate) struct ResponseHeader {
    bytes: [u8; 2],
    received: usize,
    addons_left: usize,
}

impl ResponseHeader {
    pub fn poll_read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.received < self.bytes.len() {
            let mut input = ReadBuf::new(&mut self.bytes[self.received..]);
            ready!(Pin::new(&mut *stream).poll_read(context, &mut input))?;
            let count = input.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.received += count;
            if self.received == self.bytes.len() {
                if self.bytes[0] != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS response version",
                    )));
                }
                self.addons_left = usize::from(self.bytes[1]);
            }
        }
        while self.addons_left != 0 {
            let mut discard = [0; u8::MAX as usize];
            let mut input = ReadBuf::new(&mut discard[..self.addons_left]);
            ready!(Pin::new(&mut *stream).poll_read(context, &mut input))?;
            let count = input.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.addons_left -= count;
        }
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn encode_target(target: &Target, output: &mut Vec<u8>) -> io::Result<()> {
    output.extend_from_slice(&target.port.to_be_bytes());
    match target.host.parse::<IpAddr>() {
        Ok(address) => encode_ip(address, output),
        Err(_) => {
            let length = u8::try_from(target.host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid target domain")
                })?;
            output.extend_from_slice(&[2, length]);
            output.extend_from_slice(target.host.as_bytes());
        }
    }
    Ok(())
}

pub(crate) async fn read_target(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Target> {
    let port = stream.read_u16().await?;
    let host = match stream.read_u8().await? {
        1 => {
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        2 => {
            let mut name = vec![0; usize::from(stream.read_u8().await?)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        3 => {
            let mut bytes = [0; 16];
            stream.read_exact(&mut bytes).await?;
            Ipv6Addr::from(bytes).to_canonical().to_string()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS address type",
            ));
        }
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty VLESS host",
        ));
    }
    Ok(Target { host, port })
}

pub(crate) fn parse_uuid(text: &str) -> [u8; 16] {
    if let Some(uuid) = parse_standard_uuid(text) {
        return uuid;
    }
    let mut digest = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    digest.update(&[0; 16]);
    digest.update(text.as_bytes());
    let result = digest.finish();
    let mut uuid: [u8; 16] = result.as_ref()[..16].try_into().unwrap();
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

pub(crate) fn parse_standard_uuid(text: &str) -> Option<[u8; 16]> {
    let text = text
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .or_else(|| text.strip_prefix("urn:uuid:"))
        .unwrap_or(text);
    let compact = if text.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| text.as_bytes()[index] == b'-')
    {
        text.replace('-', "")
    } else {
        text.to_owned()
    };
    if compact.len() == 32 && compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut uuid = [0; 16];
        for (index, byte) in uuid.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).unwrap();
        }
        return Some(uuid);
    }
    None
}

pub(crate) fn encode_ip(address: IpAddr, output: &mut Vec<u8>) {
    encode_address(address, 3, output);
}

pub(crate) fn encode_packet_address(address: SocketAddr, output: &mut Vec<u8>) {
    encode_address(address.ip(), 2, output);
    output.extend_from_slice(&address.port().to_be_bytes());
}

fn encode_address(address: IpAddr, ipv6_type: u8, output: &mut Vec<u8>) {
    match address {
        IpAddr::V4(address) => {
            output.push(1);
            output.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            output.push(ipv6_type);
            output.extend_from_slice(&address.octets());
        }
    }
}

pub(crate) fn decode_packet_address(packet: &[u8]) -> io::Result<(SocketAddr, usize)> {
    let (ip, offset) = match packet.first() {
        Some(1) => (
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(packet.get(1..5).ok_or(io::ErrorKind::UnexpectedEof)?).unwrap(),
            )),
            5,
        ),
        Some(2) => (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(packet.get(1..17).ok_or(io::ErrorKind::UnexpectedEof)?)
                    .unwrap(),
            )),
            17,
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP address",
            ));
        }
    };
    let port = u16::from_be_bytes(
        packet
            .get(offset..offset + 2)
            .ok_or(io::ErrorKind::UnexpectedEof)?
            .try_into()
            .unwrap(),
    );
    Ok((SocketAddr::new(ip.to_canonical(), port), offset + 2))
}
