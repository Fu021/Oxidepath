use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::outbound::encode_socks_address;

use super::Target;

#[derive(Clone, Copy)]
pub(crate) enum Version {
    V1,
    V2,
}

impl Version {
    pub(crate) fn for_host(host: &str) -> Option<Self> {
        if host.eq_ignore_ascii_case("sp.udp-over-tcp.arpa") {
            Some(Self::V1)
        } else if host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
            Some(Self::V2)
        } else {
            None
        }
    }

    pub fn target(self) -> Target {
        Target {
            host: match self {
                Self::V1 => "sp.udp-over-tcp.arpa",
                Self::V2 => "sp.v2.udp-over-tcp.arpa",
            }
            .into(),
            port: 0,
        }
    }
}

pub(crate) struct Association<Stream> {
    stream: Stream,
    request: Option<SocketAddr>,
    received: Vec<u8>,
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> Association<Stream> {
    pub fn new(stream: Stream, version: Version, initial: SocketAddr) -> Self {
        Self {
            stream,
            request: matches!(version, Version::V2).then_some(initial),
            received: Vec::new(),
        }
    }

    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let length = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "UDP over TCP packet too large")
        })?;
        let mut frame = Vec::with_capacity(payload.len() + 64);
        if let Some(initial) = self.request {
            frame.push(0);
            encode_socks_address(
                &Target {
                    host: initial.ip().to_string(),
                    port: initial.port(),
                },
                &mut frame,
            )?;
        }
        match address.ip() {
            IpAddr::V4(ip) => {
                frame.push(0);
                frame.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                frame.push(1);
                frame.extend_from_slice(&ip.octets());
            }
        }
        frame.extend_from_slice(&address.port().to_be_bytes());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        self.request = None;
        Ok(())
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some((address, consumed, payload)) = decode_packet(&self.received)? {
                let payload = payload.to_vec();
                self.received.drain(..consumed);
                return Ok((address, payload));
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn decode_packet(buffer: &[u8]) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(kind) = buffer.first() else {
        return Ok(None);
    };
    let address_len = match kind {
        0 => 4,
        1 => 16,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP over TCP address",
            ));
        }
    };
    let header = 1 + address_len + 4;
    if buffer.len() < header {
        return Ok(None);
    }
    let ip = if *kind == 0 {
        IpAddr::from(<[u8; 4]>::try_from(&buffer[1..5]).unwrap())
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&buffer[1..17]).unwrap()).to_canonical()
    };
    let port = u16::from_be_bytes(buffer[1 + address_len..3 + address_len].try_into().unwrap());
    let length = usize::from(u16::from_be_bytes(
        buffer[3 + address_len..5 + address_len].try_into().unwrap(),
    ));
    let Some(payload) = buffer.get(header..header + length) else {
        return Ok(None);
    };
    Ok(Some((SocketAddr::new(ip, port), header + length, payload)))
}
