use std::{
    fmt::Write,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

use aws_lc_rs::digest::{SHA224, digest};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    net::TcpStream,
};

use crate::tunnel::{Target, statistics::make_id};

use super::tls::{self, Stream};

const UDP_FRAME_LIMIT: usize = 8192;
const MAX_UDP_HEADER: usize = 1 + 16 + 2 + 2 + 2;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct TrojanOptions {
    name: String,
    server: String,
    port: u16,
    password: String,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    alpn: Option<Vec<String>>,
    network: String,
    udp: bool,
}

pub(crate) struct Trojan {
    pub name: String,
    pub id: String,
    pub server: Target,
    pub udp: bool,
    password: String,
    tls: tls::Client,
}

pub(crate) struct TrojanAssociation {
    reader: ReadHalf<Stream>,
    writer: WriteHalf<Stream>,
    received: Vec<u8>,
}

impl Trojan {
    pub fn new(options: TrojanOptions, directory: &Path) -> io::Result<Self> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "Trojan outbounds require a name, server and nonzero port",
            ));
        }
        if matches!(options.network.as_str(), "ws" | "grpc") {
            return Err(invalid(
                "Trojan WebSocket and gRPC transports are not yet supported",
            ));
        }
        let default_alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
        let tls = tls::Client::new(
            if options.sni.is_empty() {
                &options.server
            } else {
                &options.sni
            },
            directory,
            tls::Options {
                skip_cert_verify: options.skip_cert_verify,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: Some(options.alpn.as_deref().unwrap_or(&default_alpn)),
            },
        )?;
        let mut password = String::with_capacity(56);
        for byte in digest(&SHA224, options.password.as_bytes()).as_ref() {
            write!(password, "{byte:02x}").unwrap();
        }
        Ok(Self {
            id: make_id(),
            name: options.name,
            server: Target {
                host: options.server,
                port: options.port,
            },
            udp: options.udp,
            password,
            tls,
        })
    }

    pub async fn connect(&self, stream: TcpStream, target: &Target) -> io::Result<Stream> {
        self.open(stream, 1, target).await
    }

    pub async fn associate(
        &self,
        stream: TcpStream,
        address: SocketAddr,
    ) -> io::Result<TrojanAssociation> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let stream = self.open(stream, 3, &target).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(TrojanAssociation {
            reader,
            writer,
            received: Vec::with_capacity(UDP_FRAME_LIMIT + MAX_UDP_HEADER),
        })
    }

    async fn open(&self, stream: TcpStream, command: u8, target: &Target) -> io::Result<Stream> {
        let mut stream = self.tls.connect(stream).await?;
        let mut header = Vec::with_capacity(96);
        header.extend_from_slice(self.password.as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(command);
        encode_target(target, &mut header)?;
        header.extend_from_slice(b"\r\n");
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

impl TrojanAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        for chunk in payload
            .chunks(UDP_FRAME_LIMIT)
            .chain(payload.is_empty().then_some(&[][..]))
        {
            let mut frame = Vec::with_capacity(chunk.len() + MAX_UDP_HEADER);
            encode_target(&target, &mut frame)?;
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(chunk);
            self.writer.write_all(&frame).await?;
        }
        self.writer.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some((address, consumed, payload)) = decode_frame(&self.received)? {
                let payload = payload.to_vec();
                self.received.drain(..consumed);
                return Ok((address, payload));
            }
            self.received
                .reserve(UDP_FRAME_LIMIT + MAX_UDP_HEADER - self.received.len());
            if self.reader.read_buf(&mut self.received).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Trojan UDP stream closed",
                ));
            }
        }
    }
}

fn decode_frame(buffer: &[u8]) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(kind) = buffer.first() else {
        return Ok(None);
    };
    let address_length = match kind {
        1 => 4,
        4 => 16,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Trojan UDP address",
            ));
        }
    };
    let header_length = 1 + address_length + 2 + 2 + 2;
    if buffer.len() < header_length {
        return Ok(None);
    }
    let ip = if *kind == 1 {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&buffer[1..5]).unwrap()))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&buffer[1..17]).unwrap(),
        ))
        .to_canonical()
    };
    let port_offset = 1 + address_length;
    let port = u16::from_be_bytes(buffer[port_offset..port_offset + 2].try_into().unwrap());
    let length = usize::from(u16::from_be_bytes(
        buffer[port_offset + 2..port_offset + 4].try_into().unwrap(),
    ));
    if length > UDP_FRAME_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Trojan UDP packet too large",
        ));
    }
    let consumed = header_length + length;
    if buffer.len() < consumed {
        return Ok(None);
    }
    Ok(Some((
        SocketAddr::new(ip, port),
        consumed,
        &buffer[header_length..consumed],
    )))
}

fn encode_target(target: &Target, header: &mut Vec<u8>) -> io::Result<()> {
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            header.push(4);
            header.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let host = target.host.as_bytes();
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid Trojan target")
                })?;
            header.extend_from_slice(&[3, length]);
            header.extend_from_slice(host);
        }
    }
    header.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}
