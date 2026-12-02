use std::{
    io,
    net::SocketAddr,
    path::Path,
    pin::Pin,
    task::{Context, Poll, ready},
};

use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::tunnel::{
    Target,
    statistics::make_id,
    vless::{
        PACKET_ADDR_HOST, decode_packet_address, encode_packet_address, encode_target, parse_uuid,
    },
    xudp,
};

use super::{
    V2rayTransport, grpc,
    tls::{self, Stream},
    v2ray_h2, v2ray_http, websocket,
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct VlessOptions {
    name: String,
    server: String,
    port: u16,
    uuid: String,
    flow: String,
    tls: bool,
    servername: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    alpn: Option<Vec<String>>,
    network: String,
    ws_opts: websocket::Options,
    grpc_opts: grpc::Options,
    http_opts: v2ray_http::Options,
    h2_opts: v2ray_h2::Options,
    encryption: String,
    udp: bool,
    packet_addr: bool,
    xudp: bool,
    packet_encoding: String,
}

enum Transport {
    Tcp,
    WebSocket(websocket::Client),
    Grpc(grpc::Client),
    Http(v2ray_http::Client),
    H2(v2ray_h2::Client),
}

pub(crate) struct Vless {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub xudp: bool,
    uuid: [u8; 16],
    tls: Option<tls::Client>,
    transport: Transport,
}

pub(crate) struct VlessStream {
    stream: V2rayTransport,
    response: [u8; 2],
    response_read: usize,
    response_left: usize,
}

pub(crate) struct VlessAssociation {
    stream: VlessStream,
    xudp: bool,
    first: bool,
    destination: SocketAddr,
    received: Vec<u8>,
}

impl Vless {
    pub fn new(options: VlessOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "VLESS outbounds require a name, server and nonzero port",
            ));
        }
        if let Some(prefix) = options.flow.as_bytes().get(..16) {
            let message = if prefix == b"xtls-rprx-vision" {
                "VLESS Vision flow is not yet supported"
            } else {
                "invalid VLESS flow"
            };
            return Err(invalid(message));
        }
        if options.network == "xhttp" {
            return Err(invalid("VLESS transport is not yet supported"));
        }
        if !matches!(options.encryption.as_str(), "" | "none") {
            return Err(invalid("VLESS encryption is not yet supported"));
        }
        let transport = match options.network.as_str() {
            "ws" => Transport::WebSocket(websocket::Client::new(
                &options.server,
                options.tls,
                options.ws_opts,
            )?),
            "grpc" => Transport::Grpc(grpc::Client::new(
                &options.server,
                options.port,
                &options.servername,
                options.grpc_opts,
            )?),
            "http" => Transport::Http(v2ray_http::Client::new(&options.server, options.http_opts)?),
            "h2" => Transport::H2(v2ray_h2::Client::new(options.h2_opts)?),
            _ => Transport::Tcp,
        };
        let (host_override, alpn) = match &transport {
            Transport::WebSocket(client) => (client.host_override(), Some(["http/1.1".into()])),
            Transport::Grpc(_) | Transport::H2(_) => (None, Some(["h2".into()])),
            Transport::Tcp | Transport::Http(_) => (None, None),
        };
        let tls = options
            .tls
            .then(|| {
                tls::Client::new(
                    if options.servername.is_empty() {
                        host_override.unwrap_or(&options.server)
                    } else {
                        &options.servername
                    },
                    directory,
                    tls::Options {
                        skip_cert_verify: options.skip_cert_verify,
                        name_cert_verify: &options.name_cert_verify,
                        fingerprint: &options.fingerprint,
                        certificate: &options.certificate,
                        private_key: &options.private_key,
                        alpn: alpn
                            .as_ref()
                            .map(|values| values.as_slice())
                            .or(options.alpn.as_deref()),
                    },
                )
            })
            .transpose()?;
        let xudp = match options.packet_encoding.as_str() {
            "packetaddr" | "packet" => false,
            _ => options.xudp || !options.packet_addr,
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server: Target {
                host: options.server,
                port: options.port,
            },
            udp: options.udp,
            xudp,
            uuid: parse_uuid(&options.uuid),
            tls,
            transport,
        })
    }

    pub async fn connect(&self, socket: TcpStream, target: &Target) -> io::Result<VlessStream> {
        self.open(socket, 1, Some(target)).await
    }

    pub async fn associate(
        &self,
        socket: TcpStream,
        destination: SocketAddr,
    ) -> io::Result<VlessAssociation> {
        let stream = if self.xudp {
            self.open(socket, 3, None).await?
        } else {
            let magic = Target {
                host: PACKET_ADDR_HOST.into(),
                port: 443,
            };
            self.open(socket, 2, Some(&magic)).await?
        };
        Ok(VlessAssociation {
            stream,
            xudp: self.xudp,
            first: true,
            destination,
            received: Vec::new(),
        })
    }

    async fn open(
        &self,
        socket: TcpStream,
        command: u8,
        target: Option<&Target>,
    ) -> io::Result<VlessStream> {
        let mut stream = match &self.tls {
            Some(tls) => tls.connect(socket).await?,
            None => Stream::Left(socket),
        };
        let mut header = Vec::with_capacity(64);
        header.push(0);
        header.extend_from_slice(&self.uuid);
        header.extend_from_slice(&[0, command]);
        if let Some(target) = target {
            encode_target(target, &mut header)?;
        }
        let stream = match &self.transport {
            Transport::Tcp => {
                stream.write_all(&header).await?;
                stream.flush().await?;
                Either::Left(stream)
            }
            Transport::WebSocket(websocket) => Either::Right(Either::Left(Box::new(
                websocket.connect(stream, &header).await?,
            ))),
            Transport::Grpc(client) => {
                let mut grpc = client.connect(stream).await?;
                grpc.write_all(&header).await?;
                grpc.flush().await?;
                Either::Right(Either::Right(Either::Left(Box::new(grpc))))
            }
            Transport::Http(client) => Either::Right(Either::Right(Either::Right(Either::Left(
                Box::new(client.connect(stream, &header).await?),
            )))),
            Transport::H2(client) => {
                let mut h2 = client.connect(stream).await?;
                h2.write_all(&header).await?;
                Either::Right(Either::Right(Either::Right(Either::Right(Box::new(h2)))))
            }
        };
        Ok(VlessStream {
            stream,
            response: [0; 2],
            response_read: 0,
            response_left: 0,
        })
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while stream.response_read < 2 {
            let mut input = ReadBuf::new(&mut stream.response[stream.response_read..]);
            ready!(Pin::new(&mut stream.stream).poll_read(context, &mut input))?;
            let count = input.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            stream.response_read += count;
            if stream.response_read == 2 {
                if stream.response[0] != 0 {
                    return Poll::Ready(Err(invalid("invalid VLESS response version")));
                }
                stream.response_left = usize::from(stream.response[1]);
            }
        }
        while stream.response_left != 0 {
            let mut discard = [0; 255];
            let mut input = ReadBuf::new(&mut discard[..stream.response_left]);
            ready!(Pin::new(&mut stream.stream).poll_read(context, &mut input))?;
            let count = input.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            stream.response_left -= count;
        }
        Pin::new(&mut stream.stream).poll_read(context, output)
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

impl VlessAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 32);
        if self.xudp {
            xudp::encode(address, payload, self.first, &mut frame)?;
        } else {
            let length = payload.len() + if address.is_ipv4() { 7 } else { 19 };
            let length =
                u16::try_from(length).map_err(|_| invalid("VLESS UDP packet too large"))?;
            frame.extend_from_slice(&length.to_be_bytes());
            encode_packet_address(address, &mut frame);
            frame.extend_from_slice(payload);
        }
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        self.first = false;
        Ok(())
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let packet = if self.xudp {
                xudp::decode(&self.received, self.destination)?
            } else {
                decode_packet(&self.received)?
            };
            if let Some((address, length, payload)) = packet {
                if payload.is_empty() {
                    self.received.drain(..length);
                    continue;
                }
                let payload = payload.to_vec();
                self.received.drain(..length);
                return Ok((address, payload));
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn decode_packet(buffer: &[u8]) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(length) = buffer.get(..2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
    let Some(packet) = buffer.get(2..2 + length) else {
        return Ok(None);
    };
    let (address, offset) = decode_packet_address(packet)?;
    Ok(Some((address, 2 + length, &packet[offset..])))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
