use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::http::{HeaderValue, Uri};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::tunnel::{
    Target, grpc,
    statistics::make_id,
    vless::{
        PACKET_ADDR_HOST, decode_packet_address, encode_ip, encode_packet_address, parse_uuid,
    },
};

use super::{
    tls::{self, Stream},
    websocket,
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
    grpc_opts: GrpcOptions,
    encryption: String,
    udp: bool,
    packet_addr: bool,
    xudp: bool,
    packet_encoding: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct GrpcOptions {
    grpc_service_name: String,
    grpc_user_agent: String,
}

enum Transport {
    Tcp,
    WebSocket(websocket::Client),
    Grpc { uri: Uri, user_agent: HeaderValue },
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
    stream: Either<Stream, Either<Box<websocket::Transport>, Box<grpc::Stream>>>,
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
        if matches!(options.network.as_str(), "h2" | "http" | "xhttp") {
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
            "grpc" => {
                let service = if options.grpc_opts.grpc_service_name.is_empty() {
                    "GunService"
                } else {
                    &options.grpc_opts.grpc_service_name
                };
                let authority = if !options.servername.is_empty() {
                    options.servername.clone()
                } else if options.server.parse::<Ipv6Addr>().is_ok() {
                    format!("[{}]:{}", options.server, options.port)
                } else {
                    format!("{}:{}", options.server, options.port)
                };
                let uri = Uri::builder()
                    .scheme("https")
                    .authority(authority)
                    .path_and_query(grpc::service_path(service))
                    .build()
                    .map_err(io::Error::other)?;
                let user_agent = if options.grpc_opts.grpc_user_agent.is_empty() {
                    HeaderValue::from_static("grpc-go/1.36.0")
                } else {
                    HeaderValue::from_str(&options.grpc_opts.grpc_user_agent)
                        .map_err(io::Error::other)?
                };
                Transport::Grpc { uri, user_agent }
            }
            _ => Transport::Tcp,
        };
        let (host_override, alpn) = match &transport {
            Transport::WebSocket(client) => (client.host_override(), Some(["http/1.1".into()])),
            Transport::Grpc { .. } => (None, Some(["h2".into()])),
            Transport::Tcp => (None, None),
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
            header.extend_from_slice(&target.port.to_be_bytes());
            encode_host(&target.host, &mut header)?;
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
            Transport::Grpc { uri, user_agent } => {
                if let Either::Right(tls) = &stream
                    && tls.get_ref().1.alpn_protocol() != Some(b"h2")
                {
                    return Err(invalid("gRPC upstream did not negotiate HTTP/2"));
                }
                let mut grpc = grpc::connect(stream, uri.clone(), user_agent.clone()).await?;
                grpc.write_all(&header).await?;
                grpc.flush().await?;
                Either::Right(Either::Right(Box::new(grpc)))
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
            let mut header = vec![0, 0, if self.first { 1 } else { 2 }, 1, 2];
            header.extend_from_slice(&address.port().to_be_bytes());
            encode_ip(address.ip(), &mut header);
            frame.extend_from_slice(&(header.len() as u16).to_be_bytes());
            frame.extend_from_slice(&header);
            let length =
                u16::try_from(payload.len()).map_err(|_| invalid("VLESS UDP packet too large"))?;
            frame.extend_from_slice(&length.to_be_bytes());
        } else {
            let length = payload.len() + if address.is_ipv4() { 7 } else { 19 };
            let length =
                u16::try_from(length).map_err(|_| invalid("VLESS UDP packet too large"))?;
            frame.extend_from_slice(&length.to_be_bytes());
            encode_packet_address(address, &mut frame);
        }
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        self.first = false;
        Ok(())
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some((address, length, payload)) =
                decode_packet(&self.received, self.xudp, self.destination)?
            {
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

fn decode_packet(
    buffer: &[u8],
    xudp: bool,
    destination: SocketAddr,
) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(length) = buffer.get(..2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
    if xudp {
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
            decode_xudp_address(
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
    } else {
        let Some(packet) = buffer.get(2..2 + length) else {
            return Ok(None);
        };
        let (address, offset) = decode_packet_address(packet)?;
        Ok(Some((address, 2 + length, &packet[offset..])))
    }
}

fn encode_host(host: &str, output: &mut Vec<u8>) -> io::Result<()> {
    match host.parse::<IpAddr>() {
        Ok(address) => encode_ip(address, output),
        Err(_) => {
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or_else(|| invalid("invalid VLESS domain"))?;
            output.extend_from_slice(&[2, length]);
            output.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

fn decode_xudp_address(packet: &[u8]) -> io::Result<SocketAddr> {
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

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
