use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use aws_lc_rs::digest::{SHA224, digest};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, ProxyIo, Target, buffer, check_dialer_cycle, dial_endpoint_with,
        dial_via_proxy, reach_server, shadowaead, statistics::make_id,
    },
};

use super::{
    Dialing, encode_socks_address, grpc, reality, shadowtls,
    tls::{self, Stream},
    websocket,
};

pub(crate) const UDP_FRAME_LIMIT: usize = 8192;
const MAX_UDP_HEADER: usize = 1 + 16 + 2 + 2 + 2;

pub(crate) fn password_key(password: &str) -> [u8; 56] {
    let mut key = [0; 56];
    let hex = b"0123456789abcdef";
    for (output, byte) in key
        .chunks_exact_mut(2)
        .zip(digest(&SHA224, password.as_bytes()).as_ref())
    {
        output[0] = hex[usize::from(byte >> 4)];
        output[1] = hex[usize::from(byte & 0x0f)];
    }
    key
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TrojanOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    password: String,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    client_fingerprint: String,
    certificate: String,
    private_key: String,
    alpn: Option<Vec<String>>,
    network: String,
    ws_opts: websocket::Options,
    #[serde(deserialize_with = "grpc::options")]
    grpc_opts: grpc::Options,
    ech_opts: tls::EchOptions,
    reality_opts: reality::Options,
    shadow_tls_opts: shadowtls::ConfigOptions,
    jls_opts: Option<super::jls::Credentials>,
    restls_opts: super::restls::Settings,
    ss_opts: shadowaead::TrojanOptions,
    udp: bool,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Trojan {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    password: [u8; 56],
    tls: tls::TransportClient,
    transport: Transport,
    ss_cipher: Option<shadowaead::Cipher>,
}

enum Transport {
    Tcp,
    Websocket(Box<websocket::Client>),
    Grpc(Box<grpc::Client>),
}

type TrojanBase<Io> = Either<
    Stream<Io>,
    Either<
        Box<websocket::Transport<Stream<Io>>>,
        Either<Box<websocket::FastOpenUpgrade<Stream<Io>>>, Box<crate::tunnel::grpc::Stream>>,
    >,
>;
pub(crate) type TrojanTransport<Io = TcpStream> = Either<
    Either<Box<websocket::Transport<Stream<Io>>>, Box<crate::tunnel::grpc::Stream>>,
    Box<buffer::Whole<shadowaead::Stream<TrojanBase<Io>>>>,
>;
type TrojanStream<Io = TcpStream> = Either<Stream<Io>, TrojanTransport<Io>>;
type AssociatedStream = Either<TrojanStream, BoxedProxyStream>;

pub(crate) struct TrojanAssociation {
    reader: ReadHalf<AssociatedStream>,
    writer: WriteHalf<AssociatedStream>,
    received: Vec<u8>,
}

impl Trojan {
    pub fn new(options: TrojanOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let server_name = if options.sni.is_empty() {
            &options.server
        } else {
            &options.sni
        };
        let transport = match options.network.as_str() {
            "ws" => Transport::Websocket(Box::new(websocket::Client::new(
                server_name,
                true,
                false,
                options.ws_opts,
            )?)),
            "grpc" => Transport::Grpc(Box::new(grpc::Client::new(
                &options.server,
                super::scalar::dial_port(options.port),
                &options.sni,
                options.grpc_opts,
            )?)),
            _ => Transport::Tcp,
        };
        let default_alpn = match transport {
            Transport::Tcp => vec!["h2".to_owned(), "http/1.1".to_owned()],
            Transport::Websocket(_) => vec!["http/1.1".to_owned()],
            Transport::Grpc(_) => vec!["h2".to_owned()],
        };
        let alpn = if matches!(transport, Transport::Grpc(_)) {
            &default_alpn
        } else {
            options.alpn.as_ref().unwrap_or(&default_alpn)
        };
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: Some(alpn),
        };
        let security = tls::TcpSecurity::new(
            tls::SecurityOptions {
                shadow: &options.shadow_tls_opts,
                jls: options.jls_opts.as_ref(),
                restls: &options.restls_opts,
            },
            server_name,
            directory,
            tls_options,
            &options.client_fingerprint,
            true,
        )?;
        let tls = tls::TransportClient::new(
            server_name,
            directory,
            tls_options,
            &options.client_fingerprint,
            matches!(transport, Transport::Websocket(_)),
            options.ech_opts.parse(server_name)?,
            options.reality_opts.client(
                server_name,
                &options.client_fingerprint,
                true,
                &options.network,
            )?,
            security,
        )?;
        let ss_cipher = options.ss_opts.cipher()?;
        Ok(Self {
            id: make_id(),
            health: Default::default(),
            name: options.name,
            server: Target {
                host: options.server,
                port: super::scalar::dial_port(options.port),
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            password: password_key(&options.password),
            tls,
            transport,
            ss_cipher,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(TrojanStream, IpAddr)> {
        self.open(1, target, config, resolver).await
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<TrojanAssociation> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let stream = if self.dialer_proxy.is_empty() {
            Either::Left(
                self.open(3, &target, config, resolver.map(Arc::as_ref))
                    .await?
                    .0,
            )
        } else {
            Either::Right(self.connect_chained(3, &target, config, resolver).await?.0)
        };
        let (reader, writer) = tokio::io::split(stream);
        Ok(TrojanAssociation {
            reader,
            writer,
            received: Vec::with_capacity(UDP_FRAME_LIMIT + MAX_UDP_HEADER),
        })
    }

    pub async fn connect_chained(
        &self,
        command: u8,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let header = self.request_header(command, target)?;
        let dial = || dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver);
        let resolver = resolver.map(Arc::as_ref);
        if let Transport::Grpc(client) = &self.transport {
            let connect = client.connect_with(|| async {
                let (socket, remote) = reach_server(&self.server, dial()).await?;
                Ok((
                    grpc::secure_stream(socket, Some(&self.tls), config, resolver).await?,
                    remote,
                ))
            });
            let (stream, remote) = reach_server(&self.server, connect).await?;
            return Ok((Box::new(self.open_grpc(stream, &header).await?), remote));
        }
        reach_server(&self.server, async {
            let (socket, remote) = dial().await?;
            let stream = self.tls.connect(socket, config, resolver).await?;
            Ok((
                Box::new(self.open_stream(stream, &header).await?) as BoxedProxyStream,
                remote,
            ))
        })
        .await
    }

    async fn open(
        &self,
        command: u8,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(TrojanStream, IpAddr)> {
        let header = self.request_header(command, target)?;
        if let Transport::Grpc(client) = &self.transport {
            let connect = client.connect(
                &self.server,
                Some(&self.tls),
                config,
                resolver,
                Some(&self.dialing),
            );
            let (stream, remote) = reach_server(&self.server, connect).await?;
            return Ok((self.open_grpc(stream, &header).await?, remote));
        }
        reach_server(&self.server, async {
            let (socket, remote) =
                dial_endpoint_with(&self.server, config, resolver, Some(&self.dialing)).await?;
            let stream = self.tls.connect(socket, config, resolver).await?;
            Ok((self.open_stream(stream, &header).await?, remote))
        })
        .await
    }

    fn request_header(&self, command: u8, target: &Target) -> io::Result<Vec<u8>> {
        let mut header = Vec::with_capacity(96);
        header.extend_from_slice(&self.password);
        header.extend_from_slice(b"\r\n");
        header.push(command);
        encode_socks_address(target, &mut header)?;
        header.extend_from_slice(b"\r\n");
        Ok(header)
    }

    async fn open_grpc(
        &self,
        mut stream: crate::tunnel::grpc::Stream,
        header: &[u8],
    ) -> io::Result<TrojanStream> {
        if let Some(cipher) = &self.ss_cipher {
            let mut wrapped = buffer::Whole(cipher.stream(Either::Right(Either::Right(
                Either::Right(Box::new(stream)),
            ))));
            wrapped.write_all(header).await?;
            wrapped.flush().await?;
            return Ok(Either::Right(Either::Right(Box::new(wrapped))));
        }
        stream.write_all(header).await?;
        stream.flush().await?;
        Ok(Either::Right(Either::Left(Either::Right(Box::new(stream)))))
    }

    async fn open_stream<Io: ProxyIo + 'static>(
        &self,
        stream: Stream<Io>,
        header: &[u8],
    ) -> io::Result<TrojanStream<Io>> {
        if let Some(cipher) = &self.ss_cipher {
            let base = match &self.transport {
                Transport::Tcp => Either::Left(stream),
                Transport::Websocket(client) if client.is_fast_open() => {
                    Either::Right(Either::Right(Either::Left(Box::new(
                        client.connect_fast_open(stream).await?,
                    ))))
                }
                Transport::Websocket(client) => {
                    Either::Right(Either::Left(Box::new(client.connect(stream, &[]).await?)))
                }
                Transport::Grpc(_) => unreachable!(),
            };
            let mut wrapped = buffer::Whole(cipher.stream(base));
            wrapped.write_all(header).await?;
            wrapped.flush().await?;
            return Ok(Either::Right(Either::Right(Box::new(wrapped))));
        }
        Ok(match &self.transport {
            Transport::Tcp => {
                let mut stream = stream;
                stream.write_all(header).await?;
                stream.flush().await?;
                Either::Left(stream)
            }
            Transport::Websocket(client) => Either::Right(Either::Left(Either::Left(Box::new(
                client.connect(stream, header).await?,
            )))),
            Transport::Grpc(_) => unreachable!(),
        })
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
            encode_socks_address(&target, &mut frame)?;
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
