use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::rustls::ProtocolVersion;
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, ProxyIo, Target, check_dialer_cycle, dial_endpoint_with, dial_via_proxy,
        go_stage, reach_server,
        statistics::make_id,
        vision,
        vless::{
            PACKET_ADDR_HOST, ResponseHeader, decode_packet_address, encode_packet_address,
            encode_target, parse_uuid,
        },
        vless_encryption, xudp,
    },
};

use super::{
    Dialing, V2rayTransport, grpc, reality, shadowtls,
    tls::{self, Stream},
    v2ray_h2, v2ray_http, websocket, xhttp,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct VlessOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    uuid: String,
    flow: String,
    tls: bool,
    servername: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    client_fingerprint: String,
    certificate: String,
    private_key: String,
    alpn: Option<Vec<String>>,
    ech_opts: tls::EchOptions,
    reality_opts: reality::Options,
    shadow_tls_opts: shadowtls::ConfigOptions,
    jls_opts: Option<super::jls::Credentials>,
    restls_opts: super::restls::Settings,
    network: String,
    ws_opts: websocket::Options,
    #[serde(deserialize_with = "grpc::options")]
    grpc_opts: grpc::Options,
    http_opts: v2ray_http::Options,
    h2_opts: v2ray_h2::Options,
    xhttp_opts: Option<Box<xhttp::Options>>,
    encryption: String,
    udp: bool,
    packet_addr: bool,
    xudp: bool,
    packet_encoding: String,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

enum Transport {
    Tcp,
    WebSocket(websocket::Client),
    Grpc(grpc::Client),
    Http(v2ray_http::Client),
    H2(v2ray_h2::Client),
    Xhttp(xhttp::Client),
}

pub(crate) struct Vless {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub xudp: bool,
    pub dialer_proxy: String,
    pub dialing: Arc<Dialing>,
    uuid: [u8; 16],
    vision: bool,
    encryption: Option<Arc<vless_encryption::ClientInstance>>,
    tls: Option<Arc<tls::TransportClient>>,
    transport: Transport,
}

pub(crate) type VlessStream = Either<UnpaddedStream, VisionTransport>;

type VisionTransport = Either<Box<vision::Stream>, Box<vision::Stream<BoxedProxyStream>>>;

type XhttpTransport = Box<Either<xhttp::Stream, xhttp::h3::Stream>>;
type UnpaddedTransport = Either<V2rayTransport, Either<XhttpTransport, BoxedProxyStream>>;

pub(crate) struct UnpaddedStream {
    stream: UnpaddedTransport,
    response: ResponseHeader,
}

pub(crate) struct VlessAssociation {
    stream: VlessStream,
    xudp: bool,
    first: bool,
    global_id: [u8; 8],
    destination: SocketAddr,
    received: Vec<u8>,
}

impl Vless {
    pub fn new(options: VlessOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let vision = match options.flow.as_bytes().get(..vision::FLOW.len()) {
            Some(prefix) if prefix == vision::FLOW => true,
            Some(_) => return Err(invalid("invalid VLESS flow")),
            None => false,
        };
        let encryption = vless_encryption::ClientInstance::parse(&options.encryption)?;
        let xhttp_host = if options.servername.is_empty() {
            &options.server
        } else {
            &options.servername
        };
        let download = if options.network == "xhttp" {
            options
                .xhttp_opts
                .as_ref()
                .and_then(|options| options.download_settings.as_ref())
                .map(|settings| options.xhttp_download(settings, directory))
                .transpose()?
        } else {
            None
        };
        let h3 = if options.network == "xhttp" && xhttp::protocol(options.alpn.as_deref()) == "h3" {
            Some(options.xhttp_http3(directory)?)
        } else {
            None
        };
        let transport = match options.network.as_str() {
            "ws" => Transport::WebSocket(websocket::Client::new(
                &options.server,
                options.tls,
                true,
                options.ws_opts,
            )?),
            "grpc" => Transport::Grpc(grpc::Client::new(
                &options.server,
                super::scalar::dial_port(options.port),
                &options.servername,
                options.grpc_opts,
            )?),
            "http" => Transport::Http(v2ray_http::Client::new(&options.server, options.http_opts)?),
            "h2" => Transport::H2(v2ray_h2::Client::new(options.h2_opts)?),
            "xhttp" => Transport::Xhttp(xhttp::Client::new(
                *options.xhttp_opts.unwrap_or_default(),
                xhttp_host,
                options.alpn.as_deref(),
                options.reality_opts.enabled(),
                download,
                h3,
            )?),
            _ => Transport::Tcp,
        };
        let (host_override, alpn) = match &transport {
            Transport::WebSocket(client) => (client.host_override(), Some(["http/1.1".into()])),
            Transport::Grpc(_) | Transport::H2(_) => (None, Some(["h2".into()])),
            Transport::Xhttp(client) => (None, Some([client.alpn().into()])),
            Transport::Tcp | Transport::Http(_) => (None, None),
        };
        let server_name = if options.servername.is_empty() {
            host_override.unwrap_or(&options.server)
        } else {
            &options.servername
        };
        let ech = options.ech_opts.parse(server_name)?;
        let reality = options.reality_opts.client(
            server_name,
            &options.client_fingerprint,
            options.tls,
            &options.network,
        )?;
        let alpn_slice = alpn
            .as_ref()
            .map(|values| values.as_slice())
            .or(options.alpn.as_deref());
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: alpn_slice,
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
            options.tls,
        )?;
        let tls = options
            .tls
            .then(|| {
                tls::TransportClient::new(
                    server_name,
                    directory,
                    tls_options,
                    &options.client_fingerprint,
                    matches!(transport, Transport::WebSocket(_)),
                    ech,
                    reality,
                    security,
                )
            })
            .transpose()?
            .map(Arc::new);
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
                port: super::scalar::dial_port(options.port),
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: Arc::new(options.dialing),
            xudp,
            uuid: parse_uuid(&options.uuid),
            vision,
            encryption,
            tls,
            transport,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VlessStream, IpAddr)> {
        self.open(1, Some(target), config, resolver).await
    }

    pub async fn associate(
        &self,
        destination: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<VlessAssociation> {
        let magic = Target {
            host: PACKET_ADDR_HOST.into(),
            port: 443,
        };
        let (command, target) = if self.xudp {
            (3, None)
        } else {
            (2, Some(&magic))
        };
        let (stream, _) = self.open(command, target, config, resolver).await?;
        Ok(VlessAssociation {
            stream,
            xudp: self.xudp,
            first: true,
            global_id: xudp::global_id(),
            destination,
            received: Vec::new(),
        })
    }

    async fn open_xhttp(
        &self,
        command: u8,
        target: Option<&Target>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VlessStream, IpAddr)> {
        if self.vision && self.encryption.is_none() {
            return Err(invalid("VLESS Vision requires TLS over TCP"));
        }
        let Transport::Xhttp(client) = &self.transport else {
            return Err(invalid("missing XHTTP client"));
        };
        let proxy = if self.dialer_proxy.is_empty() {
            None
        } else {
            check_dialer_cycle(&self.id)?;
            Some((self.id.as_str(), self.dialer_proxy.as_str()))
        };
        let dialer = xhttp::Dialer::new(config, resolver, proxy, &self.dialing);
        let (mut stream, remote) = if client.is_pooled() {
            let (stream, remote) = client
                .connect_pooled(&self.server, self.tls.as_ref(), &dialer)
                .await?;
            (Either::Right(stream), remote)
        } else if client.is_http3() {
            client.connect_http3(&dialer).await?
        } else {
            let (socket, remote) = dialer.stream(&self.server, self.tls.as_deref()).await?;
            let upload = if client.requires_upload_socket() {
                Some(dialer.stream(&self.server, self.tls.as_deref()).await?.0)
            } else {
                None
            };
            (client.connect(socket, upload, &dialer).await?, remote)
        };
        let header = self.header(command, target)?;
        if let Some(enc) = &self.encryption {
            let encrypted = self.finish_encrypted(enc, Box::new(stream), header).await?;
            return Ok((encrypted, remote));
        }
        stream.write_all(&header).await?;
        Ok((
            Either::Left(UnpaddedStream {
                stream: Either::Right(Either::Left(Box::new(stream))),
                response: ResponseHeader::default(),
            }),
            remote,
        ))
    }

    fn header(&self, command: u8, target: Option<&Target>) -> io::Result<Vec<u8>> {
        let mut header = Vec::with_capacity(64);
        header.push(0);
        header.extend_from_slice(&self.uuid);
        if self.vision {
            let flow_length = vision::FLOW.len() as u8;
            header.extend_from_slice(&[flow_length + 2, 0x0a, flow_length]);
            header.extend_from_slice(vision::FLOW);
        } else {
            header.push(0);
        }
        header.push(command);
        if let Some(target) = target {
            encode_target(target, &mut header)?;
        }
        Ok(header)
    }

    async fn open(
        &self,
        command: u8,
        target: Option<&Target>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VlessStream, IpAddr)> {
        let connect = self.establish(command, target, config, resolver);
        if matches!(self.transport, Transport::Grpc(_)) {
            // mihomo 的 gRPC 节点先返回连接，握手失败在首次读写时才出现，不带服务器地址。
            return connect.await;
        }
        if matches!(self.transport, Transport::Xhttp(_)) {
            // 期限到时 mihomo 的 XHTTP 客户端报告请求被取消。
            let connect = async {
                go_stage(connect).await.map_err(|error| {
                    if error.kind() == io::ErrorKind::TimedOut
                        && error.to_string() == "context deadline exceeded"
                    {
                        io::Error::new(error.kind(), "context canceled")
                    } else {
                        error
                    }
                })
            };
            return reach_server(&self.server, connect).await;
        }
        reach_server(&self.server, connect).await
    }

    async fn establish(
        &self,
        command: u8,
        target: Option<&Target>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VlessStream, IpAddr)> {
        if matches!(self.transport, Transport::Xhttp(_)) {
            return self.open_xhttp(command, target, config, resolver).await;
        }
        if !self.dialer_proxy.is_empty() {
            return self.open_chained(command, target, config, resolver).await;
        }
        let resolver = resolver.map(Arc::as_ref);
        let header = self.header(command, target)?;
        if let Transport::Grpc(client) = &self.transport {
            if self.vision && self.encryption.is_none() {
                return Err(invalid("VLESS Vision requires TLS over TCP"));
            }
            let (mut stream, remote) = client
                .connect(
                    &self.server,
                    self.tls.as_deref(),
                    config,
                    resolver,
                    Some(&self.dialing),
                )
                .await?;
            if let Some(enc) = &self.encryption {
                let encrypted = self.finish_encrypted(enc, Box::new(stream), header).await?;
                return Ok((encrypted, remote));
            }
            stream.write_all(&header).await?;
            stream.flush().await?;
            return Ok((
                Either::Left(UnpaddedStream {
                    stream: Either::Left(Either::Right(Either::Right(Either::Left(Box::new(
                        stream,
                    ))))),
                    response: ResponseHeader::default(),
                }),
                remote,
            ));
        }
        let (socket, remote) =
            dial_endpoint_with(&self.server, config, resolver, Some(&self.dialing)).await?;
        if self.vision && self.encryption.is_none() {
            let stream = self.open_vision(socket, header, config, resolver).await?;
            return Ok((Either::Right(Either::Left(Box::new(stream))), remote));
        }
        let stream = match &self.tls {
            Some(tls) => tls.connect(socket, config, resolver).await?,
            None => Stream::Left(socket),
        };
        if let Some(enc) = &self.encryption {
            let transport = self.open_transport_raw(stream).await?;
            let encrypted = self.finish_encrypted(enc, transport, header).await?;
            return Ok((encrypted, remote));
        }
        Ok((
            Either::Left(UnpaddedStream {
                stream: Either::Left(self.open_transport(stream, &header).await?),
                response: ResponseHeader::default(),
            }),
            remote,
        ))
    }

    async fn open_chained(
        &self,
        command: u8,
        target: Option<&Target>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VlessStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let header = self.header(command, target)?;
        let dns = resolver.map(Arc::as_ref);
        let dial = || dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver);
        if self.vision && self.encryption.is_none() {
            let (socket, remote) = dial().await?;
            let stream = self.open_vision(socket, header, config, dns).await?;
            return Ok((Either::Right(Either::Right(Box::new(stream))), remote));
        }
        if let Some(enc) = &self.encryption {
            let (transport, remote): (BoxedProxyStream, IpAddr) = if let Transport::Grpc(client) =
                &self.transport
            {
                let (stream, remote) = client
                    .connect_with(|| async {
                        let (socket, remote) = reach_server(&self.server, dial()).await?;
                        Ok((
                            grpc::secure_stream(socket, self.tls.as_deref(), config, dns).await?,
                            remote,
                        ))
                    })
                    .await?;
                (Box::new(stream), remote)
            } else {
                let (socket, remote) = dial().await?;
                let stream = match &self.tls {
                    Some(tls) => tls.connect(socket, config, dns).await?,
                    None => Stream::Left(socket),
                };
                (self.open_transport_raw(stream).await?, remote)
            };
            let encrypted = self.finish_encrypted(enc, transport, header).await?;
            return Ok((encrypted, remote));
        }
        let (stream, remote): (BoxedProxyStream, IpAddr) =
            if let Transport::Grpc(client) = &self.transport {
                let (mut stream, remote) = client
                    .connect_with(|| async {
                        let (socket, remote) = reach_server(&self.server, dial()).await?;
                        Ok((
                            grpc::secure_stream(socket, self.tls.as_deref(), config, dns).await?,
                            remote,
                        ))
                    })
                    .await?;
                stream.write_all(&header).await?;
                stream.flush().await?;
                (Box::new(stream), remote)
            } else {
                let (socket, remote) = dial().await?;
                let stream = match &self.tls {
                    Some(tls) => tls.connect(socket, config, dns).await?,
                    None => Stream::Left(socket),
                };
                (
                    Box::new(self.open_transport(stream, &header).await?),
                    remote,
                )
            };
        Ok((
            Either::Left(UnpaddedStream {
                stream: Either::Right(Either::Right(stream)),
                response: ResponseHeader::default(),
            }),
            remote,
        ))
    }

    async fn finish_encrypted(
        &self,
        enc: &Arc<vless_encryption::ClientInstance>,
        stream: BoxedProxyStream,
        mut header: Vec<u8>,
    ) -> io::Result<VlessStream> {
        let mut encrypted = enc.handshake(stream).await?;
        if self.vision {
            vision::append_initial(&mut header, &self.uuid);
            encrypted.write_all(&header).await?;
            encrypted.flush().await?;
            Ok(Either::Right(Either::Right(Box::new(
                vision::Stream::client_encrypted(encrypted, self.uuid),
            ))))
        } else {
            encrypted.write_all(&header).await?;
            encrypted.flush().await?;
            Ok(Either::Left(UnpaddedStream {
                stream: Either::Right(Either::Right(Box::new(encrypted))),
                response: ResponseHeader::default(),
            }))
        }
    }

    async fn open_transport_raw<Io: ProxyIo + 'static>(
        &self,
        stream: Stream<Io>,
    ) -> io::Result<BoxedProxyStream> {
        Ok(match &self.transport {
            Transport::Tcp => Box::new(stream),
            Transport::WebSocket(websocket) => Box::new(websocket.connect(stream, &[]).await?),
            Transport::Grpc(_) | Transport::Xhttp(_) => unreachable!(),
            Transport::Http(client) => Box::new(client.connect(stream, &[]).await?),
            Transport::H2(client) => Box::new(client.connect(stream).await?),
        })
    }

    async fn open_vision<Io: ProxyIo>(
        &self,
        socket: Io,
        mut header: Vec<u8>,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<vision::Stream<Io>> {
        let tls = self
            .tls
            .as_ref()
            .filter(|_| matches!(self.transport, Transport::Tcp))
            .ok_or_else(|| invalid("VLESS Vision requires TLS over TCP"))?;
        let mut stream = tls
            .connect_stream(vision::RecordStream::new(socket), config, resolver)
            .await?;
        let version = match &stream {
            Either::Left(tls) => {
                tls.get_ref().1.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            }
            Either::Right(tls) => {
                tls.get_ref().1.protocol_version() == Some(rustls_shaped::ProtocolVersion::TLSv1_3)
            }
        };
        if !version {
            return Err(invalid("VLESS Vision requires an outer TLS 1.3 connection"));
        }
        vision::append_initial(&mut header, &self.uuid);
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(vision::Stream::new(stream, self.uuid))
    }

    async fn open_transport<Io: ProxyIo + 'static>(
        &self,
        mut stream: Stream<Io>,
        header: &[u8],
    ) -> io::Result<V2rayTransport<Io>> {
        Ok(match &self.transport {
            Transport::Tcp => {
                stream.write_all(header).await?;
                stream.flush().await?;
                Either::Left(stream)
            }
            Transport::WebSocket(websocket) => Either::Right(Either::Left(Box::new(
                websocket.connect(stream, header).await?,
            ))),
            Transport::Grpc(_) | Transport::Xhttp(_) => unreachable!(),
            Transport::Http(client) => Either::Right(Either::Right(Either::Right(Either::Left(
                Box::new(client.connect(stream, header).await?),
            )))),
            Transport::H2(client) => {
                let mut h2 = client.connect(stream).await?;
                h2.write_all(header).await?;
                Either::Right(Either::Right(Either::Right(Either::Right(Box::new(h2)))))
            }
        })
    }
}

impl VlessOptions {
    fn xhttp_http3(&self, directory: &Path) -> io::Result<xhttp::h3::H3Endpoint> {
        let servername = if self.servername.is_empty() {
            &self.server
        } else {
            &self.servername
        };
        xhttp::h3::H3Endpoint::new(
            Target {
                host: self.server.clone(),
                port: super::scalar::dial_port(self.port),
            },
            servername,
            self.tls && !self.reality_opts.enabled(),
            directory,
            tls::Options {
                skip_cert_verify: self.skip_cert_verify,
                name_cert_verify: &self.name_cert_verify,
                fingerprint: &self.fingerprint,
                certificate: &self.certificate,
                private_key: &self.private_key,
                alpn: Some(&["h3".into()]),
            },
            self.ech_opts.parse(servername)?,
        )
    }

    fn xhttp_download(
        &self,
        settings: &xhttp::DownloadSettings,
        directory: &Path,
    ) -> io::Result<xhttp::DownloadEndpoint> {
        let server = settings.server.as_deref().unwrap_or(&self.server);
        let port = settings.port.unwrap_or(super::scalar::dial_port(self.port));
        let servername = settings.servername.as_deref().unwrap_or(&self.servername);
        let servername = if servername.is_empty() {
            server
        } else {
            servername
        };
        let use_tls = settings.tls.unwrap_or(self.tls);
        let ech = settings
            .ech_opts
            .as_ref()
            .unwrap_or(&self.ech_opts)
            .parse(servername)?;
        let reality_options = settings.reality_opts.as_ref().unwrap_or(&self.reality_opts);
        let fingerprint = settings
            .client_fingerprint
            .as_deref()
            .unwrap_or(&self.client_fingerprint);
        let reality = reality_options.client(servername, fingerprint, use_tls, "xhttp")?;
        let protocol = xhttp::protocol(settings.alpn.as_deref().or(self.alpn.as_deref()));
        let alpn = [protocol.to_owned()];
        let tls_options = tls::Options {
            skip_cert_verify: settings.skip_cert_verify.unwrap_or(self.skip_cert_verify),
            name_cert_verify: settings
                .name_cert_verify
                .as_deref()
                .unwrap_or(&self.name_cert_verify),
            fingerprint: settings.fingerprint.as_deref().unwrap_or(&self.fingerprint),
            certificate: settings.certificate.as_deref().unwrap_or(&self.certificate),
            private_key: settings.private_key.as_deref().unwrap_or(&self.private_key),
            alpn: Some(&alpn),
        };
        let target = Target {
            host: server.into(),
            port,
        };
        let transport = if protocol == "h3" {
            xhttp::DownloadTransport::Quic(Box::new(xhttp::h3::H3Endpoint::new(
                target,
                servername,
                use_tls && !reality_options.enabled(),
                directory,
                tls_options,
                ech,
            )?))
        } else {
            let security = tls::TcpSecurity::new(
                tls::SecurityOptions {
                    shadow: settings
                        .shadow_tls_opts
                        .as_ref()
                        .unwrap_or(&self.shadow_tls_opts),
                    jls: settings.jls_opts.as_ref().or(self.jls_opts.as_ref()),
                    restls: settings.restls_opts.as_ref().unwrap_or(&self.restls_opts),
                },
                servername,
                directory,
                tls_options,
                fingerprint,
                use_tls,
            )?;
            let tls = use_tls
                .then(|| {
                    tls::TransportClient::new(
                        servername,
                        directory,
                        tls_options,
                        fingerprint,
                        false,
                        ech,
                        reality,
                        security,
                    )
                })
                .transpose()?;
            xhttp::DownloadTransport::Tcp { target, tls }
        };
        Ok(xhttp::DownloadEndpoint {
            servername: servername.into(),
            transport,
        })
    }
}

impl AsyncRead for UnpaddedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(stream.response.poll_read(&mut stream.stream, context))?;
        Pin::new(&mut stream.stream).poll_read(context, output)
    }
}

#[cfg(target_os = "linux")]
impl UnpaddedStream {
    pub(crate) fn reality_tcp(
        &mut self,
    ) -> Option<(&mut crate::tunnel::shaped_tls::Stream, &mut ResponseHeader)> {
        let Either::Left(Either::Left(Stream::Right(secured))) = &mut self.stream else {
            return None;
        };
        let Either::Left(Either::Right(reality)) = secured.as_mut() else {
            return None;
        };
        Some((reality, &mut self.response))
    }
}

impl AsyncWrite for UnpaddedStream {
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
            xudp::encode(
                address,
                payload,
                self.first,
                Some(&self.global_id),
                &mut frame,
            )?;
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
