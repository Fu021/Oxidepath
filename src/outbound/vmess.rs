mod mekya;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, ProxyIo, Target, check_dialer_cycle, dial_endpoint_with, dial_server,
        dial_via_proxy, mkcp,
        opening::Opening,
        reach_server,
        statistics::make_id,
        tlsmirror,
        vless::{PACKET_ADDR_HOST, decode_packet_address, encode_packet_address, parse_uuid},
        vmess::{self, Cipher, Command},
        xudp,
    },
};

use super::{
    Dialing, V2rayTransport, grpc, reality, shadowtls,
    tls::{self, Stream},
    v2ray_h2, v2ray_http, websocket,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct VmessOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    uuid: String,
    #[serde(rename = "alterId")]
    alter_id: Option<i64>,
    cipher: String,
    network: String,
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
    tlsmirror_opts: tlsmirror::Options,
    mkcp_opts: mkcp::Config,
    mekya_opts: crate::tunnel::mekya::Options,
    ws_opts: websocket::Options,
    #[serde(deserialize_with = "grpc::options")]
    grpc_opts: grpc::Options,
    http_opts: v2ray_http::Options,
    h2_opts: v2ray_h2::Options,
    udp: bool,
    xudp: bool,
    packet_addr: bool,
    packet_encoding: String,
    global_padding: bool,
    authenticated_length: bool,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

enum Transport {
    Tcp,
    Websocket(Arc<websocket::Client>),
    Grpc(grpc::Client),
    Http(v2ray_http::Client),
    H2(v2ray_h2::Client),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketEncoding {
    Fixed,
    PacketAddr,
    Xudp,
}

pub(crate) struct Vmess {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    client: vmess::Client,
    tls: Option<tls::TransportClient>,
    mirror: Option<Arc<tlsmirror::Options>>,
    mkcp: Option<Arc<mkcp::Config>>,
    mekya: Option<Arc<mekya::Client>>,
    transport: Transport,
    encoding: PacketEncoding,
}

pub(crate) type VmessStream = vmess::Stream<Either<V2rayTransport, BoxedProxyStream>>;

pub(crate) struct VmessAssociation {
    stream: VmessStream,
    encoding: PacketEncoding,
    destination: SocketAddr,
    first: bool,
    received: Vec<u8>,
}

impl Vmess {
    pub fn new(options: VmessOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let cipher = match options.cipher.to_ascii_lowercase().as_str() {
            "auto"
                if cfg!(any(
                    target_arch = "aarch64",
                    target_arch = "x86_64",
                    target_arch = "s390x"
                )) =>
            {
                Cipher::AesGcm
            }
            "aes-128-cfb" => Cipher::AesCfb,
            "aes-128-gcm" => Cipher::AesGcm,
            "auto" | "chacha20-poly1305" => Cipher::ChaCha20,
            "none" | "zero" => Cipher::None,
            _ => return Err(invalid("unsupported VMess cipher")),
        };
        let alter_id = options
            .alter_id
            .ok_or_else(|| invalid("VMess outbounds require alterId"))?;
        let transport = match options.network.as_str() {
            "ws" => Transport::Websocket(Arc::new(websocket::Client::new(
                &options.server,
                options.tls,
                false,
                options.ws_opts,
            )?)),
            "grpc" => Transport::Grpc(grpc::Client::new(
                &options.server,
                super::scalar::dial_port(options.port),
                &options.servername,
                options.grpc_opts,
            )?),
            "http" => Transport::Http(v2ray_http::Client::new(&options.server, options.http_opts)?),
            "h2" => Transport::H2(v2ray_h2::Client::new(options.h2_opts)?),
            _ => Transport::Tcp,
        };
        let mekya = (options.network == "mekya")
            .then(|| {
                mekya::Client::new(
                    &options.server,
                    super::scalar::dial_port(options.port),
                    options.mekya_opts,
                )
            })
            .transpose()?
            .map(Arc::new);
        let (host_override, alpn) = match &transport {
            Transport::Websocket(client) => (client.host_override(), Some(["http/1.1".into()])),
            Transport::Grpc(_) | Transport::H2(_) => (None, Some(["h2".into()])),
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
        let mekya_alpn = ["h2".to_string(), "http/1.1".to_string()];
        let alpn_slice = if mekya.is_some() && alpn_slice.is_none_or(<[String]>::is_empty) {
            Some(mekya_alpn.as_slice())
        } else {
            alpn_slice
        };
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
        let mkcp =
            matches!(options.network.as_str(), "mkcp" | "kcp").then(|| Arc::new(options.mkcp_opts));
        if mkcp.is_some() && security.is_some() {
            return Err(invalid("VMess mKCP cannot use a TCP-only security mode"));
        }
        let mirror = options
            .tlsmirror_opts
            .enabled()
            .then(|| Arc::new(options.tlsmirror_opts));
        if mirror.is_some() && (!options.tls || reality.is_some() || security.is_some()) {
            return Err(invalid(
                "TLSMirror requires TLS and an exclusive security mode",
            ));
        }
        let tls = options
            .tls
            .then(|| {
                tls::TransportClient::new(
                    server_name,
                    directory,
                    tls_options,
                    &options.client_fingerprint,
                    matches!(transport, Transport::Websocket(_)),
                    ech,
                    reality,
                    security,
                )
            })
            .transpose()?;
        let encoding = if options.xudp || options.packet_encoding == "xudp" {
            PacketEncoding::Xudp
        } else if options.packet_addr
            || matches!(options.packet_encoding.as_str(), "packetaddr" | "packet")
        {
            PacketEncoding::PacketAddr
        } else {
            PacketEncoding::Fixed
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
            dialing: options.dialing,
            client: vmess::Client::new(
                parse_uuid(&options.uuid),
                cipher,
                alter_id > 0,
                options.global_padding,
                options.authenticated_length,
            )?,
            tls,
            mirror,
            mkcp,
            mekya,
            transport,
            encoding,
        })
    }

    pub(crate) fn sends_early_data(&self) -> bool {
        matches!(&self.transport, Transport::Websocket(client) if client.sends_early_data())
    }

    pub(super) fn fixed_udp_target(&self) -> bool {
        self.encoding == PacketEncoding::Fixed
    }

    pub fn xudp(&self) -> bool {
        self.encoding == PacketEncoding::Xudp
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VmessStream, IpAddr)> {
        self.open(Command::Connect(target), config, resolver).await
    }

    pub async fn associate(
        &self,
        destination: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<VmessAssociation> {
        let target = match self.encoding {
            PacketEncoding::Fixed => Target {
                host: destination.ip().to_string(),
                port: destination.port(),
            },
            PacketEncoding::PacketAddr => Target {
                host: PACKET_ADDR_HOST.into(),
                port: 443,
            },
            PacketEncoding::Xudp => {
                let (stream, _) = self.open(Command::Multiplex, config, resolver).await?;
                return Ok(self.association(stream, destination));
            }
        };
        let (stream, _) = self
            .open(Command::Datagram(&target), config, resolver)
            .await?;
        Ok(self.association(stream, destination))
    }

    fn association(&self, stream: VmessStream, destination: SocketAddr) -> VmessAssociation {
        VmessAssociation {
            stream,
            encoding: self.encoding,
            destination,
            first: true,
            received: Vec::new(),
        }
    }

    async fn open(
        &self,
        command: Command<'_>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VmessStream, IpAddr)> {
        reach_server(&self.server, self.establish(command, config, resolver)).await
    }

    async fn establish(
        &self,
        command: Command<'_>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VmessStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let handshake = self.client.handshake(command)?;
        if let Some(client) = &self.mekya {
            let (mut stream, remote) =
                Box::pin(client.connect(|| self.dial_http(config, resolver))).await?;
            stream.write_all(&handshake.request).await?;
            stream.flush().await?;
            return Ok((handshake.bind(Either::Right(Box::new(stream))), remote));
        }
        if let Some(mirror) = &self.mirror {
            return Box::pin(self.open_mirror(mirror, handshake, config, resolver)).await;
        }
        let dns = resolver.map(Arc::as_ref);
        if self.mkcp.is_some() {
            let (socket, remote) = Box::pin(self.dial_datagram(config, resolver)).await?;
            let stream = self
                .open_transport(socket, &handshake.request, config, dns)
                .await?;
            return Ok((handshake.bind(Either::Right(Box::new(stream))), remote));
        }
        let dial = || dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver);
        if let Transport::Grpc(client) = &self.transport {
            let (mut stream, remote) = if self.dialer_proxy.is_empty() {
                client
                    .connect(
                        &self.server,
                        self.tls.as_ref(),
                        config,
                        dns,
                        Some(&self.dialing),
                    )
                    .await?
            } else {
                client
                    .connect_with(|| async {
                        let (socket, remote) = reach_server(&self.server, dial()).await?;
                        Ok((
                            grpc::secure_stream(socket, self.tls.as_ref(), config, dns).await?,
                            remote,
                        ))
                    })
                    .await?
            };
            stream.write_all(&handshake.request).await?;
            stream.flush().await?;
            let stream = Either::Right(Either::Right(Either::Left(Box::new(stream))));
            return Ok((handshake.bind(Either::Left(stream)), remote));
        }
        if self.dialer_proxy.is_empty() {
            let (socket, remote) =
                dial_endpoint_with(&self.server, config, dns, Some(&self.dialing)).await?;
            let stream = self
                .open_transport(socket, &handshake.request, config, dns)
                .await?;
            let stream = if self.sends_early_data() {
                let stream = Opening::new(stream, handshake.request.clone());
                Either::Right(Box::new(stream) as BoxedProxyStream)
            } else {
                Either::Left(stream)
            };
            Ok((handshake.bind(stream), remote))
        } else {
            let (socket, remote) = dial().await?;
            let stream = self
                .open_transport(socket, &handshake.request, config, dns)
                .await?;
            let stream: BoxedProxyStream = if self.sends_early_data() {
                Box::new(Opening::new(stream, handshake.request.clone()))
            } else {
                Box::new(stream)
            };
            Ok((handshake.bind(Either::Right(stream)), remote))
        }
    }

    async fn dial_http(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, bool, IpAddr)> {
        let dns = resolver.map(Arc::as_ref);
        let (socket, remote): (BoxedProxyStream, IpAddr) = if self.dialer_proxy.is_empty() {
            let (socket, remote) =
                dial_endpoint_with(&self.server, config, dns, Some(&self.dialing)).await?;
            (Box::new(socket), remote)
        } else {
            dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver).await?
        };
        let Some(tls) = &self.tls else {
            return Ok((socket, true, remote));
        };
        if let Some(mirror) = &self.mirror {
            let (stream, randoms) = self.mirror_stream(socket, mirror, config, dns).await?;
            if mirror.verification(randoms).await?.is_some() {
                return Err(io::ErrorKind::Unsupported.into());
            }
            return Ok((Box::new(stream), true, remote));
        }
        let stream = tls.connect(socket, config, dns).await?;
        let h2 = match &stream {
            Either::Right(layer) => match layer.as_ref() {
                Either::Left(Either::Left(ech)) => ech.get_ref().1.alpn_protocol() == Some(b"h2"),
                Either::Left(Either::Right(standard))
                    if matches!(tls, tls::TransportClient::Standard(_)) =>
                {
                    standard.get_ref().1.alpn_protocol() == Some(b"h2")
                }
                Either::Right(Either::Right(Either::Left(jls))) => {
                    jls.get_ref().1.alpn_protocol() == Some(b"h2")
                }
                _ => true,
            },
            Either::Left(_) => true,
        };
        Ok((Box::new(stream), h2, remote))
    }

    async fn dial_datagram(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let cfg = self.mkcp.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let mut addresses = config
            .lookup_proxy(
                &self.server.host,
                self.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        self.dialing.order_addresses(&mut addresses);
        let address = addresses
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let association = if self.dialer_proxy.is_empty() {
            super::socks5::direct_datagrams(address, &self.dialing).await?
        } else {
            Box::pin(super::socks5::chained_datagrams(
                config,
                resolver,
                address,
                &self.dialer_proxy,
                None,
            ))
            .await?
        };
        Ok((
            Box::new(mkcp::client(association, Arc::clone(cfg))?),
            address.ip(),
        ))
    }

    async fn mirror_stream(
        &self,
        socket: BoxedProxyStream,
        mirror: &Arc<tlsmirror::Options>,
        config: &Config,
        dns: Option<&Resolver>,
    ) -> io::Result<(
        tokio::io::DuplexStream,
        tokio::sync::oneshot::Receiver<[u8; 64]>,
    )> {
        let client = tlsmirror::client(socket, mirror)?;
        let tls = self
            .tls
            .as_ref()
            .ok_or_else(|| invalid("missing TLSMirror client"))?;
        let session = tls.connect_stream(client.carrier, config, dns).await?;
        let alpn = match &session {
            Either::Left(tls) => tls.get_ref().1.alpn_protocol(),
            Either::Right(tls) => tls.get_ref().1.alpn_protocol(),
        }
        .unwrap_or_default()
        .to_owned();
        mirror.start_traffic(session, &alpn, client.closed).await?;
        Ok((client.app, client.randoms))
    }

    async fn dial_mirror(
        &self,
        mirror: &Arc<tlsmirror::Options>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        primary: bool,
    ) -> io::Result<(
        tokio::io::DuplexStream,
        IpAddr,
        Option<tlsmirror::Verification>,
    )> {
        let dns = resolver.map(Arc::as_ref);
        let (socket, remote): (BoxedProxyStream, IpAddr) = if self.mkcp.is_some() {
            self.dial_datagram(config, resolver).await?
        } else if self.dialer_proxy.is_empty() {
            let (socket, remote) =
                dial_server(&self.server, config, dns, Some(&self.dialing)).await?;
            (Box::new(socket), remote)
        } else {
            dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver).await?
        };
        let (app, randoms) = self.mirror_stream(socket, mirror, config, dns).await?;
        let verification = if primary {
            mirror.verification(randoms).await?
        } else {
            None
        };
        Ok((app, remote, verification))
    }

    async fn confirm_mirror(
        &self,
        mirror: &Arc<tlsmirror::Options>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        verification: tlsmirror::Verification,
    ) -> io::Result<()> {
        // The primary gRPC dial owns its pool slot until it returns. Do not
        // wait on the same slot for a nested control stream.
        if matches!(self.transport, Transport::Grpc(_)) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        let handshake = self
            .client
            .handshake(Command::Connect(&verification.target))?;
        let (app, _, _) = self.dial_mirror(mirror, config, resolver, false).await?;
        let socket: BoxedProxyStream = Box::new(app);
        let transport = self
            .finish_transport(Stream::Left(socket), &handshake.request)
            .await?;
        let stream: VmessStream = handshake.bind(Either::Right(Box::new(transport)));
        verification.confirm(stream).await
    }

    async fn open_mirror(
        &self,
        mirror: &Arc<tlsmirror::Options>,
        handshake: vmess::Handshake,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(VmessStream, IpAddr)> {
        let dial = || async {
            let (app, remote, verification) =
                self.dial_mirror(mirror, config, resolver, true).await?;
            if let Some(verification) = verification {
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    Box::pin(self.confirm_mirror(mirror, config, resolver, verification)),
                )
                .await??;
            }
            Ok((app, remote))
        };
        let (stream, remote): (BoxedProxyStream, IpAddr) =
            if let Transport::Grpc(client) = &self.transport {
                let (mut stream, remote) = client.connect_with(dial).await?;
                stream.write_all(&handshake.request).await?;
                stream.flush().await?;
                (Box::new(stream), remote)
            } else {
                let (stream, remote) = dial().await?;
                let socket: BoxedProxyStream = Box::new(stream);
                let stream = self
                    .finish_transport(Stream::Left(socket), &handshake.request)
                    .await?;
                (Box::new(stream), remote)
            };
        Ok((handshake.bind(Either::Right(stream)), remote))
    }

    async fn open_transport<Io: ProxyIo + 'static>(
        &self,
        socket: Io,
        request: &[u8],
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<V2rayTransport<Io>> {
        let stream = match &self.tls {
            Some(tls) => tls.connect(socket, config, resolver).await?,
            None => Stream::Left(socket),
        };
        self.finish_transport(stream, request).await
    }

    async fn finish_transport<Io: ProxyIo + 'static>(
        &self,
        mut stream: Stream<Io>,
        request: &[u8],
    ) -> io::Result<V2rayTransport<Io>> {
        Ok(match &self.transport {
            Transport::Tcp => {
                stream.write_all(request).await?;
                stream.flush().await?;
                Either::Left(stream)
            }
            // 启用早期数据时，请求头与首段数据一起编入升级请求，由调用方挂起。
            Transport::Websocket(client) if client.sends_early_data() => {
                Either::Right(Either::Left(Box::new(client.open(stream).await?)))
            }
            Transport::Websocket(client) => Either::Right(Either::Left(Box::new(
                websocket::Opened::Ready(client.connect(stream, request).await?),
            ))),
            Transport::Grpc(_) => unreachable!(),
            Transport::Http(client) => {
                let mut http = client.connect(stream);
                http.write_all(request).await?;
                http.flush().await?;
                Either::Right(Either::Right(Either::Right(Either::Left(Box::new(http)))))
            }
            Transport::H2(client) => {
                let mut h2 = client.connect(stream).await?;
                h2.write_all(request).await?;
                Either::Right(Either::Right(Either::Right(Either::Right(Box::new(h2)))))
            }
        })
    }
}

impl VmessAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self.encoding {
            PacketEncoding::Fixed => self.stream.send_packet(payload).await,
            PacketEncoding::PacketAddr => {
                let mut datagram = Vec::with_capacity(payload.len() + 19);
                encode_packet_address(address, &mut datagram);
                datagram.extend_from_slice(payload);
                self.stream.send_packet(&datagram).await
            }
            PacketEncoding::Xudp => {
                let mut frame = Vec::with_capacity(payload.len() + 28);
                xudp::encode(address, payload, self.first, None, &mut frame)?;
                self.stream.write_all(&frame).await?;
                self.stream.flush().await?;
                self.first = false;
                Ok(())
            }
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self.encoding {
            PacketEncoding::Fixed => Ok((
                self.destination,
                self.stream.receive_packet().await?.to_vec(),
            )),
            PacketEncoding::PacketAddr => {
                let datagram = self.stream.receive_packet().await?;
                let (address, offset) = decode_packet_address(&datagram)?;
                Ok((address, datagram[offset..].to_vec()))
            }
            PacketEncoding::Xudp => loop {
                if let Some((address, consumed, payload)) =
                    xudp::decode(&self.received, self.destination)?
                {
                    let payload = payload.to_vec();
                    self.received.drain(..consumed);
                    if !payload.is_empty() {
                        return Ok((address, payload));
                    }
                } else if self.stream.read_buf(&mut self.received).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            },
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
