use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use serde::Deserialize;
use shadowsocks::crypto::CipherKind;
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, dial_server, dial_via_proxy, kcptun,
        shadowaead::{self, Cipher},
        snell::obfs,
        statistics::make_id,
        uot,
    },
};

use super::{
    Dialing, datagram::DatagramTransport, encode_socks_address, group::invalid, shadowsocks2022,
    shadowtls, tls, v2ray_plugin,
};

const MAX_DATAGRAM: usize = 65507;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ShadowsocksOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    password: String,
    cipher: String,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    udp_over_tcp: bool,
    #[serde(default)]
    udp_over_tcp_version: i64,
    #[serde(default)]
    plugin: String,
    #[serde(default)]
    plugin_opts: serde_json::Value,
    #[serde(default)]
    client_fingerprint: String,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ObfsPluginOptions {
    mode: String,
    host: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ShadowTlsPluginOptions {
    version: Option<i32>,
    password: String,
    host: String,
    alpn: Option<Vec<String>>,
    fingerprint: String,
    certificate: String,
    private_key: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
}

enum Plugin {
    None,
    Obfs(obfs::Mode),
    KcpTun(Box<kcptun::Client>),
    Jls(super::jls::Client),
    ResTls(crate::tunnel::restls::Client),
    ShadowTls(Box<shadowtls::Client>),
    V2ray(Box<v2ray_plugin::Client>),
    Gost(Box<v2ray_plugin::GostPlugin>),
}

impl Plugin {
    fn parse(options: &ShadowsocksOptions, directory: &Path) -> io::Result<Self> {
        let raw = if options.plugin_opts.is_null() {
            serde_json::json!({})
        } else {
            options.plugin_opts.clone()
        };
        match options.plugin.as_str() {
            "" => Ok(Self::None),
            "obfs" => {
                let parsed: ObfsPluginOptions = serde_json::from_value(raw).map_err(|error| {
                    invalid(format!("invalid Shadowsocks obfs options: {error}"))
                })?;
                Ok(Self::Obfs(obfs::Mode::from_shadowsocks(
                    &parsed.mode,
                    parsed.host,
                    super::scalar::dial_port(options.port),
                )?))
            }
            "restls" => Ok(Self::ResTls(super::restls::plugin(
                raw,
                &options.client_fingerprint,
            )?)),
            "kcptun" => Ok(Self::KcpTun(Box::new(kcptun::Client::new(
                serde_json::from_value(raw).map_err(invalid)?,
            )?))),
            "jls" => Ok(Self::Jls(super::jls::Client::parse(
                raw,
                &options.client_fingerprint,
            )?)),
            "shadow-tls" => {
                let parsed: ShadowTlsPluginOptions =
                    serde_json::from_value(raw).map_err(|error| {
                        invalid(format!("invalid Shadowsocks shadow-tls options: {error}"))
                    })?;
                if parsed.host.is_empty() {
                    return Err(invalid("Shadowsocks shadow-tls plugin requires host"));
                }
                let client = shadowtls::Client::new(
                    shadowtls::Options {
                        version: parsed.version.unwrap_or(2),
                        password: &parsed.password,
                        server: &parsed.host,
                        client_fingerprint: &options.client_fingerprint,
                        tls: tls::Options {
                            skip_cert_verify: parsed.skip_cert_verify,
                            name_cert_verify: &parsed.name_cert_verify,
                            fingerprint: &parsed.fingerprint,
                            certificate: &parsed.certificate,
                            private_key: &parsed.private_key,
                            alpn: parsed.alpn.as_deref(),
                        },
                    },
                    directory,
                )?;
                Ok(Self::ShadowTls(Box::new(client)))
            }
            "gost-plugin" => Ok(Self::Gost(Box::new(v2ray_plugin::GostPlugin::new(
                serde_json::from_value(raw).map_err(invalid)?,
                directory,
            )?))),
            "v2ray-plugin" => {
                let parsed: v2ray_plugin::Options =
                    serde_json::from_value(raw).map_err(|error| {
                        invalid(format!("invalid Shadowsocks v2ray-plugin options: {error}"))
                    })?;
                Ok(Self::V2ray(Box::new(v2ray_plugin::Client::new(
                    parsed, directory,
                )?)))
            }
            plugin => Err(invalid(format!(
                "unsupported Shadowsocks plugin {plugin:?}"
            ))),
        }
    }

    async fn wrap(
        &self,
        socket: TcpStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<TransportStream> {
        let wrapped = match self {
            Self::None => return Ok(Either::Left(socket)),
            Self::KcpTun(_) => return Err(invalid("KcpTun requires UDP transport")),
            Self::Obfs(mode) => Either::Left(obfs::Socket::new(socket, mode.clone())),
            Self::ResTls(client) => {
                return Ok(Either::Right(Box::new(Either::Right(Box::new(
                    client.connect(socket).await?,
                )))));
            }
            Self::Jls(client) => {
                return Ok(Either::Right(Box::new(Either::Right(
                    client.connect(socket).await?,
                ))));
            }
            Self::ShadowTls(client) => Either::Right(Either::Left(client.connect(socket).await?)),
            Self::Gost(client) => {
                let stream = client.connect(Box::new(socket), config, resolver).await?;
                return Ok(Either::Right(Box::new(Either::Right(stream))));
            }
            Self::V2ray(client) => Either::Right(Either::Right(
                client.connect(socket, config, resolver).await?,
            )),
        };
        Ok(Either::Right(Box::new(Either::Left(wrapped))))
    }
}

type PluginStream = Either<obfs::Socket, Either<shadowtls::Stream, v2ray_plugin::Stream>>;

pub(super) type TransportStream = Either<TcpStream, Box<Either<PluginStream, BoxedProxyStream>>>;

pub(crate) struct Shadowsocks {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub uot: Option<uot::Version>,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    credentials: CipherCredentials,
    plugin: Plugin,
}

enum CipherCredentials {
    Legacy(Cipher),
    Aead2022(Arc<shadowsocks2022::Credentials>),
}

pub(crate) type ShadowsocksStream =
    Either<shadowaead::Stream<TransportStream>, Box<shadowsocks2022::Stream>>;

impl Shadowsocks {
    pub fn new(options: ShadowsocksOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        if options.password.is_empty() && options.cipher != "none" {
            return Err(invalid("Shadowsocks outbounds require a password"));
        }
        let plugin = Plugin::parse(&options, directory)?;
        let uot_version = match options.udp_over_tcp_version {
            0 | 1 => uot::Version::V1,
            2 => uot::Version::V2,
            version => {
                return Err(invalid(format!(
                    "unsupported UDP over TCP version {version}"
                )));
            }
        };
        let server = Target {
            host: options.server,
            port: super::scalar::dial_port(options.port),
        };
        let credentials = match Cipher::parse_exact(&options.cipher, &options.password) {
            Some(cipher) => CipherCredentials::Legacy(cipher),
            None => {
                let method = options
                    .cipher
                    .parse::<CipherKind>()
                    .ok()
                    .filter(CipherKind::is_aead_2022)
                    .ok_or_else(|| {
                        invalid(format!(
                            "unsupported Shadowsocks cipher {:?}",
                            options.cipher
                        ))
                    })?;
                CipherCredentials::Aead2022(Arc::new(shadowsocks2022::Credentials::new(
                    &server,
                    method,
                    &options.password,
                )?))
            }
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server,
            udp: options.udp,
            uot: (options.udp_over_tcp || matches!(plugin, Plugin::KcpTun(_)))
                .then_some(uot_version),
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            credentials,
            plugin,
        })
    }

    pub(super) fn should_prepare_random_source(&self) -> bool {
        // 无插件的 AEAD-2022 使用上游库自己的随机源。传统方法在填充 salt 或 IV 时
        // 使用 AWS-LC，TLS 插件可能在连接初始化阶段用到同一个库。
        !matches!(self.plugin, Plugin::None)
            || matches!(&self.credentials, CipherCredentials::Legacy(cipher) if cipher.salt_len() != 0)
    }

    pub(crate) fn sends_request_with_data(&self) -> bool {
        matches!(self.credentials, CipherCredentials::Legacy(_))
            && matches!(
                self.plugin,
                Plugin::ResTls(_) | Plugin::ShadowTls(_) | Plugin::Jls(_)
            )
    }

    pub(crate) fn kcptun(&self) -> Option<&kcptun::Client> {
        match &self.plugin {
            Plugin::KcpTun(client) => Some(client),
            _ => None,
        }
    }

    pub(crate) async fn connect_kcptun(
        &self,
        client: &kcptun::Client,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(ShadowsocksStream, IpAddr)> {
        let address = self
            .datagram_endpoint(config, resolver.map(Arc::as_ref))
            .await?;
        let stream = client
            .open(async {
                if self.dialer_proxy.is_empty() {
                    super::socks5::direct_datagrams(address, &self.dialing).await
                } else {
                    Box::pin(super::socks5::chained_datagrams(
                        config,
                        resolver,
                        address,
                        &self.dialer_proxy,
                        None,
                    ))
                    .await
                }
            })
            .await?;
        let transport = Either::Right(Box::new(
            Either::Right(Box::new(stream) as BoxedProxyStream),
        ));
        Ok((
            self.connect_transport(transport, target).await?,
            address.ip(),
        ))
    }

    pub async fn connect(
        &self,
        socket: TcpStream,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<ShadowsocksStream> {
        let socket = self.plugin.wrap(socket, config, resolver).await?;
        self.connect_transport(socket, target).await
    }

    pub async fn connect_chained(
        &self,
        stream: BoxedProxyStream,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<ShadowsocksStream> {
        let stream = match &self.plugin {
            Plugin::None | Plugin::KcpTun(_) => stream,
            Plugin::Obfs(mode) => Box::new(obfs::Socket::new(stream, mode.clone())),
            Plugin::ResTls(client) => Box::new(client.connect(stream).await?),
            Plugin::Jls(client) => client.connect(stream).await?,
            Plugin::ShadowTls(client) => Box::new(client.connect(stream).await?),
            Plugin::Gost(client) => client.connect(stream, config, resolver).await?,
            Plugin::V2ray(client) => client.connect_chained(stream, config, resolver).await?,
        };
        self.connect_transport(Either::Right(Box::new(Either::Right(stream))), target)
            .await
    }

    async fn connect_transport(
        &self,
        socket: TransportStream,
        target: &Target,
    ) -> io::Result<ShadowsocksStream> {
        let credentials = match &self.credentials {
            CipherCredentials::Legacy(credentials) => credentials,
            CipherCredentials::Aead2022(credentials) => {
                return credentials
                    .connect(socket, target)
                    .await
                    .map(Box::new)
                    .map(Either::Right);
            }
        };
        let mut address = Vec::new();
        encode_socks_address(target, &mut address)?;
        let mut stream = credentials.stream(socket);
        if self.sends_request_with_data() {
            return Ok(Either::Left(stream.with_destination(address)));
        }
        stream.write_all(&address).await?;
        stream.flush().await?;
        Ok(Either::Left(stream))
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<ShadowsocksAssociation> {
        let socket = DatagramTransport::open_outbound(
            address,
            &self.id,
            &self.dialer_proxy,
            config,
            resolver,
            self.dialing.socket_options(),
        )
        .await?;
        Ok(match &self.credentials {
            CipherCredentials::Legacy(credentials) => {
                ShadowsocksAssociation::Legacy(LegacyAssociation {
                    socket,
                    credentials: credentials.clone(),
                    received: vec![0; u16::MAX as usize],
                    outgoing: Vec::new(),
                })
            }
            CipherCredentials::Aead2022(credentials) => {
                ShadowsocksAssociation::Aead2022(Box::new(credentials.associate(socket)))
            }
        })
    }

    pub(crate) async fn datagram_endpoint(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<SocketAddr> {
        let mut addresses = config
            .lookup_proxy(&self.server.host, self.server.port, resolver)
            .await?;
        if self.dialer_proxy.is_empty() {
            self.dialing.order_addresses(&mut addresses);
        }
        addresses
            .into_iter()
            .next()
            .map(crate::egress::convert_ip4p)
            .ok_or(io::ErrorKind::AddrNotAvailable.into())
    }

    pub async fn associate_uot(
        &self,
        version: uot::Version,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<ShadowsocksAssociation> {
        let target = version.target();
        let stream = if let Some(client) = self.kcptun() {
            Box::pin(self.connect_kcptun(client, &target, config, resolver))
                .await?
                .0
        } else if self.dialer_proxy.is_empty() {
            let resolver = resolver.map(Arc::as_ref);
            let (socket, _) =
                dial_server(&self.server, config, resolver, Some(&self.dialing)).await?;
            self.connect(socket, &target, config, resolver).await?
        } else {
            let (stream, _) =
                dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                    .await?;
            self.connect_chained(stream, &target, config, resolver.map(Arc::as_ref))
                .await?
        };
        Ok(ShadowsocksAssociation::Uot(Box::new(
            uot::Association::new(stream, version, address),
        )))
    }
}

pub(crate) enum ShadowsocksAssociation {
    Legacy(LegacyAssociation),
    Aead2022(Box<shadowsocks2022::Association>),
    Uot(Box<uot::Association<ShadowsocksStream>>),
}

impl ShadowsocksAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let result = match self {
            Self::Legacy(association) => association.send(address, payload).await,
            Self::Aead2022(association) => association.send(address, payload).await,
            Self::Uot(association) => return association.send(address, payload).await,
        };
        match result {
            Err(error) if oversized_datagram(&error) => Err(io::ErrorKind::InvalidInput.into()),
            result => result,
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let result = match self {
                Self::Legacy(association) => association.receive().await,
                Self::Aead2022(association) => association.receive().await,
                Self::Uot(association) => return association.receive().await,
            };
            // Linux can report a path MTU change for a previous send on the
            // next recv. Other replies are still valid on this association.
            match result {
                Err(error) if oversized_datagram(&error) => continue,
                result => return result,
            }
        }
    }
}

fn oversized_datagram(error: &io::Error) -> bool {
    #[cfg(unix)]
    use libc::EMSGSIZE;
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE as EMSGSIZE;
    error.raw_os_error() == Some(EMSGSIZE)
}

pub(crate) struct LegacyAssociation {
    socket: DatagramTransport,
    credentials: Cipher,
    received: Vec<u8>,
    outgoing: Vec<u8>,
}

impl LegacyAssociation {
    async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let address_len = if address.is_ipv4() { 7 } else { 19 };
        if self.credentials.packet_overhead() + address_len + payload.len() > MAX_DATAGRAM {
            return Err(invalid("Shadowsocks UDP packet too large"));
        }
        self.credentials.seal_packet(&mut self.outgoing, |packet| {
            match address.ip() {
                IpAddr::V4(ip) => {
                    packet.push(1);
                    packet.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    packet.push(4);
                    packet.extend_from_slice(&ip.octets());
                }
            }
            packet.extend_from_slice(&address.port().to_be_bytes());
            packet.extend_from_slice(payload);
            Ok(())
        })?;
        self.socket.send(&self.outgoing).await?;
        Ok(())
    }

    async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let count = self.socket.recv(&mut self.received).await?;
            if let Some(plaintext) = self.credentials.open_packet(&mut self.received[..count])
                && let Some((source, payload)) = decode_datagram(plaintext)
            {
                return Ok((source, payload.to_vec()));
            }
        }
    }
}

pub(super) fn decode_datagram(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (ip, offset) = match packet.first()? {
        1 => {
            let octets: [u8; 4] = packet.get(1..5)?.try_into().ok()?;
            (IpAddr::from(octets), 5)
        }
        4 => {
            let octets: [u8; 16] = packet.get(1..17)?.try_into().ok()?;
            (IpAddr::from(octets).to_canonical(), 17)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    Some((SocketAddr::new(ip, port), &packet[offset + 2..]))
}
