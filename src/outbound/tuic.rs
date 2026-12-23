use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use quinn::{Endpoint, TransportConfig, VarInt, congestion, crypto::rustls::QuicClientConfig};
use serde::{Deserialize, de::IgnoredAny};
use tokio_rustls::rustls::{pki_types::ServerName, version::TLS13};

use super::{Dialing, HealthHistory, datagram::quic_socket, group::invalid, scalar::Scalar, tls};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target, quic,
        statistics::make_id,
        tuic::{Association, Auth, Client, MAX_DATAGRAM, PACKET_OVERHEAD, RelayMode, Session},
        uot,
        vless::parse_standard_uuid,
    },
};

const DEFAULT_STREAM_WINDOW: u32 = 15 * 1024 * 1024;
const DEFAULT_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TuicOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    ip: String,
    token: String,
    uuid: String,
    password: String,
    sni: String,
    alpn: Option<Vec<String>>,
    ech_opts: tls::EchOptions,
    disable_sni: bool,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    #[serde(rename = "udp")]
    _udp: Option<IgnoredAny>,
    udp_relay_mode: String,
    max_udp_relay_packet_size: usize,
    max_datagram_frame_size: usize,
    congestion_controller: String,
    cwnd: i64,
    bbr_profile: String,
    heartbeat_interval: u64,
    request_timeout: u64,
    reduce_rtt: bool,
    fast_open: bool,
    max_open_streams: i64,
    recv_window_conn: Option<Scalar>,
    recv_window: Option<Scalar>,
    disable_mtu_discovery: bool,
    udp_over_stream: bool,
    udp_over_stream_version: i64,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Tuic {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    server_name: String,
    tls: Tls,
    client: Client,
    uot: Option<uot::Version>,
}

enum Tls {
    Standard(quinn::ClientConfig),
    /// mihomo v1.19.35 applies `ech-opts`, fetching the ECH configuration for each new connection.
    Ech {
        client: Box<tls::EchClient>,
        enable_sni: bool,
        enable_early_data: bool,
        transport: Arc<TransportConfig>,
    },
}

impl Tls {
    async fn config(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<quinn::ClientConfig> {
        match self {
            Self::Standard(config) => Ok(config.clone()),
            Self::Ech {
                client,
                enable_sni,
                enable_early_data,
                transport,
            } => {
                let mut tls = client.config(config, resolver).await?;
                tls.enable_sni = *enable_sni;
                tls.enable_early_data = *enable_early_data;
                let tls = QuicClientConfig::try_from(tls).map_err(invalid)?;
                let mut config = quinn::ClientConfig::new(Arc::new(tls));
                config.transport_config(Arc::clone(transport));
                Ok(config)
            }
        }
    }
}

pub(crate) enum TuicAssociation {
    Native(Association),
    Uot(uot::Association<quic::Stream>),
}

impl Tuic {
    pub fn new(options: TuicOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let server_name = if options.sni.is_empty() {
            options.server.clone()
        } else {
            options.sni
        };
        if !server_name.is_empty() {
            ServerName::try_from(server_name.as_str()).map_err(invalid)?;
        }
        let ech = options.ech_opts.parse(&server_name)?;
        let version = match options.udp_over_stream_version {
            0 | 1 => uot::Version::V1,
            2 => uot::Version::V2,
            _ => return Err(invalid("unsupported TUIC UDP over Stream version")),
        };
        tls::validate_fingerprint(&options.fingerprint)?;
        let default_alpn = ["h3".to_owned()];
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify || options.disable_sni,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: Some(options.alpn.as_deref().unwrap_or(&default_alpn)),
        };
        let mut transport = quic::datagram_transport();
        let (stream_window, max_stream_window) = receive_window(
            options.recv_window_conn,
            DEFAULT_STREAM_WINDOW,
            "recv-window-conn",
        )?;
        let (connection_window, max_connection_window) = receive_window(
            options.recv_window,
            DEFAULT_CONNECTION_WINDOW,
            "recv-window",
        )?;
        let heartbeat = if options.heartbeat_interval == 0 {
            10_000
        } else {
            options.heartbeat_interval
        };
        let max_open_streams = if options.max_open_streams <= 0 {
            100usize
        } else {
            options.max_open_streams as usize
        };
        let quic_max_streams = (max_open_streams + max_open_streams.div_ceil(10)) as u32;
        transport
            .max_concurrent_bidi_streams(quic_max_streams.into())
            .max_concurrent_uni_streams(quic_max_streams.into())
            .stream_receive_window(stream_window)
            .receive_window(connection_window)
            .receive_window_limits(
                max_stream_window,
                max_connection_window,
                std::time::Instant::now,
            )
            .keep_alive_interval(Some(Duration::from_millis(heartbeat)));
        match options.congestion_controller.as_str() {
            "" | "cubic" => {}
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => {
                let profile = match options.bbr_profile.as_str() {
                    "conservative" => congestion::BbrProfile::Conservative,
                    "aggressive" => congestion::BbrProfile::Aggressive,
                    _ => congestion::BbrProfile::Standard,
                };
                let mut bbr = congestion::BbrConfig::default();
                bbr.profile(profile);
                let cwnd = if options.cwnd == 0 {
                    32
                } else {
                    options.cwnd.max(4)
                };
                let initial = (cwnd as u64)
                    .saturating_mul(1280)
                    .min(u64::MAX / 1_000_000_000);
                bbr.initial_window(initial);
                transport.congestion_controller_factory(Arc::new(bbr));
            }
            "new_reno" | "new-reno" => {
                transport
                    .congestion_controller_factory(Arc::new(congestion::NewRenoConfig::default()));
            }
            controller => {
                return Err(invalid(format!(
                    "unsupported TUIC congestion controller {controller:?}"
                )));
            }
        }
        if options.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        let max_datagram = if options.max_datagram_frame_size == 0 {
            let base = if options.max_udp_relay_packet_size == 0 {
                1252
            } else {
                options.max_udp_relay_packet_size
            };
            base.saturating_add(PACKET_OVERHEAD)
        } else {
            options.max_datagram_frame_size
        }
        .min(MAX_DATAGRAM);
        transport.max_datagram_frame_size(max_datagram as u16);
        let transport = Arc::new(transport);
        let tls = match ech {
            Some(source) => Tls::Ech {
                client: Box::new(tls::EchClient::new(
                    &server_name,
                    directory,
                    tls_options,
                    source,
                )?),
                enable_sni: !options.disable_sni,
                enable_early_data: options.reduce_rtt,
                transport,
            },
            None => {
                let mut tls = tls::client_config(directory, tls_options, &[&TLS13])?;
                tls.enable_sni = !options.disable_sni;
                tls.enable_early_data = options.reduce_rtt;
                let tls = QuicClientConfig::try_from(tls).map_err(invalid)?;
                let mut config = quinn::ClientConfig::new(Arc::new(tls));
                config.transport_config(transport);
                Tls::Standard(config)
            }
        };
        let mode = if options.udp_relay_mode == "quic" {
            RelayMode::Stream
        } else {
            RelayMode::Native
        };
        let auth = if options.token.is_empty() {
            Auth::V5 {
                uuid: parse_standard_uuid(&options.uuid).unwrap_or_default(),
                password: options.password,
            }
        } else {
            Auth::V4(*blake3::hash(options.token.as_bytes()).as_bytes())
        };
        let request_timeout = Duration::from_millis(if options.request_timeout == 0 {
            8_000
        } else {
            options.request_timeout
        });
        let max_udp_packet = max_datagram.saturating_sub(PACKET_OVERHEAD);
        let _ = options.fast_open;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: if options.ip.is_empty() {
                    options.server
                } else {
                    options.ip
                },
                port: super::scalar::dial_port(options.port),
            },
            server_name,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing.datagram(),
            uot: options.udp_over_stream.then_some(version),
            tls,
            client: Client::new(
                auth,
                mode,
                max_udp_packet,
                request_timeout,
                max_open_streams,
                options.reduce_rtt,
            ),
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(quic::Stream, IpAddr)> {
        let session = self.session(false, config, resolver).await?;
        let remote = session.remote_ip();
        match session.connect(target).await {
            Ok(stream) => Ok((stream, remote)),
            Err(_) if session.is_closed() => {
                let session = self.session(false, config, resolver).await?;
                let remote = session.remote_ip();
                Ok((session.connect(target).await?, remote))
            }
            Err(error) => Err(error),
        }
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<TuicAssociation> {
        if let Some(version) = self.uot {
            let (stream, _) = self.connect(&version.target(), config, resolver).await?;
            Ok(TuicAssociation::Uot(uot::Association::new(
                stream, version, address,
            )))
        } else {
            let session = self.session(true, config, resolver).await?;
            match session.associate() {
                Ok(association) => Ok(TuicAssociation::Native(association)),
                Err(_) if session.is_closed() => Ok(TuicAssociation::Native(
                    self.session(true, config, resolver).await?.associate()?,
                )),
                Err(error) => Err(error),
            }
        }
    }

    async fn session(
        &self,
        udp: bool,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        self.client
            .session(
                udp,
                self.addresses(config, resolver.map(Arc::as_ref)),
                &self.server_name,
                |address| Box::pin(self.endpoint(address, config, resolver)),
            )
            .await
    }

    async fn endpoint(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Endpoint, quinn::ClientConfig)> {
        let tls = self.tls.config(config, resolver.map(Arc::as_ref)).await?;
        let endpoint = match quic_socket(address, &self.dialer_proxy, config, resolver).await? {
            Some(socket) => quic::relayed_endpoint(socket)?,
            None => quic::client_endpoint_with(address, self.dialing.socket_options())?,
        };
        Ok((endpoint, tls))
    }

    async fn addresses(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<impl Iterator<Item = SocketAddr>> {
        let mut addresses = config
            .lookup_proxy(&self.server.host, self.server.port, resolver)
            .await?;
        if self.dialer_proxy.is_empty() {
            self.dialing.order_addresses(&mut addresses);
        }
        Ok(addresses.into_iter())
    }
}

fn receive_window(
    value: Option<Scalar>,
    default: u32,
    field: &str,
) -> io::Result<(VarInt, VarInt)> {
    let value = match value {
        None => 0,
        Some(value) => value
            .integer()
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| invalid(format!("invalid TUIC {field}")))?,
    };
    if value == 0 {
        return Ok(((default / 10).into(), default.into()));
    }
    let value = VarInt::from_u64(value).map_err(|_| invalid(format!("invalid TUIC {field}")))?;
    Ok((value, value))
}

impl TuicAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native(association) => association.send(address, payload).await,
            Self::Uot(association) => association.send(address, payload).await,
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::Native(association) => association.receive().await,
            Self::Uot(association) => association.receive().await,
        }
    }
}
