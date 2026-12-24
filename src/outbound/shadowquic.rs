//! ShadowQUIC outbound using the JLS QUIC and TLS implementation.

mod socket;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn_jls::{
    ClientConfig, Connecting, Connection, ConnectionError, Endpoint, EndpointConfig, TokioRuntime,
    TransportConfig, VarInt,
    crypto::rustls::{HandshakeData, QuicClientConfig},
    rustls,
};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, quic, shadowquic, statistics::make_id},
};

use super::{Dialing, HealthHistory, datagram::quic_socket, group::invalid, scalar::Scalar};

const QUIC_V1: u32 = 1;
const QUIC_V2: u32 = 0x6b33_43cf;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    name: String,
    server: String,
    port: Option<Scalar>,
    username: String,
    password: String,
    sni: String,
    alpn: Option<Vec<String>>,
    quic_versions: Vec<String>,
    udp_over_stream: bool,
    zero_rtt: bool,
    keep_alive_interval: i64,
    recv_window_conn: i64,
    recv_window: i64,
    max_open_streams: i64,
    max_datagram_frame_size: i64,
    disable_mtu_discovery: bool,
    congestion_controller: String,
    #[serde(deserialize_with = "super::hysteria2::congestion_window")]
    cwnd: i64,
    bbr_profile: String,
    #[serde(deserialize_with = "super::hysteria2::bandwidth")]
    up: u64,
    #[serde(deserialize_with = "super::hysteria2::bandwidth")]
    down: u64,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct ShadowQuic {
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) health: HealthHistory,
    pub(crate) server: Target,
    pub(crate) dialer_proxy: String,
    pub(crate) dialing: Dialing,
    server_name: String,
    client: ClientConfig,
    bandwidth: shadowquic::Bandwidth,
    versions: Vec<u32>,
    over_stream: bool,
    session: Mutex<Option<Arc<Live>>>,
}

struct Live {
    _endpoint: Endpoint,
    session: Arc<shadowquic::Session>,
    remote: IpAddr,
    early: bool,
}

impl Live {
    fn reusable(&self) -> bool {
        let connection = &self.session.connection;
        // Rejection invalidates the early streams. Leave this connection alive
        // to receive a fresh ticket, but dial anew on the next user request.
        connection.close_reason().is_none()
            && !(self.early
                && connection
                    .handshake_data()
                    .and_then(|data| data.downcast::<HandshakeData>().ok())
                    .is_some_and(|data| data.early_data_accepted == Some(false)))
    }
}

fn verify_jls(connection: &Connection) -> io::Result<()> {
    if connection.is_jls() != Some(true) {
        connection.close(0u32.into(), b"");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ShadowQUIC JLS authentication failed",
        ));
    }
    Ok(())
}

async fn handshake(connecting: Connecting) -> Result<(Connection, bool), ConnectionError> {
    match connecting.into_0rtt() {
        Ok(connection) => Ok((connection, true)),
        Err(connecting) => Ok((connecting.await?, false)),
    }
}

impl ShadowQuic {
    pub(crate) fn new(options: Options) -> io::Result<Self> {
        let port = options
            .port
            .and_then(Scalar::integer)
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| invalid("invalid or missing port"))?;
        let versions = versions(&options.quic_versions)?;
        let roots = rustls::RootCertStore {
            roots: super::tls::active_roots().roots.clone(),
        };
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let hybrid = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        // The fixed mihomo server prefers this group and cannot authenticate a JLS retry.
        provider
            .kx_groups
            .retain(|group| group.name() != hybrid.name());
        provider.kx_groups.insert(0, hybrid);
        let mut tls = rustls::ClientConfig::builder_with_details(
            Arc::new(provider),
            crate::ntp::time_provider(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(invalid)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = options
            .alpn
            .unwrap_or_else(|| vec!["h3".into()])
            .into_iter()
            .map(String::into_bytes)
            .collect();
        tls.enable_early_data = options.zero_rtt;
        if !options.zero_rtt {
            tls.resumption = rustls::client::Resumption::disabled();
        }
        tls.jls_config = rustls::jls::JlsClientConfig::new(&options.password, &options.username);
        let crypto = QuicClientConfig::try_from(tls).map_err(invalid)?;
        let streams = limit(options.max_open_streams, 1024)?;
        let mut transport = TransportConfig::default();
        let (stream_window, max_stream_window) =
            receive_window(options.recv_window_conn, shadowquic::STREAM_WINDOW)?;
        let (connection_window, max_connection_window) =
            receive_window(options.recv_window, shadowquic::CONNECTION_WINDOW)?;
        transport
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(streams)
            .shadowquic(true)
            .initial_rtt(Duration::from_millis(100))
            .initial_mtu(1280)
            .stream_receive_window(stream_window)
            .receive_window(connection_window)
            .receive_window_limits(
                max_stream_window,
                max_connection_window,
                std::time::Instant::now,
            )
            .keep_alive_interval(
                (options.keep_alive_interval > 0)
                    .then(|| Duration::from_millis(options.keep_alive_interval as u64)),
            );
        shadowquic::configure_datagrams(&mut transport, options.max_datagram_frame_size)?;
        if options.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        shadowquic::configure_congestion(
            &mut transport,
            &options.congestion_controller,
            options.cwnd,
            &options.bbr_profile,
        );
        let mut client = ClientConfig::new(Arc::new(crypto));
        client
            .transport_config(Arc::new(transport))
            .version(versions[0]);
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server_name: if options.sni.is_empty() {
                options.server.clone()
            } else {
                options.sni
            },
            server: Target {
                host: options.server,
                port,
            },
            dialing: options.dialing.datagram(),
            dialer_proxy: options.dialer_proxy,
            client,
            bandwidth: shadowquic::Bandwidth {
                up: options.up,
                down: options.down,
                ignore_client: false,
            },
            versions,
            over_stream: options.udp_over_stream,
            session: Mutex::default(),
        })
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Live>> {
        let mut current = self.session.lock().await;
        if let Some(session) = current.as_ref()
            && session.reusable()
        {
            return Ok(Arc::clone(session));
        }
        let mut addresses = config
            .lookup_proxy(
                &self.server.host,
                self.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        self.dialing.order_addresses(&mut addresses);
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let attempt = async {
                let endpoint = endpoint(
                    address,
                    &self.dialer_proxy,
                    &self.dialing,
                    config,
                    resolver,
                    self.versions.clone(),
                )
                .await?;
                let connecting = endpoint
                    .connect_with(self.client.clone(), address, &self.server_name)
                    .map_err(io::Error::other)?;
                let (connection, early) = match handshake(connecting).await {
                    Err(ConnectionError::VersionNegotiated(version)) => {
                        let mut client = self.client.clone();
                        client.version(version);
                        let retry = endpoint
                            .connect_with(client, address, &self.server_name)
                            .map_err(io::Error::other)?;
                        handshake(retry).await
                    }
                    result => result,
                }
                .map_err(io::Error::other)?;
                if !early {
                    verify_jls(&connection)?;
                }
                self.bandwidth.negotiate(&connection);
                Ok(Arc::new(Live {
                    _endpoint: endpoint,
                    session: Arc::new(shadowquic::Session::new(connection)),
                    remote: address.ip().to_canonical(),
                    early,
                }))
            };
            match attempt.await {
                Ok(session) => return Ok(Arc::clone(current.insert(session))),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    pub(crate) async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let session = self.session(config, resolver).await?;
        let remote = session.remote;
        let (mut send, recv) = session
            .session
            .connection
            .open_bi()
            .await
            .map_err(io::Error::other)?;
        shadowquic::send_request(&mut send, shadowquic::CONNECT, target).await?;
        Ok((
            Box::new(shadowquic::ClientStream::new(send, recv, session)),
            remote,
        ))
    }

    pub(crate) async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let session = self.session(config, resolver).await?;
        let inner = session.session.associate(self.over_stream).await?;
        Ok(Association {
            inner,
            _session: session,
        })
    }
}

fn limit(value: i64, default: u32) -> io::Result<VarInt> {
    if value == 0 {
        return Ok(default.into());
    }
    let value = u64::try_from(value).map_err(invalid)?;
    VarInt::from_u64(value).map_err(invalid)
}

/// 初始窗口与自动增长的上限。只有未配置时才从默认值的十分之一开始增长。
fn receive_window(value: i64, default: u32) -> io::Result<(VarInt, VarInt)> {
    let maximum = limit(value, default)?;
    let initial = if value == 0 {
        (default / 10).into()
    } else {
        maximum
    };
    Ok((initial, maximum))
}

pub(crate) fn versions(input: &[String]) -> io::Result<Vec<u32>> {
    if input.is_empty() {
        return Ok(vec![QUIC_V1]);
    }
    let mut versions = Vec::new();
    for name in input {
        let version = match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "v1" | "1" | "rfc9000" | "rfc-9000" => QUIC_V1,
            "v2" | "2" | "rfc9369" | "rfc-9369" => QUIC_V2,
            _ => return Err(invalid(format!("unsupported QUIC version {name:?}"))),
        };
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

pub(crate) struct Association {
    inner: shadowquic::Association,
    _session: Arc<Live>,
}

impl Association {
    pub(crate) async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.inner
            .send(
                &Target {
                    host: address.ip().to_string(),
                    port: address.port(),
                },
                payload,
            )
            .await
    }

    pub(crate) async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let (target, payload) = self.inner.receive().await?;
            if let Ok(address) = target.host.parse::<IpAddr>() {
                return Ok((SocketAddr::new(address, target.port), payload));
            }
        }
    }
}

async fn endpoint(
    address: SocketAddr,
    dialer: &str,
    dialing: &Dialing,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    versions: Vec<u32>,
) -> io::Result<Endpoint> {
    let runtime = Arc::new(TokioRuntime);
    let mut protocol = EndpointConfig::default();
    protocol.grease_quic_bit(false).supported_versions(versions);
    if let Some(relay) = quic_socket(address, dialer, config, resolver).await? {
        return Endpoint::new_with_abstract_socket(
            protocol,
            None,
            Box::new(socket::Relay(relay)),
            runtime,
        );
    }
    let socket = quic::udp_socket_with(address, dialing.socket_options())?;
    Endpoint::new(protocol, None, socket, runtime)
}
