use std::{io, net::IpAddr, path::Path, sync::Arc};

use quinn::crypto::rustls::QuicClientConfig;
use serde::Deserialize;
use tokio_rustls::rustls::{pki_types::ServerName, version::TLS13};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target, check_dialer_cycle,
        hysteria::{self, Association, Client, Dialer, PortHopping, Session},
        quic,
        statistics::make_id,
    },
};

use super::{
    Dialing, HealthHistory,
    datagram::{hopping_datagram, quic_socket},
    group::invalid,
    hysteria2::{bandwidth, range_argument},
    tls,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct HysteriaOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    #[serde(deserialize_with = "range_argument")]
    ports: String,
    hop_interval: i64,
    protocol: String,
    obfs_protocol: String,
    obfs: String,
    auth: String,
    auth_str: String,
    sni: String,
    alpn: Option<Vec<String>>,
    ech_opts: tls::EchOptions,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    #[serde(deserialize_with = "bandwidth")]
    up: u64,
    #[serde(deserialize_with = "bandwidth")]
    down: u64,
    up_speed: i64,
    down_speed: i64,
    recv_window_conn: i64,
    recv_window: i64,
    disable_mtu_discovery: bool,
    fast_open: bool,
    #[serde(rename = "udp")]
    _udp: bool,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Hysteria {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    server_name: String,
    auth: Vec<u8>,
    tls: Tls,
    ports: String,
    hop_interval: i64,
    dialer: Dialer,
    client: Client,
}

enum Tls {
    Standard(quinn::ClientConfig),
    Ech(Box<tls::EchClient>),
}

impl Hysteria {
    pub(crate) fn dialing(&self) -> &Dialing {
        self.dialer.dialing()
    }

    pub(crate) fn new(options: HysteriaOptions, directory: &Path) -> io::Result<Self> {
        if options.up == 0 || options.down == 0 {
            return Err(invalid(
                "Hysteria nodes require nonzero up and down bandwidth",
            ));
        }
        let upload = alias_bandwidth(options.up, options.up_speed);
        let download = alias_bandwidth(options.down, options.down_speed);
        let auth = if options.auth.is_empty() {
            options.auth_str.into_bytes()
        } else {
            crate::go_base64::STD
                .decode(&options.auth)
                .map_err(invalid)?
        };
        let protocol = if !options.obfs_protocol.is_empty() {
            options.obfs_protocol
        } else if options.protocol.is_empty() {
            "udp".to_owned()
        } else {
            options.protocol
        };
        let ports = if protocol == "udp" {
            options.ports
        } else {
            String::new()
        };
        let server_name = if options.sni.is_empty() {
            options.server.clone()
        } else {
            options.sni
        };
        if !server_name.is_empty() {
            ServerName::try_from(server_name.as_str()).map_err(invalid)?;
        }
        tls::validate_fingerprint(&options.fingerprint)?;
        let default_alpn = ["hysteria".to_owned()];
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: Some(options.alpn.as_deref().unwrap_or(&default_alpn)),
        };
        let tls = match options.ech_opts.parse(&server_name)? {
            Some(source) => Tls::Ech(Box::new(tls::EchClient::new(
                &server_name,
                directory,
                tls_options,
                source,
            )?)),
            None => Tls::Standard(quic_config(tls::client_config(
                directory,
                tls_options,
                &[&TLS13],
            )?)?),
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: super::scalar::dial_port(options.port),
            },
            dialer_proxy: options.dialer_proxy,
            server_name,
            auth,
            tls,
            ports,
            hop_interval: options.hop_interval,
            dialer: Dialer::new(hysteria::Options {
                obfs: options.obfs,
                protocol,
                upload,
                download,
                stream_window: options.recv_window_conn,
                connection_window: options.recv_window,
                disable_mtu: options.disable_mtu_discovery,
                fast_open: options.fast_open,
                dialing: options.dialing.datagram(),
            }),
            client: Client::new(),
        })
    }

    pub(crate) async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(quic::Stream, IpAddr)> {
        let session = self.session(config, resolver).await?;
        Ok((session.connect(target).await?, session.remote_ip()))
    }

    pub(crate) async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        self.session(config, resolver).await?.associate().await
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        check_dialer_cycle(&self.id)?;
        self.client
            .session(Box::pin(async {
                let mut addresses = config
                    .lookup_proxy(
                        &self.server.host,
                        self.server.port,
                        resolver.map(Arc::as_ref),
                    )
                    .await?;
                if self.dialer_proxy.is_empty() {
                    self.dialer.dialing().order_addresses(&mut addresses);
                }
                let tls = match &self.tls {
                    Tls::Standard(tls) => tls.clone(),
                    Tls::Ech(ech) => {
                        quic_config(ech.config(config, resolver.map(Arc::as_ref)).await?)?
                    }
                };
                let mut failure = io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no Hysteria server address",
                );
                for address in addresses.into_iter().map(crate::egress::convert_ip4p) {
                    let (address, relay) = if self.dialer.protocol() == hysteria::FAKE_TCP {
                        // mihomo 自行建立这条 TCP 连接，不经过 dialer-proxy。
                        (address, None)
                    } else if self.ports.is_empty() {
                        let relay =
                            quic_socket(address, &self.id, &self.dialer_proxy, config, resolver)
                                .await?;
                        (address, relay)
                    } else {
                        let hopping = match PortHopping::parse(&self.ports, self.hop_interval) {
                            Ok(hopping) => hopping,
                            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                                continue;
                            }
                            Err(error) => return Err(error),
                        };
                        let config = Arc::clone(config);
                        let resolver = resolver.cloned();
                        let dialer = self.dialer_proxy.clone();
                        let owner = self.id.clone();
                        let (address, relay) = hopping
                            .socket(address, move |remote| {
                                let config = Arc::clone(&config);
                                let resolver = resolver.clone();
                                let dialer = dialer.clone();
                                let owner = owner.clone();
                                async move {
                                    hopping_datagram(
                                        remote,
                                        address.port(),
                                        &owner,
                                        &dialer,
                                        &config,
                                        resolver.as_ref(),
                                    )
                                    .await
                                }
                            })
                            .await?;
                        (address, Some(relay))
                    };
                    match self
                        .dialer
                        .connect(address, tls.clone(), &self.server_name, &self.auth, relay)
                        .await
                    {
                        Ok(session) => return Ok(session),
                        Err(error) => failure = error,
                    }
                }
                Err(failure)
            }))
            .await
    }
}

fn alias_bandwidth(rate: u64, mbps: i64) -> u64 {
    if mbps == 0 {
        rate
    } else {
        mbps.wrapping_mul(125000) as u64
    }
}

fn quic_config(config: tokio_rustls::rustls::ClientConfig) -> io::Result<quinn::ClientConfig> {
    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(config).map_err(invalid)?,
    )))
}
