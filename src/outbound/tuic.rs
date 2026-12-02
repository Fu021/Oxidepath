use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use hyper::body::Bytes;
use quinn::{TransportConfig, congestion, crypto::rustls::QuicClientConfig};
use serde::Deserialize;
use tokio_rustls::rustls::{pki_types::ServerName, version::TLS13};

use super::{HealthHistory, group::invalid, tls};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target, quic,
        statistics::make_id,
        tuic::{Association, Client, RelayMode},
        uot,
        vless::parse_standard_uuid,
    },
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct TuicOptions {
    name: String,
    server: String,
    port: u16,
    ip: String,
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
    udp_relay_mode: String,
    max_udp_relay_packet_size: usize,
    congestion_controller: String,
    heartbeat_interval: u64,
    disable_mtu_discovery: bool,
    udp_over_stream: bool,
    udp_over_stream_version: i64,
}

pub(crate) struct Tuic {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    server_name: String,
    client: Client,
    uot: Option<uot::Version>,
}

pub(crate) enum TuicAssociation {
    Native(Association),
    Uot(uot::Association<quic::Stream>),
}

impl Tuic {
    pub fn new(options: TuicOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "TUIC outbounds require a name, server and nonzero port",
            ));
        }
        let server_name = if options.sni.is_empty() {
            options.server.clone()
        } else {
            options.sni
        };
        ServerName::try_from(server_name.as_str()).map_err(invalid)?;
        let _ = options.ech_opts.parse(&server_name)?;
        let version = match options.udp_over_stream_version {
            0 | 1 => uot::Version::V1,
            2 => uot::Version::V2,
            _ => return Err(invalid("unsupported TUIC UDP over Stream version")),
        };
        let mut tls = tls::client_config(
            directory,
            tls::Options {
                skip_cert_verify: options.skip_cert_verify || options.disable_sni,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: options.alpn.as_deref(),
            },
            &[&TLS13],
        )?;
        if options.alpn.is_none() {
            tls.alpn_protocols.push(b"h3".to_vec());
        }
        tls.enable_sni = !options.disable_sni;
        let tls = QuicClientConfig::try_from(tls).map_err(invalid)?;
        let mut config = quinn::ClientConfig::new(Arc::new(tls));
        let mut transport = TransportConfig::default();
        let heartbeat = if options.heartbeat_interval == 0 {
            10_000
        } else {
            options.heartbeat_interval
        };
        transport
            .stream_receive_window((15 * 1024 * 1024u32).into())
            .receive_window((64 * 1024 * 1024u32).into())
            .keep_alive_interval(Some(Duration::from_millis(heartbeat)));
        match options.congestion_controller.as_str() {
            "" | "cubic" => {}
            "bbr" => {
                transport.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
            }
            "new_reno" => {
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
        config.transport_config(Arc::new(transport));
        let mode = if options.udp_relay_mode == "quic" {
            RelayMode::Stream
        } else {
            RelayMode::Native
        };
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
                port: options.port,
            },
            server_name,
            uot: options.udp_over_stream.then_some(version),
            client: Client::new(
                config,
                parse_standard_uuid(&options.uuid).unwrap_or_default(),
                options.password,
                mode,
                options.max_udp_relay_packet_size,
            ),
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(quic::Stream, IpAddr)> {
        let session = self
            .client
            .session(self.addresses(config, resolver), &self.server_name)
            .await?;
        let remote = session.remote_ip();
        Ok((session.connect(target).await?, remote))
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<TuicAssociation> {
        if let Some(version) = self.uot {
            let (stream, _) = self.connect(&version.target(), config, resolver).await?;
            Ok(TuicAssociation::Uot(uot::Association::new(
                stream, version, address,
            )))
        } else {
            Ok(TuicAssociation::Native(
                self.client
                    .session(self.addresses(config, resolver), &self.server_name)
                    .await?
                    .associate()?,
            ))
        }
    }

    async fn addresses(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<impl Iterator<Item = SocketAddr>> {
        let addresses = config
            .lookup_proxy(&self.server.host, self.server.port, resolver)
            .await?;
        Ok(addresses
            .into_iter()
            .filter(|address| !config.listens_on(*address, true)))
    }
}

impl TuicAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Native(association) => association.send(address, payload).await,
            Self::Uot(association) => association.send(address, payload).await,
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Bytes)> {
        match self {
            Self::Native(association) => association.receive().await,
            Self::Uot(association) => {
                let (address, payload) = association.receive().await?;
                Ok((address, payload.into()))
            }
        }
    }
}
