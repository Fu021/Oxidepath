pub(crate) mod realm;

use std::{
    future, io, iter,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use hyper::header::HeaderValue;
use quinn::crypto::rustls::QuicClientConfig;
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio_rustls::rustls::{ClientConfig, pki_types::ServerName, version::TLS13};

use super::{
    Dialing, HealthHistory, datagram::hysteria2_socket, group::invalid, scalar::Scalar, tls,
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target, bbr, check_dialer_cycle,
        hysteria2::{
            Association, Client, Dialer, Obfuscation, PortHopping, ReceiveWindows, Session,
        },
        opening::Opening,
        quic,
        statistics::make_id,
    },
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Hysteria2Options {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    #[serde(deserialize_with = "range_argument")]
    ports: String,
    #[serde(deserialize_with = "range_argument")]
    hop_interval: String,
    password: String,
    sni: String,
    alpn: Vec<String>,
    ech_opts: tls::EchOptions,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    udp_mtu: usize,
    #[serde(deserialize_with = "handshake_timeout")]
    handshake_timeout: Option<Duration>,
    #[serde(deserialize_with = "bandwidth")]
    up: u64,
    #[serde(deserialize_with = "bandwidth")]
    down: u64,
    #[serde(deserialize_with = "congestion_window")]
    cwnd: i64,
    #[serde(deserialize_with = "bbr_profile")]
    bbr_profile: bbr::Profile,
    #[serde(deserialize_with = "receive_window")]
    initial_stream_receive_window: u64,
    #[serde(deserialize_with = "receive_window")]
    max_stream_receive_window: u64,
    #[serde(deserialize_with = "receive_window")]
    initial_connection_receive_window: u64,
    #[serde(deserialize_with = "receive_window")]
    max_connection_receive_window: u64,
    #[serde(rename = "udp")]
    _udp: bool,
    obfs: String,
    obfs_password: String,
    obfs_min_packet_size: i64,
    obfs_max_packet_size: i64,
    dialer_proxy: String,
    realm_opts: realm::Options,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Hysteria2 {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    upstream: Arc<Upstream>,
    client: Client,
}

struct Upstream {
    server: Target,
    password: HeaderValue,
    server_name: String,
    dialer: Dialer,
    tls: Tls,
    hopping: Option<PortHopping>,
    dialer_proxy: String,
    realm: Option<realm::Client>,
}

enum Tls {
    Standard(quinn::ClientConfig),
    Ech(Box<tls::EchClient>),
}

impl Hysteria2 {
    pub fn new(options: Hysteria2Options, directory: &Path) -> io::Result<Self> {
        let hopping = PortHopping::parse(&options.ports, &options.hop_interval)?;
        if super::scalar::optional_port(options.port) == 0 && hopping.is_none() {
            return Err(invalid("Hysteria2 outbounds require a port or ports"));
        }
        let realm = realm::Client::new(options.realm_opts, directory, hopping.is_some())?;
        let obfuscation = Obfuscation::new(
            &options.obfs,
            &options.obfs_password,
            options.obfs_min_packet_size,
            options.obfs_max_packet_size,
        )?;
        let server_name = if options.sni.is_empty() {
            options.server.clone()
        } else {
            options.sni
        };
        if !server_name.is_empty() {
            ServerName::try_from(server_name.as_str()).map_err(invalid)?;
        }
        let mut password = HeaderValue::from_str(&options.password)
            .map_err(|_| invalid("invalid Hysteria2 password header"))?;
        password.set_sensitive(true);
        tls::validate_fingerprint(&options.fingerprint)?;
        let default_alpn = ["h3".to_owned()];
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: Some(if options.alpn.is_empty() {
                &default_alpn
            } else {
                &options.alpn
            }),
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
            upstream: Arc::new(Upstream {
                server: Target {
                    host: options.server,
                    port: super::scalar::dial_port(options.port),
                },
                password,
                server_name,
                dialer: Dialer::new(
                    options.udp_mtu,
                    obfuscation,
                    options.up,
                    options.down,
                    options.cwnd,
                    options.bbr_profile,
                    ReceiveWindows::new(
                        options.initial_stream_receive_window,
                        options.initial_connection_receive_window,
                        options.max_stream_receive_window,
                        options.max_connection_receive_window,
                    ),
                )
                .with_dialing(options.dialing.datagram()),
                tls,
                hopping,
                dialer_proxy: options.dialer_proxy,
                realm,
            }),
            client: Client::new(options.handshake_timeout),
        })
    }

    pub fn server(&self) -> &Target {
        &self.upstream.server
    }

    pub fn dialer_proxy(&self) -> &str {
        &self.upstream.dialer_proxy
    }

    pub fn dialing(&self) -> &Dialing {
        self.upstream.dialer.dialing()
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(quic::Stream<Opening<quinn::SendStream>>, IpAddr)> {
        let session = self.session(config, resolver).await?;
        let remote = session.remote_ip();
        Ok((session.connect(target).await?, remote))
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        self.session(config, resolver).await?.associate()
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        // 在等待会话池的锁或正在握手的连接之前排除拨号环。
        check_dialer_cycle(&self.id)?;
        self.client
            .session(|| {
                let upstream = Arc::clone(&self.upstream);
                let owner = self.id.clone();
                let config = Arc::clone(config);
                let resolver = resolver.cloned();
                async move { upstream.connect(&owner, config, resolver).await }
            })
            .await
    }
}

impl Upstream {
    async fn connect(
        &self,
        owner: &str,
        config: Arc<Config>,
        resolver: Option<Arc<Resolver>>,
    ) -> io::Result<Session> {
        if let Some(realm) = &self.realm {
            let (address, socket) = realm
                .connect(owner, &self.dialer_proxy, &config, resolver.as_ref())
                .await?;
            let tls = self.tls.config(&config, resolver.as_deref()).await?;
            return self
                .dialer
                .connect(
                    iter::once((address, None)),
                    &tls,
                    &self.server_name,
                    &self.password,
                    |_| future::ready(Ok(Some(Arc::clone(&socket)))),
                )
                .await;
        }
        let addresses: Vec<_> = self
            .addresses(&config, resolver.as_deref())
            .await?
            .collect();
        let tls = self.tls.config(&config, resolver.as_deref()).await?;
        self.dialer
            .connect(
                addresses.into_iter(),
                &tls,
                &self.server_name,
                &self.password,
                |address| {
                    hysteria2_socket(
                        address,
                        owner,
                        &self.dialer_proxy,
                        &config,
                        resolver.as_ref(),
                        self.hopping.as_ref(),
                    )
                },
            )
            .await
    }

    async fn addresses(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<impl Iterator<Item = (SocketAddr, Option<PortHopping>)>> {
        let mut addresses = config
            .lookup_proxy(&self.server.host, self.server.port, resolver)
            .await?;
        if self.dialer_proxy.is_empty() {
            self.dialer.dialing().order_addresses(&mut addresses);
        }
        Ok(addresses.into_iter().map(|mut address| {
            if let Some(hopping) = &self.hopping {
                address.set_port(hopping.choose_port());
                // 原生套接字通过 QUIC 端点换端口。经前置代理时改由报文路径处理，
                // 让端点始终使用同一个逻辑对端，避免两边各选一次。
                let native = self.dialer_proxy.is_empty().then(|| hopping.clone());
                (address, native)
            } else {
                (address, None)
            }
        }))
    }
}

impl Tls {
    async fn config(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<quinn::ClientConfig> {
        match self {
            Self::Standard(config) => Ok(config.clone()),
            Self::Ech(client) => quic_config(client.config(config, resolver).await?),
        }
    }
}

fn quic_config(tls: ClientConfig) -> io::Result<quinn::ClientConfig> {
    let tls = QuicClientConfig::try_from(tls).map_err(invalid)?;
    Ok(quinn::ClientConfig::new(Arc::new(tls)))
}

pub(super) fn range_argument<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<String, Input::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Text(String),
        Number(i64),
        Unsigned(u64),
    }

    Ok(match Option::<Value>::deserialize(input)? {
        Some(Value::Text(value)) => value,
        Some(Value::Number(value)) => value.to_string(),
        Some(Value::Unsigned(value)) => value.to_string(),
        None => String::new(),
    })
}

fn handshake_timeout<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<Option<Duration>, Input::Error> {
    let Some(value) = Option::<Scalar>::deserialize(input)? else {
        return Ok(None);
    };
    let seconds = value
        .integer()
        .ok_or_else(|| Input::Error::custom("invalid Hysteria2 handshake timeout"))?;
    let nanos = seconds.wrapping_mul(1_000_000_000);
    Ok(u64::try_from(nanos)
        .ok()
        .filter(|&nanos| nanos != 0)
        .map(Duration::from_nanos))
}

fn receive_window<'de, Input: Deserializer<'de>>(input: Input) -> Result<u64, Input::Error> {
    match Option::<Scalar>::deserialize(input)? {
        Some(value) => value
            .unsigned()
            .ok_or_else(|| Input::Error::custom("invalid Hysteria2 receive window")),
        None => Ok(0),
    }
}

pub(super) fn congestion_window<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<i64, Input::Error> {
    match Option::<Scalar>::deserialize(input)? {
        Some(value) => value
            .integer()
            .ok_or_else(|| Input::Error::custom("invalid congestion window")),
        None => Ok(0),
    }
}

fn bbr_profile<'de, Input: Deserializer<'de>>(input: Input) -> Result<bbr::Profile, Input::Error> {
    Ok(match Option::<Scalar>::deserialize(input)? {
        Some(Scalar::Text(value)) => bbr::Profile::named(&value),
        _ => bbr::Profile::Standard,
    })
}

pub(crate) fn bandwidth<'de, Input: Deserializer<'de>>(input: Input) -> Result<u64, Input::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(|value| value.text().map(|text| bytes_per_second(&text)))
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(Input::Error::custom)
}

pub(super) fn bytes_per_second(value: &str) -> u64 {
    if let Ok(mbps) = value.parse::<i64>() {
        return u64::try_from(mbps)
            .unwrap_or_default()
            .wrapping_mul(1_000_000)
            / 8;
    }
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return 0;
    }
    let (magnitude, unit) = value.split_at(digits);
    let unit = unit.trim_start_matches([' ', '\t', '\n', '\r', '\x0c']);
    let (unit, divisor) = if let Some(unit) = unit.strip_suffix("bps") {
        (unit, 8)
    } else if let Some(unit) = unit.strip_suffix("Bps") {
        (unit, 1)
    } else {
        return 0;
    };
    let factor = match unit {
        "" => 1,
        "K" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => return 0,
    };
    magnitude
        .parse::<u64>()
        .unwrap_or(u64::MAX)
        .wrapping_mul(factor)
        / divisor
}
