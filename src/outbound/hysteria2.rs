use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use hyper::header::HeaderValue;
use serde::{Deserialize, Deserializer};
use tokio_rustls::rustls::{pki_types::ServerName, version::TLS13};

use super::{HealthHistory, group::invalid, tls};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target,
        hysteria2::{Association, Client, Obfuscation, PortHopping},
        quic,
        statistics::make_id,
    },
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Hysteria2Options {
    name: String,
    server: String,
    port: u16,
    #[serde(deserialize_with = "range_argument")]
    ports: String,
    #[serde(deserialize_with = "range_argument")]
    hop_interval: String,
    password: String,
    sni: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    udp_mtu: usize,
    #[serde(rename = "udp")]
    _udp: bool,
    obfs: String,
    obfs_password: String,
    obfs_min_packet_size: i64,
    obfs_max_packet_size: i64,
}

pub(crate) struct Hysteria2 {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    password: HeaderValue,
    server_name: String,
    client: Client,
    hopping: Option<PortHopping>,
}

impl Hysteria2 {
    pub fn new(options: Hysteria2Options, directory: &Path) -> io::Result<Self> {
        let hopping = PortHopping::parse(&options.ports, &options.hop_interval)?;
        if options.name.is_empty()
            || options.server.is_empty()
            || options.port == 0 && hopping.is_none()
        {
            return Err(invalid(
                "Hysteria2 outbounds require a name, server and port or ports",
            ));
        }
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
        ServerName::try_from(server_name.as_str()).map_err(invalid)?;
        let mut password = HeaderValue::from_str(&options.password)
            .map_err(|_| invalid("invalid Hysteria2 password header"))?;
        password.set_sensitive(true);
        let mut tls = tls::client_config(
            directory,
            tls::Options {
                skip_cert_verify: options.skip_cert_verify,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: Some(&options.alpn),
            },
            &[&TLS13],
        )?;
        if tls.alpn_protocols.is_empty() {
            tls.alpn_protocols.push(b"h3".to_vec());
        }
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(invalid)?;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: options.port,
            },
            password,
            server_name,
            client: Client::new(tls, options.udp_mtu, obfuscation),
            hopping,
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
            .session(
                self.addresses(config, resolver),
                &self.server_name,
                &self.password,
            )
            .await?;
        let remote = session.remote_ip();
        Ok((session.connect(target).await?, remote))
    }

    pub async fn associate(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<Association> {
        self.client
            .session(
                self.addresses(config, resolver),
                &self.server_name,
                &self.password,
            )
            .await?
            .associate()
    }

    async fn addresses(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<impl Iterator<Item = (SocketAddr, Option<PortHopping>)>> {
        let addresses = config
            .lookup_proxy(&self.server.host, self.server.port, resolver)
            .await?;
        Ok(addresses.into_iter().filter_map(|mut address| {
            if let Some(hopping) = &self.hopping {
                let hopping = hopping.allowed(|port| {
                    !config.listens_on(SocketAddr::new(address.ip(), port), true)
                })?;
                address.set_port(hopping.choose_port());
                Some((address, Some(hopping)))
            } else {
                (!config.listens_on(address, true)).then_some((address, None))
            }
        }))
    }
}

fn range_argument<'de, Input: Deserializer<'de>>(input: Input) -> Result<String, Input::Error> {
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
