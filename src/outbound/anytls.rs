use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::io::DuplexStream;
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, ProxyIo, Target, anytls, check_dialer_cycle, dial_endpoint_with,
        dial_via_proxy, statistics::make_id, uot,
    },
};

use super::{Dialing, encode_socks_address, scalar::Scalar, shadowtls, tls, tls_fingerprint};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct AnyTlsOptions {
    #[serde(deserialize_with = "text")]
    name: String,
    #[serde(deserialize_with = "text")]
    server: String,
    #[serde(deserialize_with = "integer")]
    port: i64,
    #[serde(deserialize_with = "text")]
    password: String,
    #[serde(default, deserialize_with = "protocols")]
    alpn: Option<Vec<String>>,
    #[serde(default)]
    sni: String,
    #[serde(default, deserialize_with = "flag")]
    skip_cert_verify: bool,
    #[serde(default)]
    name_cert_verify: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    client_fingerprint: String,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    ech_opts: tls::EchOptions,
    #[serde(default)]
    shadow_tls_opts: ShadowTlsOptions,
    #[serde(default)]
    jls_opts: Option<super::jls::Credentials>,
    #[serde(default)]
    restls_opts: super::restls::Settings,
    #[serde(default, deserialize_with = "flag")]
    udp: bool,
    #[serde(default, deserialize_with = "text")]
    client_metadata: String,
    #[serde(default, deserialize_with = "integer")]
    idle_session_check_interval: i64,
    #[serde(default, deserialize_with = "integer")]
    idle_session_timeout: i64,
    #[serde(default, deserialize_with = "integer")]
    min_idle_session: i64,
    #[serde(default, deserialize_with = "flag")]
    disable_reuse: bool,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

// A present null selects the field's zero value. Omitting a required key
// still fails during deserialization.
fn text<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(Scalar::text)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(D::Error::custom)
}

fn integer<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid AnyTLS integer")),
    }
}

fn flag<'de, D: Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flag {
        Bool(bool),
        Integer(i64),
        Unsigned(u64),
    }

    Ok(match Option::<Flag>::deserialize(input)? {
        Some(Flag::Bool(value)) => value,
        Some(Flag::Integer(value)) => value != 0,
        Some(Flag::Unsigned(value)) => value != 0,
        None => false,
    })
}

fn protocols<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Vec<String>>, D::Error> {
    Option::<Vec<Scalar>>::deserialize(input)?
        .map(|values| values.into_iter().map(Scalar::text).collect())
        .transpose()
        .map_err(D::Error::custom)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowTlsOptions {
    version: i32,
    password: String,
}

enum Transport {
    Tls(tls::Client),
    Fingerprint(tls_fingerprint::Client),
    Ech(Box<tls::EchClient>),
    ShadowTls(Box<shadowtls::Client>),
    Jls(super::jls::Client),
    ResTls(crate::tunnel::restls::Client),
}

pub(crate) struct AnyTls {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    password: [u8; 32],
    transport: Option<Transport>,
    session: anytls::Client,
}

pub(crate) type AnyTlsAssociation = uot::Association<DuplexStream>;

fn session_interval(seconds: i64) -> Duration {
    // The reference converts to a signed nanosecond duration before applying defaults.
    let nanos = seconds.wrapping_mul(1_000_000_000);
    if nanos > 5_000_000_000 {
        Duration::from_nanos(nanos as u64)
    } else {
        Duration::from_secs(30)
    }
}

impl AnyTls {
    pub fn new(options: AnyTlsOptions, directory: &Path) -> io::Result<Self> {
        // These values pass configuration checks but cannot supply a TLS server name.
        let transport = if options.server.is_empty()
            || (options.sni.is_empty() && options.server.bytes().all(|byte| byte.is_ascii_digit()))
        {
            None
        } else {
            Some(Transport::new(&options, directory)?)
        };
        let session = anytls::Client::new(
            options.client_metadata,
            session_interval(options.idle_session_check_interval),
            session_interval(options.idle_session_timeout),
            usize::try_from(options.min_idle_session).unwrap_or_default(),
            options.disable_reuse,
        );
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server: Target {
                host: options.server,
                // The reference narrows the parsed integer at the dialer boundary.
                port: options.port as u16,
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            password: digest(&SHA256, options.password.as_bytes())
                .as_ref()
                .try_into()
                .unwrap(),
            transport,
            session,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        direct_tcp: bool,
    ) -> io::Result<(anytls::ClientStream, IpAddr)> {
        let transport = self.transport.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let mut destination = Vec::with_capacity(32);
        encode_socks_address(target, &mut destination)?;
        check_dialer_cycle(&self.id)?;
        let connect = async {
            let dns = resolver.map(Arc::as_ref);
            if self.dialer_proxy.is_empty() {
                let (socket, peer) =
                    dial_endpoint_with(&self.server, config, dns, Some(&self.dialing)).await?;
                let stream = transport.connect(socket, config, dns).await?;
                Ok((Either::Left(stream), peer))
            } else {
                let (socket, peer) =
                    dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                        .await?;
                let stream: BoxedProxyStream =
                    Box::new(transport.connect(socket, config, dns).await?);
                Ok((Either::Right(stream), peer))
            }
        };
        self.session
            .open(destination, &self.password, connect, direct_tcp)
            .await
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<AnyTlsAssociation> {
        let version = uot::Version::V2;
        let (stream, _) = self
            .connect(&version.target(), config, resolver, false)
            .await?;
        Ok(uot::Association::new(stream.into_pipe(), version, address))
    }
}

impl Transport {
    fn new(options: &AnyTlsOptions, directory: &Path) -> io::Result<Self> {
        let shadow = &options.shadow_tls_opts;
        let version = match shadow.version {
            0 if !shadow.password.is_empty() => 2,
            supported @ 0..=3 => supported,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported AnyTLS ShadowTLS version",
                ));
            }
        };
        let server = if options.sni.is_empty() {
            &options.server
        } else {
            &options.sni
        };
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: options.alpn.as_deref(),
        };
        let restls =
            options
                .restls_opts
                .client(server, &options.client_fingerprint, tls_options, true)?;
        if let Some(client) =
            super::jls::client(options.jls_opts.as_ref(), server, tls_options.alpn, true)?
        {
            if version != 0 || restls.is_some() {
                return Err(super::group::invalid(
                    "security modes are mutually exclusive",
                ));
            }
            return Ok(Self::Jls(client));
        }
        if let Some(client) = restls {
            if version != 0 {
                return Err(super::group::invalid(
                    "security modes are mutually exclusive",
                ));
            }
            return Ok(Self::ResTls(client));
        }
        if version != 0 {
            return Ok(Self::ShadowTls(Box::new(shadowtls::Client::new(
                shadowtls::Options {
                    version,
                    password: &shadow.password,
                    server,
                    client_fingerprint: &options.client_fingerprint,
                    tls: tls_options,
                },
                directory,
            )?)));
        }
        let ech = options.ech_opts.parse(server)?;
        if let Some(profile) = tls_fingerprint::Profile::parse(&options.client_fingerprint)? {
            return Ok(Self::Fingerprint(tls_fingerprint::Client::new(
                server,
                directory,
                tls_options,
                profile,
                ech,
                false,
            )?));
        }
        match ech {
            Some(source) => Ok(Self::Ech(Box::new(tls::EchClient::new(
                server,
                directory,
                tls_options,
                source,
            )?))),
            None => Ok(Self::Tls(tls::Client::new_with_hybrid_share(
                server,
                directory,
                tls_options,
            )?)),
        }
    }

    async fn connect<Io: ProxyIo + 'static>(
        &self,
        socket: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<anytls::SecureStream<Io>> {
        match self {
            Self::Tls(client) => Ok(Either::Left(client.connect(socket).await?)),
            Self::Ech(client) => Ok(Either::Left(
                client.connect(socket, config, resolver).await?,
            )),
            Self::Jls(client) => Ok(Either::Right(Either::Right(Either::Right(Either::Right(
                Either::Left(client.connect(socket).await?),
            ))))),
            Self::ResTls(client) => Ok(Either::Right(Either::Right(Either::Right(Either::Right(
                Either::Right(client.connect(socket).await?),
            ))))),
            Self::Fingerprint(client) => {
                Ok(Either::Right(Either::Right(Either::Right(Either::Left(
                    Box::new(client.connect_stream(socket, config, resolver).await?),
                )))))
            }
            Self::ShadowTls(client) => match client.connect(socket).await? {
                Either::Left(socket) => Ok(Either::Left(Either::Left(socket))),
                Either::Right(Either::Left(stream)) => Ok(Either::Right(Either::Left(stream))),
                Either::Right(Either::Right(stream)) => {
                    Ok(Either::Right(Either::Right(Either::Left(stream))))
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_defaults_follow_signed_nanosecond_conversion() {
        for seconds in [-1, 0, 5, 9_223_372_037] {
            assert_eq!(session_interval(seconds), Duration::from_secs(30));
        }
        assert_eq!(session_interval(6), Duration::from_secs(6));
        for (seconds, nanos) in [
            (18_446_744_081, 7_290_448_384),
            (18_446_744_082, 8_290_448_384),
            (-18_446_744_066, 7_709_551_616),
        ] {
            assert_eq!(session_interval(seconds), Duration::from_nanos(nanos));
        }
    }
}
