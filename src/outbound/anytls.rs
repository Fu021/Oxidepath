use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    hmac,
};
use serde::Deserialize;
use tokio::{
    io::{BufReader, DuplexStream},
    net::TcpStream,
};
use tokio_rustls::rustls::{DEFAULT_VERSIONS, client::Resumption, version::TLS12};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, anytls, dial_endpoint, shadowtls, shaped_tls, statistics::make_id, uot},
};

use super::{encode_socks_address, tls, tls_fingerprint};

const TLS_CIPHERTEXT_BUFFER_LEN: usize = 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct AnyTlsOptions {
    name: String,
    server: String,
    port: u16,
    password: String,
    alpn: Option<Vec<String>>,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    client_fingerprint: String,
    certificate: String,
    private_key: String,
    ech_opts: tls::EchOptions,
    shadow_tls_opts: ShadowTlsOptions,
    udp: bool,
    client_metadata: String,
    idle_session_check_interval: i64,
    idle_session_timeout: i64,
    min_idle_session: i64,
    disable_reuse: bool,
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
    ShadowTlsV1(tls::Client),
    ShadowTlsV2(tls::Client, Box<hmac::Key>),
    ShadowTlsV2Fingerprint(tls_fingerprint::ShadowV2Client, Box<hmac::Key>),
    ShadowTlsV3(shadowtls::v3::Client),
}

pub(crate) struct AnyTls {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    password: [u8; 32],
    transport: Transport,
    session: anytls::Client,
}

pub(crate) type AnyTlsAssociation = uot::Association<DuplexStream>;

impl AnyTls {
    pub fn new(options: AnyTlsOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS outbounds require a name, server and nonzero port",
            ));
        }
        let transport = Transport::new(&options, directory)?;
        let interval = |seconds: i64| {
            let seconds = u32::try_from(seconds).unwrap_or_default();
            Duration::from_secs(u64::from(if seconds > 5 { seconds } else { 30 }))
        };
        let session = anytls::Client::new(
            options.client_metadata,
            interval(options.idle_session_check_interval),
            interval(options.idle_session_timeout),
            usize::try_from(options.min_idle_session).unwrap_or_default(),
            options.disable_reuse,
        )?;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server: Target {
                host: options.server,
                port: options.port,
            },
            udp: options.udp,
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
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(DuplexStream, IpAddr)> {
        let mut destination = Vec::with_capacity(32);
        encode_socks_address(target, &mut destination)?;
        let connect = async {
            let socket = dial_endpoint(&self.server, config, resolver).await?;
            let peer = socket.peer_addr()?.ip().to_canonical();
            Ok((
                self.transport.connect(socket, config, resolver).await?,
                peer,
            ))
        };
        self.session
            .open(destination, &self.password, connect)
            .await
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<AnyTlsAssociation> {
        let version = uot::Version::V2;
        let (stream, _) = self.connect(&version.target(), config, resolver).await?;
        Ok(uot::Association::new(stream, version, address))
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
        let ech = options.ech_opts.parse(server)?;
        let profile = if version == 1 {
            None
        } else {
            tls_fingerprint::Profile::parse(&options.client_fingerprint)?
        };
        let default_alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        if version == 3 {
            let mut config = shaped_tls::ClientSettings::new(
                tls::CertificateCheck::new(
                    options.skip_cert_verify,
                    &options.name_cert_verify,
                    &options.fingerprint,
                )?,
                tls::client_credentials(directory, &options.certificate, &options.private_key)?,
            )
            .config(None)?;
            config.cert_decompressors.clear();
            config.cert_compressors.clear();
            let alpn = options.alpn.as_deref().unwrap_or(&default_alpn);
            if let Some(profile) = profile {
                tls_fingerprint::configure(
                    &mut config,
                    profile,
                    tls_fingerprint::Mode::ShadowTlsV3,
                );
            }
            if profile.is_none() || matches!(alpn, [protocol] if protocol == "http/1.1") {
                config.alpn_protocols = alpn
                    .iter()
                    .map(|protocol| protocol.as_bytes().to_vec())
                    .collect();
            }
            return Ok(Self::ShadowTlsV3(shadowtls::v3::Client::new(
                shadowtls::v3::Options {
                    name: server,
                    config,
                    password: &shadow.password,
                },
            )?));
        }
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: options
                .alpn
                .as_deref()
                .or_else(|| (version != 0).then_some(default_alpn.as_slice())),
        };
        if version == 0 {
            if let Some(profile) = profile {
                return Ok(Self::Fingerprint(tls_fingerprint::Client::new(
                    server,
                    directory,
                    tls_options,
                    profile,
                    ech,
                )?));
            }
            return match ech {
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
            };
        }
        if let Some(profile) = profile {
            let client =
                tls_fingerprint::ShadowV2Client::new(server, directory, tls_options, profile)?;
            let key = hmac::Key::new(
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                shadow.password.as_bytes(),
            );
            return Ok(Self::ShadowTlsV2Fingerprint(client, Box::new(key)));
        }
        let versions = if version == 1 {
            &[&TLS12]
        } else {
            DEFAULT_VERSIONS
        };
        let mut config = tls::client_config(directory, tls_options, versions)?;
        config.resumption = Resumption::disabled();
        let client = tls::Client::with_config(server, config)?;
        if version == 1 {
            Ok(Self::ShadowTlsV1(client))
        } else {
            let key = hmac::Key::new(
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                shadow.password.as_bytes(),
            );
            Ok(Self::ShadowTlsV2(client, Box::new(key)))
        }
    }

    async fn connect(
        &self,
        socket: TcpStream,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<anytls::Stream> {
        match self {
            Self::Tls(client) => {
                let socket = BufReader::with_capacity(TLS_CIPHERTEXT_BUFFER_LEN, socket);
                let stream = client.connect_stream(socket).await?;
                Ok(Either::Left(Either::Left(Box::new(stream))))
            }
            Self::Ech(client) => Ok(Either::Left(Either::Right(
                client.connect(socket, config, resolver).await?,
            ))),
            Self::Fingerprint(client) => Ok(Either::Right(Either::Right(Either::Right(Box::new(
                client.connect(socket, config, resolver).await?,
            ))))),
            Self::ShadowTlsV1(client) => {
                let (socket, _) = client.connect_stream(socket).await?.into_inner();
                Ok(Either::Left(Either::Right(Either::Left(socket))))
            }
            Self::ShadowTlsV2(client, key) => {
                let handshake = shadowtls::V2Handshake::new(socket, key);
                let (handshake, tls) = client.connect_stream(handshake).await?.into_inner();
                Ok(Either::Right(Either::Left(Box::new(
                    handshake.into_stream(tls)?,
                ))))
            }
            Self::ShadowTlsV2Fingerprint(client, key) => {
                let handshake = shadowtls::V2Handshake::new(socket, key);
                Ok(Either::Right(Either::Left(Box::new(
                    client.connect(handshake).await?,
                ))))
            }
            Self::ShadowTlsV3(client) => Ok(Either::Right(Either::Right(Either::Left(Box::new(
                client.connect(socket).await?,
            ))))),
        }
    }
}
