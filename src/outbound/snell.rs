use std::{io, net::IpAddr, path::Path, sync::Arc};

use serde::Deserialize;
use tokio_util::{bytes::Bytes, either::Either};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        ProxyIo, Target, check_dialer_cycle, dial_server, dial_via_proxy,
        snell::{self, Pool, Version, obfs},
        statistics::make_id,
    },
};

use super::{Dialing, group::invalid, shadowtls, tls};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SnellOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    psk: String,
    userkey: String,
    version: u8,
    udp: bool,
    reuse: bool,
    mode: String,
    obfs_opts: serde_json::Value,
    client_fingerprint: String,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ShadowTlsObfsOptions {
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

enum SnellTransport {
    Obfs(obfs::Mode),
    Jls(super::jls::Client),
    ResTls(crate::tunnel::restls::Client),
    ShadowTls(Box<shadowtls::Client>),
}

impl SnellTransport {
    fn parse(options: &SnellOptions, directory: &Path, address: &str) -> io::Result<Self> {
        if options.obfs_opts.is_null() {
            return Ok(Self::Obfs(obfs::Mode::None));
        }
        let mode = options
            .obfs_opts
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if mode == "restls" {
            return Ok(Self::ResTls(super::restls::plugin(
                options.obfs_opts.clone(),
                &options.client_fingerprint,
            )?));
        }
        if mode == "jls" {
            return Ok(Self::Jls(super::jls::Client::parse(
                options.obfs_opts.clone(),
                &options.client_fingerprint,
            )?));
        }
        if mode == "shadow-tls" {
            let parsed: ShadowTlsObfsOptions = serde_json::from_value(options.obfs_opts.clone())
                .map_err(|error| invalid(format!("invalid Snell shadow-tls options: {error}")))?;
            if parsed.host.is_empty() {
                return Err(invalid("Snell shadow-tls requires host"));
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
            return Ok(Self::ShadowTls(Box::new(client)));
        }
        let obfs_options: obfs::Options = serde_json::from_value(options.obfs_opts.clone())
            .map_err(|error| invalid(format!("invalid Snell obfs options: {error}")))?;
        Ok(Self::Obfs(
            obfs_options.mode(super::scalar::dial_port(options.port), address)?,
        ))
    }

    async fn wrap<Io: ProxyIo + 'static>(
        &self,
        socket: Io,
    ) -> io::Result<snell::SecuredSocket<Io>> {
        match self {
            Self::Obfs(mode) => Ok(Either::Left(obfs::Socket::new(socket, mode.clone()))),
            Self::ShadowTls(client) => {
                Ok(Either::Right(Either::Left(client.connect(socket).await?)))
            }
            Self::Jls(client) => Ok(Either::Right(Either::Right(Either::Left(
                client.connect(socket).await?,
            )))),
            Self::ResTls(client) => Ok(Either::Right(Either::Right(Either::Right(
                client.connect(socket).await?,
            )))),
        }
    }
}

pub(crate) struct Snell {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    psk: Bytes,
    version: Version,
    user_key: Bytes,
    pool: Option<Arc<Pool>>,
    transport: SnellTransport,
}

impl Snell {
    pub fn new(options: SnellOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        // Go's net.JoinHostPort.
        let address = if options.server.contains(':') {
            format!("[{}]:{}", options.server, options.port)
        } else {
            format!("{}:{}", options.server, options.port)
        };
        // Checks and texts follow mihomo's `NewSnell`: transport options first.
        let transport = SnellTransport::parse(&options, directory, &address)?;
        let number = match options.version {
            0 => 1,
            5 => 4,
            version => version,
        };
        if options.userkey.len() > 255 {
            return Err(invalid(format!(
                "snell {address} userkey must be at most 255 bytes"
            )));
        }
        if !options.userkey.is_empty() && number != 6 {
            return Err(invalid(format!(
                "snell {address} userkey is only supported on version 6"
            )));
        }
        let version = match number {
            1 | 2 if options.udp => {
                return Err(invalid(format!("snell version {number} not support UDP")));
            }
            1 => Version::V1,
            2 => Version::V2,
            3 => Version::V3,
            4 => Version::V4,
            6 => {
                Version::v6_psk(&options.psk)
                    .map_err(|error| invalid(format!("snell {address} {error}")))?;
                if matches!(
                    transport,
                    SnellTransport::Obfs(obfs::Mode::Http { .. } | obfs::Mode::Tls { .. })
                ) {
                    let mode = options
                        .obfs_opts
                        .get("mode")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    return Err(invalid(format!(
                        "snell {address} version 6 does not support obfs mode {mode}"
                    )));
                }
                Version::v6_mode(&options.mode)
                    .map_err(|error| invalid(format!("snell {address} {error}")))?
            }
            _ => return Err(invalid(format!("snell version error: {number}"))),
        };
        if !options.mode.is_empty() && number != 6 {
            return Err(invalid(format!(
                "snell {address} mode is only supported on version 6"
            )));
        }
        let reuse = matches!(version, Version::V2)
            || options.reuse
                && matches!(
                    version,
                    Version::V4 | Version::V6 | Version::V6Unshaped | Version::V6Raw
                );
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
            psk: Bytes::from(options.psk),
            version,
            user_key: Bytes::from(options.userkey),
            pool: reuse.then(Arc::default),
            transport,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(snell::Stream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        snell::Stream::connect(
            Box::pin(self.open_socket(config, resolver)),
            self.psk.clone(),
            &self.version,
            &self.user_key,
            target,
            self.pool.clone(),
        )
        .await
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<snell::Association> {
        let (socket, _) = self.open_socket(config, resolver).await?;
        snell::Stream::associate(socket, self.psk.clone(), &self.version, &self.user_key).await
    }

    async fn open_socket(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(snell::Socket, IpAddr)> {
        if self.dialer_proxy.is_empty() {
            let (socket, remote) = dial_server(
                &self.server,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            Ok((Either::Left(self.transport.wrap(socket).await?), remote))
        } else {
            let (socket, remote) =
                dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                    .await?;
            Ok((
                Either::Right(Box::new(self.transport.wrap(socket).await?)),
                remote,
            ))
        }
    }
}
