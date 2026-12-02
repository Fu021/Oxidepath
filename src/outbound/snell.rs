use std::{io, net::IpAddr, sync::Arc};

use serde::Deserialize;
use tokio::net::TcpStream;
use tokio_util::bytes::Bytes;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        Target, dial_endpoint,
        snell::{self, Pool, Version, obfs},
        statistics::make_id,
    },
};

use super::group::invalid;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct SnellOptions {
    name: String,
    server: String,
    port: u16,
    psk: String,
    version: u8,
    udp: bool,
    reuse: bool,
    mode: String,
    obfs_opts: Option<obfs::Options>,
}

pub(crate) struct Snell {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    psk: Bytes,
    version: Version,
    pool: Option<Arc<Pool>>,
    obfs: obfs::Mode,
}

impl Snell {
    pub fn new(options: SnellOptions) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "Snell outbounds require a name, server and nonzero port",
            ));
        }
        let version = match options.version {
            0 | 1 if !options.udp => Version::V1,
            2 if !options.udp => Version::V2,
            3 => Version::V3,
            4 | 5 => Version::V4,
            6 if !(12..=255).contains(&options.psk.len()) => {
                return Err(invalid("Snell v6 requires a PSK of 12 to 255 bytes"));
            }
            6 => match options.mode.as_str() {
                "unshaped" => Version::V6Unshaped,
                "unsafe-raw" => Version::V6Raw,
                "" | "default" => Version::V6,
                _ => return Err(invalid("invalid Snell v6 mode")),
            },
            _ => return Err(invalid("unsupported Snell version or UDP mode")),
        };
        if options.version != 6 && !options.mode.is_empty() {
            return Err(invalid("Snell mode requires version 6"));
        }
        let obfs = options
            .obfs_opts
            .unwrap_or_default()
            .mode(options.port, options.version)?;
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
                port: options.port,
            },
            udp: options.udp,
            psk: Bytes::from(options.psk),
            version,
            pool: reuse.then(Arc::default),
            obfs,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(snell::Stream, IpAddr)> {
        snell::Stream::connect(
            dial_endpoint(&self.server, config, resolver),
            self.psk.clone(),
            &self.version,
            target,
            self.pool.clone(),
            &self.obfs,
        )
        .await
    }

    pub async fn associate(&self, socket: TcpStream) -> io::Result<snell::Association> {
        snell::Stream::associate(socket, self.psk.clone(), &self.version, &self.obfs).await
    }
}
