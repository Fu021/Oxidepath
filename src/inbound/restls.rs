use std::{io, sync::Arc};

use serde::Deserialize;
use tokio::{net::TcpStream, time::timeout};

use super::{HANDSHAKE_TIMEOUT, jls::relay, tunnel::parse_target};
use crate::{
    runtime::Snapshot,
    tunnel::{
        BoxedProxyStream, Target, inner,
        restls::{self, Config, Handshake},
    },
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct Options {
    pub enable: bool,
    dest: String,
    password: String,
    #[serde(default)]
    restls_script: String,
    #[serde(default)]
    min_record_len: i64,
    #[serde(default)]
    rate_limit: u64,
    #[serde(default)]
    proxy: String,
}

pub(super) struct Server {
    dest: Option<Target>,
    config: Option<Arc<Config>>,
    proxy: String,
    rate: u64,
}

impl Server {
    pub(super) fn new(options: Options) -> Self {
        let dest = parse_target(&options.dest).or_else(|| {
            if options.dest.parse::<std::net::Ipv6Addr>().is_ok() {
                Some(Target {
                    host: options.dest,
                    port: 443,
                })
            } else {
                parse_target(&format!("{}:443", options.dest))
            }
        });
        // As in mihomo, a malformed script fails on connection, not in -t.
        Self {
            dest,
            config: Config::new(
                &options.password,
                &options.restls_script,
                options.min_record_len,
            )
            .ok(),
            proxy: options.proxy,
            rate: options.rate_limit,
        }
    }

    pub(super) async fn accept(
        &self,
        socket: TcpStream,
        snapshot: &Snapshot,
    ) -> io::Result<Option<BoxedProxyStream>> {
        let config = self.config.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let dest = self.dest.clone().ok_or(io::ErrorKind::InvalidInput)?;
        let target = inner::connect(snapshot, &self.proxy, dest).await?;
        match timeout(
            HANDSHAKE_TIMEOUT,
            restls::accept(socket, Box::new(target), config),
        )
        .await??
        {
            Handshake::Authenticated(pipe) => Ok(Some(Box::new(pipe))),
            Handshake::Relay(mut socket, mut target) => {
                if self.rate == 0 {
                    tokio::io::copy_bidirectional(&mut socket, &mut target).await?;
                } else {
                    let (read, write) = socket.split();
                    let (up, down) = tokio::io::split(target);
                    tokio::try_join!(relay(read, down, self.rate), relay(up, write, self.rate))?;
                }
                Ok(None)
            }
        }
    }
}
