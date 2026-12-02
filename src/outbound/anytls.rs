use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use tokio::io::DuplexStream;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, anytls, dial_endpoint, statistics::make_id, uot},
};

use super::{encode_socks_address, tls};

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
    certificate: String,
    private_key: String,
    udp: bool,
    client_metadata: String,
    idle_session_check_interval: i64,
    idle_session_timeout: i64,
    min_idle_session: i64,
    disable_reuse: bool,
}

pub(crate) struct AnyTls {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    password: [u8; 32],
    tls: tls::Client,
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
        let tls = tls::Client::new(
            if options.sni.is_empty() {
                &options.server
            } else {
                &options.sni
            },
            directory,
            tls::Options {
                skip_cert_verify: options.skip_cert_verify,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: options.alpn.as_deref(),
            },
        )?;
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
            tls,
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
            Ok((self.tls.connect(socket).await?, peer))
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
