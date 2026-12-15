use std::{io, sync::Arc};

use quinn_jls::rustls::{self, pki_types::ServerName};
use serde::{Deserialize, Deserializer, de::Error};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{group::invalid, scalar::Scalar};
use crate::tunnel::jls::{self, Stream};

#[derive(Deserialize)]
struct Options {
    host: Scalar,
    username: Scalar,
    password: Scalar,
    alpn: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(super) struct Credentials {
    #[serde(deserialize_with = "text")]
    username: String,
    #[serde(deserialize_with = "text")]
    password: String,
}

fn text<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Scalar::deserialize(input)?.text().map_err(D::Error::custom)
}

pub(super) fn client(
    credentials: Option<&Credentials>,
    host: &str,
    alpn: Option<&[String]>,
    tls_enabled: bool,
) -> io::Result<Option<Client>> {
    let Some(c) = credentials else {
        return Ok(None);
    };
    if c.username.is_empty() && c.password.is_empty() {
        return Ok(None);
    }
    if !tls_enabled {
        return Err(invalid("JLS requires TLS"));
    }
    Client::new(
        host.to_owned(),
        c.username.clone(),
        c.password.clone(),
        alpn.map(<[_]>::to_vec),
    )
    .map(Some)
}

pub(super) struct Client {
    host: String,
    config: Arc<rustls::ClientConfig>,
}

impl Client {
    pub(super) fn parse(raw: serde_json::Value) -> io::Result<Self> {
        let opts: Options = serde_json::from_value(raw).map_err(invalid)?;
        Self::new(
            opts.host.text().map_err(invalid)?,
            opts.username.text().map_err(invalid)?,
            opts.password.text().map_err(invalid)?,
            opts.alpn,
        )
    }

    pub(super) fn new(
        host: String,
        username: String,
        password: String,
        alpn: Option<Vec<String>>,
    ) -> io::Result<Self> {
        if host.is_empty() || username.is_empty() || password.is_empty() {
            return Err(invalid("JLS requires host, username and password"));
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let hybrid = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        provider
            .kx_groups
            .retain(|group| group.name() != hybrid.name());
        provider.kx_groups.insert(0, hybrid);
        let roots = rustls::RootCertStore {
            roots: super::tls::active_roots().roots.clone(),
        };
        let mut config = rustls::ClientConfig::builder_with_details(
            Arc::new(provider),
            crate::ntp::time_provider(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(invalid)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        config.alpn_protocols = jls::alpn(alpn);
        config.jls_config = rustls::jls::JlsClientConfig::new(&password, &username);
        Ok(Self {
            host,
            config: Arc::new(config),
        })
    }

    pub(super) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        socket: Io,
    ) -> io::Result<Box<Stream<Io>>> {
        let name = ServerName::try_from(self.host.clone()).map_err(invalid)?;
        let tls = rustls::ClientConnection::new(self.config.clone(), name).map_err(invalid)?;
        let stream = Box::new(Stream::handshake(socket, tls.into()).await?);
        if !matches!(
            stream.get_ref().1.jls_authed,
            rustls::jls::JlsState::AuthSuccess(_)
        ) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }
}
