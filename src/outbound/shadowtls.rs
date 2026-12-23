use std::{io, path::Path};

use aws_lc_rs::hmac;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::tunnel::{shadowtls, shaped_tls};

use super::{tls, tls_fingerprint};

pub(crate) type Stream<Io = TcpStream> =
    Either<Io, Either<Box<shadowtls::V2Stream<Io>>, Box<shadowtls::v3::Stream<Io>>>>;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct ConfigOptions {
    pub version: i32,
    pub password: String,
}

impl ConfigOptions {
    pub(super) fn client(
        &self,
        server: &str,
        directory: &Path,
        tls: tls::Options<'_>,
        client_fingerprint: &str,
        tls_enabled: bool,
    ) -> io::Result<Option<Client>> {
        let version = match self.version {
            0 if !self.password.is_empty() => 2,
            0 => return Ok(None),
            supported @ 1..=3 => supported,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported ShadowTLS version",
                ));
            }
        };
        if !tls_enabled {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ShadowTLS requires TLS",
            ));
        }
        Ok(Some(Client::new(
            Options {
                version,
                password: &self.password,
                server,
                client_fingerprint,
                tls,
            },
            directory,
        )?))
    }
}

pub(super) struct Options<'a> {
    pub version: i32,
    pub password: &'a str,
    pub server: &'a str,
    pub client_fingerprint: &'a str,
    pub tls: tls::Options<'a>,
}

pub(super) enum Client {
    V1(tls::Client),
    V2(tls::Client, Box<hmac::Key>),
    V2Fingerprint(tls_fingerprint::ShadowV2Client, Box<hmac::Key>),
    V3(shadowtls::v3::Client, tls::PinGate),
}

impl Client {
    pub(super) fn new(options: Options<'_>, directory: &Path) -> io::Result<Self> {
        if !matches!(options.version, 1..=3) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported ShadowTLS version",
            ));
        }
        let default_alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        let alpn = options.tls.alpn.unwrap_or(&default_alpn);
        let profile = if options.version == 1 {
            None
        } else {
            tls_fingerprint::Profile::parse(options.client_fingerprint)?
        };
        let gate = tls::PinGate::new(options.tls.fingerprint);
        let gate = if options.version == 1 {
            gate
        } else {
            gate.with_client_fingerprint(options.client_fingerprint)
        };
        if options.version == 3 {
            let settings = shaped_tls::ClientSettings::new(
                tls::CertificateCheck::new(
                    options.tls.skip_cert_verify,
                    options.tls.name_cert_verify,
                    options.tls.fingerprint,
                )?,
                tls::client_credentials(
                    directory,
                    options.tls.certificate,
                    options.tls.private_key,
                )?,
            );
            let mut config = if profile.is_some_and(tls_fingerprint::Profile::tls12_only) {
                settings.config_tls12()?
            } else {
                settings.config(None)?
            };
            config.cert_decompressors.clear();
            config.cert_compressors.clear();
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
            return Ok(Self::V3(
                shadowtls::v3::Client::new(shadowtls::v3::Options {
                    name: options.server,
                    config,
                    password: options.password,
                })?,
                gate,
            ));
        }
        let tls_options = tls::Options {
            alpn: Some(alpn),
            ..options.tls
        };
        if let Some(profile) = profile {
            let client = tls_fingerprint::ShadowV2Client::new(
                options.server,
                directory,
                tls_options,
                profile,
            )?
            .with_pin(gate);
            let key = hmac::Key::new(
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                options.password.as_bytes(),
            );
            return Ok(Self::V2Fingerprint(client, Box::new(key)));
        }
        let profile = if options.version == 1 {
            tls_fingerprint::Profile::GoTls12
        } else {
            tls_fingerprint::Profile::Go
        };
        let config = tls_fingerprint::go_config(directory, &tls_options, profile)?;
        let client = tls::Client::with_config(options.server, config).with_pin(gate);
        if options.version == 1 {
            Ok(Self::V1(client))
        } else {
            let key = hmac::Key::new(
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                options.password.as_bytes(),
            );
            Ok(Self::V2(client, Box::new(key)))
        }
    }

    pub(super) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        socket: Io,
    ) -> io::Result<Stream<Io>> {
        let finished = || {
            crate::logging::print(
                crate::config::LogLevel::Debug,
                "[ShadowTLS] client handshake finished",
            )
        };
        match self {
            Self::V1(client) => {
                let (socket, _) = client.connect_stream(socket).await?.into_inner();
                finished();
                Ok(Either::Left(socket))
            }
            Self::V2(client, key) => {
                let handshake = shadowtls::V2Handshake::new(socket, key);
                let (handshake, tls) = client.connect_stream(handshake).await?.into_inner();
                finished();
                Ok(Either::Right(Either::Left(Box::new(
                    handshake.into_stream(tls)?,
                ))))
            }
            Self::V2Fingerprint(client, key) => {
                let handshake = shadowtls::V2Handshake::new(socket, key);
                let stream = client.connect(handshake).await?;
                finished();
                Ok(Either::Right(Either::Left(Box::new(stream))))
            }
            Self::V3(client, pin) => {
                pin.check()?;
                Ok(Either::Right(Either::Right(Box::new(
                    client.connect(socket).await?,
                ))))
            }
        }
    }
}
