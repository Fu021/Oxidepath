use std::{collections::BTreeMap, fmt::Write, io, net::Ipv6Addr, path::Path};

use axum::http::{HeaderName, HeaderValue};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_util::either::Either;

use crate::tunnel::{BoxedProxyStream, Target, http::read_header, statistics::make_id};

use super::{
    Dialing,
    tls::{self, Stream},
};

const MAX_RESPONSE_HEADER: u64 = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct HttpOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    username: String,
    password: String,
    tls: bool,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    headers: BTreeMap<String, String>,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Http {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    headers: BTreeMap<String, String>,
    tls: Option<tls::Client>,
}

impl Http {
    pub fn new(options: HttpOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        for (name, value) in &options.headers {
            HeaderName::from_bytes(name.as_bytes()).map_err(invalid)?;
            HeaderValue::from_str(value).map_err(invalid)?;
        }
        if options.tls {
            tls::validate_fingerprint(&options.fingerprint)?;
        }
        let tls = options
            .tls
            .then(|| {
                tls::Client::new(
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
                        alpn: None,
                    },
                )
            })
            .transpose()?;
        let mut headers = options.headers;
        headers
            .entry("Proxy-Connection".into())
            .or_insert_with(|| "Keep-Alive".into());
        headers
            .entry("User-Agent".into())
            .or_insert_with(|| "Go-http-client/1.1".into());
        if !options.username.is_empty() && !options.password.is_empty() {
            let credentials = format!("{}:{}", options.username, options.password);
            headers.insert(
                "Proxy-Authorization".into(),
                format!("Basic {}", STANDARD.encode(credentials)),
            );
        }
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server: Target {
                host: options.server,
                port: super::scalar::dial_port(options.port),
            },
            dialing: options.dialing,
            dialer_proxy: options.dialer_proxy,
            headers,
            tls,
        })
    }

    pub async fn connect(
        &self,
        stream: TcpStream,
        target: &Target,
    ) -> io::Result<BufReader<Stream>> {
        let stream = match &self.tls {
            Some(tls) => tls.connect(stream).await?,
            None => Either::Left(stream),
        };
        self.handshake(stream, target).await
    }

    pub async fn connect_chained(
        &self,
        stream: BoxedProxyStream,
        target: &Target,
    ) -> io::Result<BoxedProxyStream> {
        let stream = match &self.tls {
            Some(tls) => Either::Right(tls.connect_stream(stream).await?),
            None => Either::Left(stream),
        };
        Ok(Box::new(self.handshake(stream, target).await?))
    }

    async fn handshake<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: Io,
        target: &Target,
    ) -> io::Result<BufReader<Io>> {
        let mut stream = BufReader::new(stream);
        let host = if target.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        };
        if host.is_empty()
            || host
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(invalid("invalid HTTP CONNECT host"));
        }
        let authority = format!("{host}:{}", target.port);
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\n");
        if !self.headers.contains_key("Host") {
            write!(&mut request, "Host: {authority}\r\n").unwrap();
        }
        for (name, value) in &self.headers {
            write!(&mut request, "{name}: {value}\r\n").unwrap();
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        let header = read_header(&mut stream, MAX_RESPONSE_HEADER).await?;
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut response = httparse::Response::new(&mut fields);
        if response.parse(&header).map_err(invalid)?.is_partial() {
            return Err(invalid("incomplete HTTP proxy response"));
        }
        if response.code != Some(200) {
            return Err(invalid(format!("HTTP CONNECT failed: {:?}", response.code)));
        }
        Ok(stream)
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
