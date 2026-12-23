use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use futures_util::{StreamExt, future, stream::FuturesUnordered};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Version,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header::{self, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime};
use rustls_shaped::ClientConfig;
use serde::Deserialize;
use tokio_util::{either::Either, task::AbortOnDropHandle};
use url::{Position, Url};

use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{Policy, group::invalid, tls, tls_fingerprint},
    tunnel::{BoxedProxyStream, Network, Target, dial_via_proxy, select_dialer},
};

use crate::tunnel::hysteria2::realm::{ConnectionInfo, LocalSocket};

#[derive(Default, Deserialize, Hash)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    pub enable: bool,
    server_url: String,
    token: String,
    realm_id: String,
    stun_servers: Vec<String>,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    alpn: Vec<String>,
    proxy: String,
}

pub(crate) struct Client {
    url: String,
    pub token: String,
    id: String,
    stun: Vec<String>,
    sni: String,
    tls: Arc<ClientConfig>,
    pub proxy: String,
}

#[derive(Clone, Copy)]
pub(crate) struct Route<'a> {
    pub owner: &'a str,
    pub dialer: &'a str,
    pub config: &'a Arc<Config>,
    pub resolver: Option<&'a Arc<Resolver>>,
}

pub(crate) struct Reply {
    pub body: Incoming,
    pub driver: AbortOnDropHandle<()>,
}

impl Reply {
    pub async fn json<T: serde::de::DeserializeOwned>(self) -> io::Result<T> {
        let Self {
            body,
            driver: _driver,
        } = self;
        let body = Limited::new(body, 64 * 1024)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        serde_json::from_slice(&body).map_err(io::Error::other)
    }
}

impl Client {
    pub fn new(options: Options, directory: &Path, port_hopping: bool) -> io::Result<Option<Self>> {
        if !options.enable {
            return Ok(None);
        }
        if port_hopping {
            return Err(invalid("Realm and port hopping are mutually exclusive"));
        }
        if options.server_url.is_empty() {
            return Err(invalid("Realm control server URL is required"));
        }
        let default_alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        tls::validate_fingerprint(&options.fingerprint)?;
        let tls = tls_fingerprint::go_config(
            directory,
            &tls::Options {
                skip_cert_verify: options.skip_cert_verify,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: Some(if options.alpn.is_empty() {
                    &default_alpn
                } else {
                    &options.alpn
                }),
            },
            tls_fingerprint::Profile::Go,
        )?;
        Ok(Some(Self {
            url: options.server_url,
            token: options.token,
            id: options.realm_id,
            stun: options.stun_servers,
            sni: options.sni,
            tls,
            proxy: options.proxy,
        }))
    }

    pub fn listener(options: Options, directory: &Path) -> io::Result<Option<Self>> {
        if options.enable && (options.realm_id.is_empty() || options.stun_servers.is_empty()) {
            return Err(invalid("Realm listeners require realm-id and stun-servers"));
        }
        Self::new(options, directory, false)
    }

    pub async fn stun_servers(&self, route: Route<'_>) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = Vec::new();
        for server in &self.stun {
            addresses
                .extend(resolve_stun(server, route.config, route.resolver.map(Arc::as_ref)).await?);
        }
        Ok(addresses)
    }

    pub async fn connect(
        &self,
        owner: &str,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(SocketAddr, Arc<dyn AsyncUdpSocket>)> {
        let route = Route {
            owner,
            dialer,
            config,
            resolver,
        };
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for address in self.stun_servers(route).await? {
            if !dialer.is_empty() {
                let target = Target {
                    host: address.ip().to_string(),
                    port: address.port(),
                };
                let route = select_dialer(config, dialer, &target, Network::Udp)?;
                if !route.udp || !matches!(route.policy, Policy::Direct | Policy::Compatible) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Hysteria2 Realm UDP requires a direct socket",
                    ));
                }
            }
            if address.is_ipv4() {
                v4.push(address);
            } else {
                v6.push(address);
            }
        }

        let (v4, v6) = future::join(LocalSocket::discover(&v4), LocalSocket::discover(&v6)).await;
        let mut failure = io::ErrorKind::AddrNotAvailable.into();
        let mut sockets = Vec::new();
        for result in [v4, v6] {
            match result {
                Ok(socket) => sockets.push(socket),
                Err(error) if error.kind() != io::ErrorKind::AddrNotAvailable => failure = error,
                Err(_) => {}
            }
        }
        if sockets.is_empty() {
            return Err(failure);
        }

        let local = ConnectionInfo::new(
            sockets
                .iter()
                .flat_map(|socket| socket.addresses.iter().copied())
                .collect(),
        );
        let remote: ConnectionInfo = self
            .request(
                route,
                Method::POST,
                &["connect"],
                &self.token,
                Some(serde_json::to_vec(&local)?),
            )
            .await
            // An unknown realm may appear later, so unlike an unknown host this is worth a retry.
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => io::Error::other(error),
                _ => error,
            })?
            .json()
            .await?;
        let metadata = remote.metadata()?;
        let mut attempts: FuturesUnordered<_> = sockets
            .into_iter()
            .map(|socket| socket.punch(remote.addresses.clone(), metadata))
            .collect();
        while let Some(result) = attempts.next().await {
            match result {
                Ok((socket, address)) => {
                    return Ok((address, TokioRuntime.wrap_udp_socket(socket.into_std()?)?));
                }
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    pub async fn request(
        &self,
        route: Route<'_>,
        method: Method,
        path: &[&str],
        token: &str,
        payload: Option<Vec<u8>>,
    ) -> io::Result<Reply> {
        let mut url = Url::parse(&self.url).map_err(invalid)?;
        let https = match url.scheme() {
            "http" => false,
            "https" => true,
            _ => return Err(invalid("Realm control URL requires HTTP or HTTPS")),
        };
        url.path_segments_mut()
            .map_err(|()| invalid("invalid Realm control URL"))?
            .pop_if_empty()
            .extend(["v1", &self.id])
            .extend(path.iter().copied());
        let host = match url
            .host()
            .ok_or_else(|| invalid("Realm control URL requires a host"))?
        {
            url::Host::Ipv6(ip) => ip.to_string(),
            host => host.to_string(),
        };
        let target = Target {
            host: host.clone(),
            port: url
                .port_or_known_default()
                .ok_or_else(|| invalid("invalid Realm control URL port"))?,
        };
        let stream: BoxedProxyStream = if route.dialer.is_empty() {
            let addresses = route
                .config
                .lookup_proxy(&host, target.port, route.resolver.map(Arc::as_ref))
                .await?;
            Box::new(egress::connect(&addresses, None).await?)
        } else {
            dial_via_proxy(
                route.owner,
                route.dialer,
                &target,
                route.config,
                route.resolver,
            )
            .await?
            .0
        };
        let (stream, h2) = if https {
            let name = if self.sni.is_empty() {
                &host
            } else {
                &self.sni
            };
            let client = tls::Client::with_config(name, Arc::clone(&self.tls));
            let stream = client.connect_stream(stream).await?;
            let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            (Either::Right(stream), h2)
        } else {
            (Either::Left(stream), false)
        };
        let uri = if h2 {
            url.as_str()
        } else {
            &url[Position::BeforePath..Position::AfterQuery]
        };
        let mut request = Request::builder().method(method).uri(uri).header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        );
        if payload.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        } else if path == ["events"] {
            request = request.header(header::ACCEPT, "text/event-stream");
        }
        if !token.is_empty() {
            let mut token = HeaderValue::from_str(&format!("Bearer {token}")).map_err(invalid)?;
            token.set_sensitive(true);
            request = request.header(header::AUTHORIZATION, token);
        }
        let mut request = request
            .body(Full::new(Bytes::from(payload.unwrap_or_default())))
            .map_err(invalid)?;
        let stream = TokioIo::new(stream);
        let (response, driver) = if h2 {
            *request.version_mut() = Version::HTTP_2;
            let (mut sender, connection) = http2::handshake(TokioExecutor::new(), stream)
                .await
                .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = connection.await;
            }));
            (
                sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?,
                driver,
            )
        } else {
            let (mut sender, connection) =
                http1::handshake(stream).await.map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = connection.await;
            }));
            (
                sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?,
                driver,
            )
        };
        let status = response.status();
        if !status.is_success() {
            let kind = match status.as_u16() {
                401 => io::ErrorKind::PermissionDenied,
                404 => io::ErrorKind::NotFound,
                409 => io::ErrorKind::AlreadyExists,
                _ => io::ErrorKind::Other,
            };
            return Err(io::Error::new(
                kind,
                format!("Realm control returned HTTP {status}"),
            ));
        }
        Ok(Reply {
            body: response.into_body(),
            driver,
        })
    }
}

async fn resolve_stun(
    server: &str,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = server.parse::<SocketAddr>() {
        return Ok(vec![address]);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, 3478)]);
    }
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().map_err(invalid)?),
        None => (server, 3478),
    };
    config.lookup_proxy(host, port, resolver).await
}
