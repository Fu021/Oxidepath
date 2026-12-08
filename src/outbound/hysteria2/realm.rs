use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};

use futures_util::{StreamExt, future, stream::FuturesUnordered};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Version,
    body::Bytes,
    client::conn::{http1, http2},
    header::{self, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime};
use serde::Deserialize;
use tokio_rustls::rustls::{ClientConfig, DEFAULT_VERSIONS};
use tokio_util::{either::Either, task::AbortOnDropHandle};
use url::{Position, Url};

use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{Policy, group::invalid, tls},
    tunnel::{BoxedProxyStream, Network, Target, dial_via_proxy, select_dialer},
};

use crate::tunnel::hysteria2::realm::{ConnectionInfo, LocalSocket};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    enable: bool,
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
}

pub(super) struct Client {
    url: String,
    token: String,
    id: String,
    stun: Vec<String>,
    sni: String,
    tls: ClientConfig,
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
        let tls = tls::client_config(
            directory,
            tls::Options {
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
            DEFAULT_VERSIONS,
        )?;
        Ok(Some(Self {
            url: options.server_url,
            token: options.token,
            id: options.realm_id,
            stun: options.stun_servers,
            sni: options.sni,
            tls,
        }))
    }

    pub async fn connect(
        &self,
        owner: &str,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(SocketAddr, Arc<dyn AsyncUdpSocket>)> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for server in &self.stun {
            let addresses = resolve_stun(server, config, resolver.map(Arc::as_ref)).await?;
            for address in addresses {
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
        let remote = self
            .request(&local, owner, dialer, config, resolver)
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

    async fn request(
        &self,
        payload: &ConnectionInfo,
        owner: &str,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<ConnectionInfo> {
        let mut url = Url::parse(&self.url).map_err(invalid)?;
        url.path_segments_mut()
            .map_err(|()| invalid("invalid Realm control URL"))?
            .pop_if_empty()
            .extend(["v1", &self.id, "connect"]);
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
        let stream: BoxedProxyStream = if dialer.is_empty() {
            let addresses = config
                .lookup_proxy(&host, target.port, resolver.map(Arc::as_ref))
                .await?;
            Box::new(egress::connect(&addresses, None).await?)
        } else {
            dial_via_proxy(owner, dialer, &target, config, resolver)
                .await?
                .0
        };
        let (stream, h2) = match url.scheme() {
            "http" => (Either::Left(stream), false),
            "https" => {
                let name = if self.sni.is_empty() {
                    &host
                } else {
                    &self.sni
                };
                let client = tls::Client::with_config(name, self.tls.clone())?;
                let stream = client.connect_stream(stream).await?;
                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                (Either::Right(stream), h2)
            }
            _ => return Err(invalid("Realm control URL requires HTTP or HTTPS")),
        };
        let uri = if h2 {
            url.as_str()
        } else {
            &url[Position::BeforePath..Position::AfterQuery]
        };
        let mut request = Request::post(uri)
            .header(
                header::HOST,
                &url[Position::BeforeHost..Position::AfterPort],
            )
            .header(header::CONTENT_TYPE, "application/json");
        if !self.token.is_empty() {
            let mut token =
                HeaderValue::from_str(&format!("Bearer {}", self.token)).map_err(invalid)?;
            token.set_sensitive(true);
            request = request.header(header::AUTHORIZATION, token);
        }
        let payload = serde_json::to_vec(payload).map_err(io::Error::other)?;
        let mut request = request
            .body(Full::new(Bytes::from(payload)))
            .map_err(invalid)?;
        let stream = TokioIo::new(stream);
        let (response, _driver) = if h2 {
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
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "Realm control returned HTTP {}",
                response.status()
            )));
        }
        let body = Limited::new(response.into_body(), 64 * 1024)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        serde_json::from_slice(&body).map_err(io::Error::other)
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
