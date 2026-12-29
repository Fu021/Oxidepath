use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::op::Message;
use reqwest::{
    Client, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::ACCEPT,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
};
use url::{Host, Url};

use crate::{
    egress,
    outbound::https_dns_config,
    tunnel::{Target, go_http2, quic},
};

use super::{
    Bootstrap, DNS_TIMEOUT, MAX_DNS_PACKET, encrypted::UpstreamOptions, parse_response,
    route::Dialer,
};

mod h3;
mod routed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preferred {
    Http,
    Http3,
}

enum Transport {
    Http(Mutex<Option<CachedHttp>>),
    Http3(Box<h3::Client>),
    PreferHttp3 {
        http: Mutex<Option<CachedHttp>>,
        http3: Box<h3::Client>,
        choice: AsyncMutex<Option<Preferred>>,
    },
}

struct CachedHttp {
    network: usize,
    interface: Option<Arc<str>>,
    client: Result<Client, String>,
}

pub(crate) struct HttpServer {
    endpoint: Url,
    port: u16,
    options: UpstreamOptions,
    transport: Transport,
    routed: routed::Client,
}

impl PartialEq for HttpServer {
    fn eq(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint && self.options == other.options
    }
}

impl Eq for HttpServer {}

impl HttpServer {
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        Self::parse_with(value, false)
    }

    pub(super) fn parse_with(value: &str, prefer_h3: bool) -> io::Result<Self> {
        let mut endpoint = Url::parse(value).map_err(io::Error::other)?;
        let mut options = UpstreamOptions::parse(&endpoint)?;
        if prefer_h3 && endpoint.scheme() == "https" && !options.http3 {
            options.prefer_h3 = true;
        }
        endpoint.set_fragment(None);
        endpoint.set_query(None);
        let port = endpoint
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let transport = if options.http3 {
            Transport::Http3(Box::new(h3::Client::new(&options)?))
        } else if options.prefer_h3 {
            Transport::PreferHttp3 {
                http: Mutex::new(None),
                http3: Box::new(h3::Client::new(&options)?),
                choice: AsyncMutex::new(None),
            }
        } else {
            Transport::Http(Mutex::new(None))
        };
        Ok(Self {
            endpoint,
            port,
            options,
            transport,
            routed: routed::Client::default(),
        })
    }

    pub(super) fn address(&self) -> Option<SocketAddr> {
        match self.endpoint.host()? {
            Host::Ipv4(ip) => Some((ip, self.port).into()),
            Host::Ipv6(ip) => Some((ip, self.port).into()),
            Host::Domain(_) => None,
        }
    }

    pub(super) async fn exchange(
        &self,
        dialer: &Dialer<'_>,
        request: &Message,
    ) -> io::Result<Message> {
        if dialer.selector.is_direct() && !egress::uses_socket_options() {
            return Box::pin(self.exchange_direct(Some(dialer.bootstrap), request)).await;
        }
        let target = self.target()?;
        match &self.transport {
            Transport::Http(_) => {
                self.exchange_with(request, |url| {
                    self.routed.exchange(&self.options, dialer, target, url)
                })
                .await
            }
            Transport::Http3(client) => {
                self.exchange_with(request, |url| client.exchange_routed(dialer, target, url))
                    .await
            }
            Transport::PreferHttp3 { http3, choice, .. } => {
                let selected = self
                    .select_preferred(
                        choice,
                        Box::pin(http3.probe_routed(dialer, &target)),
                        Box::pin(self.probe_tls_routed(dialer, &target)),
                    )
                    .await?;
                let result = match selected {
                    Preferred::Http3 => {
                        self.exchange_with(request, |url| {
                            http3.exchange_routed(dialer, target, url)
                        })
                        .await
                    }
                    Preferred::Http => {
                        self.exchange_with(request, |url| {
                            self.routed.exchange(&self.options, dialer, target, url)
                        })
                        .await
                    }
                };
                if result.is_err() {
                    let mut guard = choice.lock().await;
                    if *guard == Some(selected) {
                        *guard = None;
                    }
                }
                result
            }
        }
    }

    pub(crate) fn uses_http3(&self) -> bool {
        matches!(self.transport, Transport::Http3(_))
    }

    pub(crate) async fn exchange_over<D, SocketFuture>(
        &self,
        address: SocketAddr,
        request: &Message,
        socket: impl Fn() -> SocketFuture + Sync,
    ) -> io::Result<Message>
    where
        D: quic::Datagram,
        SocketFuture: Future<Output = io::Result<D>> + Send,
    {
        let Transport::Http3(client) = &self.transport else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let target = self.target()?;
        self.exchange_with(request, |url| {
            client.exchange_over(address, &target.host, url, socket)
        })
        .await
    }

    pub(crate) async fn exchange_on(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        request: &Message,
    ) -> io::Result<Message> {
        if self.uses_http3() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let target = self.target()?;
        self.exchange_with(request, |url| {
            self.routed
                .exchange_on(&self.options, stream, &target.host, url)
        })
        .await
    }

    pub(super) async fn exchange_direct(
        &self,
        bootstrap: Option<&Arc<Bootstrap>>,
        request: &Message,
    ) -> io::Result<Message> {
        match &self.transport {
            Transport::Http(client) => {
                self.exchange_with(request, |url| self.exchange_http(client, bootstrap, url))
                    .await
            }
            Transport::Http3(client) => {
                self.exchange_with(request, |url| client.exchange_direct(self, bootstrap, url))
                    .await
            }
            Transport::PreferHttp3 {
                http,
                http3,
                choice,
            } => {
                let selected = self
                    .select_preferred(
                        choice,
                        Box::pin(http3.probe_direct(self, bootstrap)),
                        Box::pin(self.probe_tls_direct(bootstrap)),
                    )
                    .await?;
                let result = match selected {
                    Preferred::Http3 => {
                        self.exchange_with(request, |url| {
                            http3.exchange_direct(self, bootstrap, url)
                        })
                        .await
                    }
                    Preferred::Http => {
                        self.exchange_with(request, |url| self.exchange_http(http, bootstrap, url))
                            .await
                    }
                };
                if result.is_err() {
                    let mut guard = choice.lock().await;
                    if *guard == Some(selected) {
                        *guard = None;
                    }
                }
                result
            }
        }
    }

    async fn select_preferred(
        &self,
        choice: &AsyncMutex<Option<Preferred>>,
        quic: impl Future<Output = io::Result<()>>,
        tls: impl Future<Output = io::Result<()>>,
    ) -> io::Result<Preferred> {
        let mut guard = choice.lock().await;
        if let Some(selected) = *guard {
            return Ok(selected);
        }
        let selected = probe_preferred(quic, tls).await?;
        *guard = Some(selected);
        Ok(selected)
    }

    async fn probe_tls_direct(&self, bootstrap: Option<&Arc<Bootstrap>>) -> io::Result<()> {
        let target = self.target()?;
        let addresses: Vec<SocketAddr> = if let Some(address) = self.address() {
            vec![address]
        } else {
            let resolver = BootstrapResolver {
                bootstrap: Arc::clone(bootstrap.ok_or(io::ErrorKind::InvalidInput)?),
                port: self.port,
            };
            resolver
                .resolve(target.host.parse().map_err(io::Error::other)?)
                .await
                .map_err(io::Error::other)?
                .collect()
        };
        let stream = egress::connect(&addresses, None).await?;
        let client = self.routed.tls_client(&self.options, &target.host)?;
        let _ = client.connect_stream(stream).await?;
        Ok(())
    }

    async fn probe_tls_routed(&self, dialer: &Dialer<'_>, target: &Target) -> io::Result<()> {
        let stream = dialer.tcp(target).await?;
        let client = self.routed.tls_client(&self.options, &target.host)?;
        let _ = client.connect_stream(stream).await?;
        Ok(())
    }

    async fn exchange_with<Exchange, Fut>(
        &self,
        request: &Message,
        exchange: Exchange,
    ) -> io::Result<Message>
    where
        Exchange: FnOnce(Url) -> Fut,
        Fut: Future<Output = io::Result<Vec<u8>>>,
    {
        let mut outgoing = request.clone();
        outgoing.metadata.id = 0;
        let encoded = URL_SAFE_NO_PAD
            .encode(crate::dns::payload::encode_query(&outgoing).map_err(io::Error::other)?);
        let mut url = self.endpoint.clone();
        url.query_pairs_mut().append_pair("dns", &encoded);
        let packet = exchange(url).await?;
        let mut response = parse_response(&packet, &outgoing)?;
        response.metadata.id = request.metadata.id;
        Ok(response)
    }

    pub(crate) fn target(&self) -> io::Result<Target> {
        let host = match self.endpoint.host().ok_or(io::ErrorKind::InvalidInput)? {
            Host::Domain(host) => host.to_owned(),
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        Ok(Target {
            host,
            port: self.port,
        })
    }

    async fn exchange_http(
        &self,
        cache: &Mutex<Option<CachedHttp>>,
        bootstrap: Option<&Arc<Bootstrap>>,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        let interface = self
            .address()
            .and_then(|address| egress::interface(address.ip()));
        let network = egress::network_generation();
        let client = {
            let mut cache = cache.lock().unwrap();
            if cache
                .as_ref()
                .is_none_or(|cached| cached.network != network || cached.interface != interface)
            {
                let client = self
                    .build_client(bootstrap, interface.as_deref())
                    .map_err(|error| error.to_string());
                *cache = Some(CachedHttp {
                    network,
                    interface,
                    client,
                });
            }
            cache
                .as_ref()
                .unwrap()
                .client
                .clone()
                .map_err(io::Error::other)?
        };
        let mut response = client
            .get(url)
            .header(ACCEPT, "application/dns-message")
            .send()
            .await
            .map_err(request_error)?;
        check_status(response.status())?;
        let mut packet = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_error)? {
            check_size(&packet, chunk.len())?;
            packet.extend_from_slice(&chunk);
        }
        Ok(packet)
    }

    fn build_client(
        &self,
        bootstrap: Option<&Arc<Bootstrap>>,
        interface: Option<&str>,
    ) -> io::Result<Client> {
        let mut builder = go_http2::reqwest(Client::builder())
            .no_proxy()
            .timeout(DNS_TIMEOUT)
            .pool_idle_timeout(IDLE_TIMEOUT)
            .http2_keep_alive_interval(PING_INTERVAL)
            .http2_keep_alive_timeout(PING_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS));
        if let Some(interface) = interface {
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
            {
                builder = builder.interface(interface);
            }
            // The address of an interface also selects it as the way out.
            #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
            if let Some(server) = self.address() {
                let local = egress::interface_networks()
                    .into_iter()
                    .find(|(name, network)| {
                        let link_local = matches!(network, ipnet::IpNet::V6(network)
                            if network.addr().is_unicast_link_local());
                        name == interface
                            && network.addr().is_ipv4() == server.is_ipv4()
                            && !link_local
                    })
                    .map(|(_, network)| network.addr());
                builder = builder.local_address(local);
            }
        }
        if self.endpoint.scheme() == "https" {
            let tls_config = https_dns_config(
                self.options.skip_cert_verify,
                &self.options.name_cert_verify,
            )?;
            builder = builder.tls_backend_preconfigured(tls_config);
        }
        if self.address().is_none() {
            let bootstrap = bootstrap.ok_or(io::ErrorKind::InvalidInput)?;
            builder = builder.dns_resolver(Arc::new(BootstrapResolver {
                bootstrap: Arc::clone(bootstrap),
                port: self.port,
            }));
        }
        builder.build().map_err(request_error)
    }
}

const MAX_REDIRECTS: usize = 10;
/// 空闲连接保留多久。
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// 多久没有收到数据就以 PING 确认连接。
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(15);

fn redirect_target(
    status: StatusCode,
    location: Option<&str>,
    base: &Url,
) -> Option<io::Result<Url>> {
    if !matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        return None;
    }
    let Some(location) = location else {
        return Some(Err(io::Error::other(format!(
            "DoH redirect {status} missing Location header"
        ))));
    };
    let next = match base.join(location) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(url),
        Ok(_) => Err(io::Error::other("unsupported DoH redirect scheme")),
        Err(error) => Err(io::Error::other(error)),
    };
    Some(next)
}

fn check_status(status: StatusCode) -> io::Result<()> {
    if status != StatusCode::OK {
        return Err(io::Error::other(status.to_string()));
    }
    Ok(())
}

fn check_size(packet: &[u8], chunk_size: usize) -> io::Result<()> {
    if chunk_size > MAX_DNS_PACKET - packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP DNS upstream response exceeds 65535 bytes",
        ));
    }
    Ok(())
}

struct BootstrapResolver {
    bootstrap: Arc<Bootstrap>,
    port: u16,
}

impl Resolve for BootstrapResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let bootstrap = Arc::clone(&self.bootstrap);
        let port = self.port;
        Box::pin(async move {
            let addresses = bootstrap.addresses(name.as_str(), port).await?;
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn request_error(error: reqwest::Error) -> io::Error {
    io::Error::other(error.without_url())
}

async fn probe_preferred(
    quic: impl Future<Output = io::Result<()>>,
    tls: impl Future<Output = io::Result<()>>,
) -> io::Result<Preferred> {
    tokio::pin!(quic);
    tokio::pin!(tls);
    tokio::select! {
        quic_result = &mut quic => match quic_result {
            Ok(()) => Ok(Preferred::Http3),
            Err(quic_error) => match tls.await {
                Ok(()) => Ok(Preferred::Http),
                Err(_) => Err(quic_error),
            },
        },
        tls_result = &mut tls => match tls_result {
            Ok(()) => Ok(Preferred::Http),
            Err(tls_error) => match quic.await {
                Ok(()) => Ok(Preferred::Http3),
                Err(_) => Err(tls_error),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;

    #[tokio::test]
    async fn prefer_h3_selects_fastest_and_falls_back() {
        assert_eq!(
            probe_preferred(async { Ok(()) }, pending()).await.unwrap(),
            Preferred::Http3
        );
        assert_eq!(
            probe_preferred(pending(), async { Ok(()) }).await.unwrap(),
            Preferred::Http
        );
        assert_eq!(
            probe_preferred(async { Err(io::Error::other("no udp")) }, async { Ok(()) })
                .await
                .unwrap(),
            Preferred::Http
        );
        assert_eq!(
            probe_preferred(async { Ok(()) }, async { Err(io::Error::other("no tcp")) })
                .await
                .unwrap(),
            Preferred::Http3
        );
        assert!(
            probe_preferred(async { Err(io::Error::other("no udp")) }, async {
                Err(io::Error::other("no tcp"))
            })
            .await
            .is_err()
        );
    }

    #[test]
    fn redirect_target_resolves_relative_and_rejects_missing_location() {
        let base = Url::parse("https://127.0.0.1:8443/old?dns=abc").unwrap();
        assert!(redirect_target(StatusCode::OK, None, &base).is_none());
        let next = redirect_target(StatusCode::FOUND, Some("/dns-query?dns=abc"), &base)
            .unwrap()
            .unwrap();
        assert_eq!(next.as_str(), "https://127.0.0.1:8443/dns-query?dns=abc");
        let missing = redirect_target(StatusCode::TEMPORARY_REDIRECT, None, &base).unwrap();
        assert!(missing.is_err());
    }
}
