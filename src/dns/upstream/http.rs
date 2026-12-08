use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::op::Message;
use reqwest::{
    Client, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::ACCEPT,
};
use tokio::io::{AsyncRead, AsyncWrite};
use url::{Host, Url};

use crate::{
    egress,
    outbound::https_dns_config,
    tunnel::{Target, quic},
};

use super::{
    Bootstrap, DNS_TIMEOUT, MAX_DNS_PACKET, encrypted::UpstreamOptions, parse_response,
    route::Dialer,
};

mod h3;
mod routed;

enum Transport {
    Http(Mutex<Option<CachedHttp>>),
    Http3(Box<h3::Client>),
}

struct CachedHttp {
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
        let mut endpoint = Url::parse(value).map_err(io::Error::other)?;
        let options = UpstreamOptions::parse(&endpoint)?;
        endpoint.set_fragment(None);
        endpoint.set_query(None);
        let port = endpoint
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let transport = if options.http3 {
            Transport::Http3(Box::new(h3::Client::new(&options)?))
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
            return self.exchange_direct(Some(dialer.bootstrap), request).await;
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
        self.exchange_with(request, |url| async {
            match &self.transport {
                Transport::Http(client) => self.exchange_http(client, bootstrap, url).await,
                Transport::Http3(client) => client.exchange_direct(self, bootstrap, url).await,
            }
        })
        .await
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
        let encoded = URL_SAFE_NO_PAD.encode(outgoing.to_vec().map_err(io::Error::other)?);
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
        #[cfg(target_os = "linux")]
        let interface = self
            .address()
            .and_then(|address| egress::interface(address.ip()));
        #[cfg(not(target_os = "linux"))]
        let interface = None;
        let client = {
            let mut cache = cache.lock().unwrap();
            if cache
                .as_ref()
                .is_none_or(|cached| cached.interface != interface)
            {
                let client = self
                    .build_client(bootstrap, interface.as_deref())
                    .map_err(|error| error.to_string());
                *cache = Some(CachedHttp { interface, client });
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
        let mut builder = Client::builder()
            .no_proxy()
            .timeout(DNS_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        #[cfg(target_os = "linux")]
        if let Some(interface) = interface {
            builder = builder.interface(interface);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = interface;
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
            let addresses = bootstrap.addresses(name.as_str(), port).await;
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "HTTP DNS server could not be resolved",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn request_error(error: reqwest::Error) -> io::Error {
    io::Error::other(error.without_url())
}
