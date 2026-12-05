use std::{
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::op::Message;
use reqwest::{
    Client, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::ACCEPT,
};
use url::{Host, Url};

use crate::{outbound::https_dns_config, tunnel::Target};

use super::{
    Bootstrap, DNS_TIMEOUT, MAX_DNS_PACKET, encrypted::UpstreamOptions, parse_response,
    route::Dialer,
};

mod h3;
mod routed;

enum Transport {
    Http(OnceLock<Result<Client, String>>),
    Http3(Box<h3::Client>),
}

pub(super) struct HttpServer {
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
    pub(super) fn parse(value: &str) -> io::Result<Self> {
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
            Transport::Http(OnceLock::new())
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
        if dialer.selector.is_direct() {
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

    fn target(&self) -> io::Result<Target> {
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
        client: &OnceLock<Result<Client, String>>,
        bootstrap: Option<&Arc<Bootstrap>>,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        let client = client
            .get_or_init(|| {
                self.build_client(bootstrap)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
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

    fn build_client(&self, bootstrap: Option<&Arc<Bootstrap>>) -> io::Result<Client> {
        let mut builder = Client::builder()
            .no_proxy()
            .timeout(DNS_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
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
