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

use super::{Bootstrap, DNS_TIMEOUT, MAX_DNS_PACKET, parse_response};

pub(super) struct HttpServer {
    endpoint: Url,
    port: u16,
    client: OnceLock<Result<Client, String>>,
}

impl PartialEq for HttpServer {
    fn eq(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
    }
}

impl Eq for HttpServer {}

impl HttpServer {
    pub(super) fn parse(value: &str) -> io::Result<Self> {
        let mut endpoint = Url::parse(value).map_err(io::Error::other)?;
        if endpoint.fragment().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP DNS upstream options are unsupported",
            ));
        }
        endpoint.set_query(None);
        let port = endpoint
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(Self {
            endpoint,
            port,
            client: OnceLock::new(),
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
        bootstrap: Option<&Arc<Bootstrap>>,
        request: &Message,
    ) -> io::Result<Message> {
        let client = self
            .client
            .get_or_init(|| {
                self.build_client(bootstrap)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
        let mut outgoing = request.clone();
        outgoing.metadata.id = 0;
        let encoded = URL_SAFE_NO_PAD.encode(outgoing.to_vec().map_err(io::Error::other)?);
        let mut url = self.endpoint.clone();
        url.query_pairs_mut().append_pair("dns", &encoded);
        let mut response = client
            .get(url)
            .header(ACCEPT, "application/dns-message")
            .send()
            .await
            .map_err(request_error)?;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(response.status().to_string()));
        }
        let mut packet = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_error)? {
            if chunk.len() > MAX_DNS_PACKET - packet.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP DNS upstream response exceeds 65535 bytes",
                ));
            }
            packet.extend_from_slice(&chunk);
        }
        let mut response = parse_response(&packet, &outgoing)?;
        response.metadata.id = request.metadata.id;
        Ok(response)
    }

    fn build_client(&self, bootstrap: Option<&Arc<Bootstrap>>) -> io::Result<Client> {
        let mut builder = Client::builder()
            .no_proxy()
            .timeout(DNS_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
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
