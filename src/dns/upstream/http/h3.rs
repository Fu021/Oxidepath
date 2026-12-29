use std::{io, net::SocketAddr, sync::Arc};

use axum::http::{Request, header::ACCEPT};
use hyper::body::{Buf, Bytes};
use quinn::{Connection, Endpoint, TransportConfig, crypto::rustls::QuicClientConfig};
use reqwest::dns::Resolve;
use tokio::{sync::Mutex, task::JoinHandle};
use url::{Host, Url};

use crate::{
    egress::network_generation,
    outbound::quic_dns_config,
    tunnel::{Target, quic},
};

use super::{
    super::quic::KEEP_ALIVE, Bootstrap, BootstrapResolver, Dialer, HttpServer, MAX_REDIRECTS,
    UpstreamOptions, check_size, check_status, redirect_target,
};

enum Outcome {
    Body(Vec<u8>),
    Redirect(Url),
}

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

pub(super) struct Client {
    config: quinn::ClientConfig,
    active: Mutex<Option<Arc<Session>>>,
}

struct Session {
    sender: Sender,
    connection: Connection,
    driver: JoinHandle<()>,
    _endpoint: Endpoint,
    network: usize,
}

impl Drop for Session {
    fn drop(&mut self) {
        // 先于 `h3` 关闭，免得它附上自己的原因文字。
        self.connection.close(0u32.into(), b"");
        self.driver.abort();
    }
}

impl Client {
    pub(super) fn new(options: &UpstreamOptions) -> io::Result<Self> {
        let tls = quic_dns_config("h3", options.skip_cert_verify, &options.name_cert_verify)?;
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0_u32.into())
            .keep_alive_interval(Some(KEEP_ALIVE));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            config,
            active: Mutex::new(None),
        })
    }

    pub(super) async fn probe_direct(
        &self,
        server: &HttpServer,
        bootstrap: Option<&Arc<Bootstrap>>,
    ) -> io::Result<()> {
        self.session(|| self.connect_direct(server, bootstrap))
            .await
            .map(|_| ())
    }

    pub(super) async fn probe_routed(
        &self,
        dialer: &Dialer<'_>,
        target: &Target,
    ) -> io::Result<()> {
        self.session(|| dialer.quic(&self.config, target))
            .await
            .map(|_| ())
    }

    pub(super) async fn exchange_direct(
        &self,
        server: &HttpServer,
        bootstrap: Option<&Arc<Bootstrap>>,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        self.exchange(url, || self.connect_direct(server, bootstrap))
            .await
    }

    pub(super) async fn exchange_routed(
        &self,
        dialer: &Dialer<'_>,
        target: Target,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        self.exchange(url, || dialer.quic(&self.config, &target))
            .await
    }

    pub(super) async fn exchange_over<D, SocketFuture>(
        &self,
        address: SocketAddr,
        server_name: &str,
        url: Url,
        socket: impl Fn() -> SocketFuture + Sync,
    ) -> io::Result<Vec<u8>>
    where
        D: quic::Datagram,
        SocketFuture: Future<Output = io::Result<D>> + Send,
    {
        self.exchange(url, || async {
            quic::connect_over(&self.config, address, server_name, socket().await?).await
        })
        .await
    }

    async fn exchange<Fut>(&self, mut url: Url, open: impl Fn() -> Fut) -> io::Result<Vec<u8>>
    where
        Fut: Future<Output = io::Result<(Endpoint, Connection)>>,
    {
        for _ in 0..=MAX_REDIRECTS {
            let request = Request::get(url.as_str())
                .header(ACCEPT, "application/dns-message")
                .body(())
                .map_err(io::Error::other)?;
            let (session, reused) = self.session(&open).await?;
            let result = session.exchange(request.clone(), &url).await;
            let result = if result.as_ref().is_err_and(transport_failure) {
                self.invalidate(&session).await;
                if reused {
                    let (session, _) = self.session(&open).await?;
                    let retry = session.exchange(request, &url).await;
                    if retry.as_ref().is_err_and(transport_failure) {
                        self.invalidate(&session).await;
                    }
                    retry
                } else {
                    result
                }
            } else {
                result
            };
            match result? {
                Outcome::Body(packet) => return Ok(packet),
                Outcome::Redirect(next) => {
                    if next.scheme() != url.scheme()
                        || next.host() != url.host()
                        || next.port_or_known_default() != url.port_or_known_default()
                    {
                        return Err(io::Error::other("cross-origin HTTP/3 DoH redirect"));
                    }
                    url = next;
                }
            }
        }
        Err(io::Error::other("too many DoH redirects"))
    }

    async fn invalidate(&self, failed: &Arc<Session>) {
        let mut active = self.active.lock().await;
        if active
            .as_ref()
            .is_some_and(|session| Arc::ptr_eq(session, failed))
        {
            active.take();
        }
    }

    async fn session<Fut>(&self, open: impl FnOnce() -> Fut) -> io::Result<(Arc<Session>, bool)>
    where
        Fut: Future<Output = io::Result<(Endpoint, Connection)>>,
    {
        let mut active = self.active.lock().await;
        if let Some(session) = &*active
            && session.connection.close_reason().is_none()
            && !session.driver.is_finished()
            && session.network == network_generation()
        {
            return Ok((Arc::clone(session), true));
        }
        active.take();
        let network = network_generation();
        let (endpoint, connection) = open().await?;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            driver.wait_idle().await;
        });
        let session = Arc::new(Session {
            sender,
            connection,
            driver,
            _endpoint: endpoint,
            network,
        });
        *active = Some(Arc::clone(&session));
        Ok((session, false))
    }

    async fn connect_direct(
        &self,
        server: &HttpServer,
        bootstrap: Option<&Arc<Bootstrap>>,
    ) -> io::Result<(Endpoint, Connection)> {
        if let Some(address) = server.address() {
            return quic::connect(&self.config, address, &address.ip().to_string()).await;
        }
        let Some(Host::Domain(host)) = server.endpoint.host() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let resolver = BootstrapResolver {
            bootstrap: Arc::clone(bootstrap.ok_or(io::ErrorKind::InvalidInput)?),
            port: server.port,
        };
        let addresses = resolver
            .resolve(host.parse().map_err(io::Error::other)?)
            .await
            .map_err(io::Error::other)?;
        let mut error = None;
        for address in addresses {
            match quic::connect(&self.config, address, host).await {
                Ok(connected) => return Ok(connected),
                Err(failure) => error = Some(failure),
            }
        }
        Err(error.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }
}

impl Session {
    async fn exchange(&self, request: Request<()>, base: &Url) -> io::Result<Outcome> {
        let mut stream = self
            .sender
            .clone()
            .send_request(request)
            .await
            .map_err(stream_error)?;
        stream.finish().await.map_err(stream_error)?;
        let response = stream.recv_response().await.map_err(stream_error)?;
        if let Some(next) = redirect_target(
            response.status(),
            response
                .headers()
                .get(axum::http::header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            base,
        ) {
            return next.map(Outcome::Redirect);
        }
        check_status(response.status())?;
        let mut packet = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.map_err(stream_error)? {
            let size = chunk.remaining();
            check_size(&packet, size)?;
            packet.extend_from_slice(&chunk.copy_to_bytes(size));
        }
        Ok(Outcome::Body(packet))
    }
}

fn transport_failure(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::ConnectionAborted
}

fn stream_error(error: h3::error::StreamError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}
