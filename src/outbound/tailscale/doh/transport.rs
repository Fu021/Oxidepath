//! One idle HTTP/1.1 connection or a multiplexed HTTP/2 session per resolver.
use std::{
    io,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header::{ACCEPT, CONTENT_TYPE, HOST, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::aws_lc_rs, pki_types::ServerName, version::TLS13},
};
use tokio_util::task::AbortOnDropHandle;
use url::Position;

use super::{Client, Forwarder};
use crate::{
    outbound::tls::SYSTEM_ROOTS,
    tunnel::{BoxedProxyStream, go_http2},
};

const MEDIA_TYPE: &str = "application/dns-message";
const IDLE: Duration = Duration::from_secs(10);

static TLS: LazyLock<Result<Arc<ClientConfig>, String>> = LazyLock::new(|| {
    let mut config = ClientConfig::builder_with_details(
        Arc::new(aws_lc_rs::default_provider()),
        crate::ntp::time_provider(),
    )
    .with_protocol_versions(&[&TLS13])
    .map_err(|error| error.to_string())?
    .with_root_certificates(Arc::new(SYSTEM_ROOTS.clone()))
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
});

enum Sender {
    H1(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

pub(super) struct Session {
    sender: Sender,
    driver: Arc<AbortOnDropHandle<()>>,
    last_used: Arc<Mutex<Instant>>,
}

impl Session {
    fn new(
        sender: Sender,
        connection: impl Future<Output = hyper::Result<()>> + Send + 'static,
    ) -> Self {
        let last_used = Arc::new(Mutex::new(Instant::now()));
        let used = last_used.clone();
        let idle = async move {
            loop {
                let due = *used.lock().unwrap() + IDLE;
                if due <= Instant::now() {
                    return;
                }
                sleep_until(due).await;
            }
        };
        let driver = tokio::spawn(async move {
            tokio::select! {
                _ = connection => {}
                () = idle => {}
            }
        });
        Self {
            sender,
            driver: Arc::new(AbortOnDropHandle::new(driver)),
            last_used,
        }
    }

    fn share(&self) -> Option<Self> {
        match &self.sender {
            Sender::H1(_) => None,
            Sender::H2(sender) => Some(Self {
                sender: Sender::H2(sender.clone()),
                driver: self.driver.clone(),
                last_used: self.last_used.clone(),
            }),
        }
    }

    async fn send(&mut self, request: Request<Full<Bytes>>) -> hyper::Result<Response<Incoming>> {
        *self.last_used.lock().unwrap() = Instant::now();
        match &mut self.sender {
            Sender::H1(sender) => {
                sender.ready().await?;
                sender.send_request(request).await
            }
            Sender::H2(sender) => {
                sender.ready().await?;
                sender.send_request(request).await
            }
        }
    }
}

impl Client {
    async fn dial(&self, forwarder: &Forwarder) -> io::Result<BoxedProxyStream> {
        // Try the next address immediately on failure, or after a short head start.
        let mut targets = self.targets.iter();
        let mut pending = FuturesUnordered::new();
        pending.push(forwarder.connect(targets.next().ok_or(io::ErrorKind::InvalidInput)?));
        loop {
            if let Some(target) = targets.next() {
                if let Ok(Some(Ok(stream))) =
                    timeout(Duration::from_millis(100), pending.next()).await
                {
                    return Ok(stream);
                }
                pending.push(forwarder.connect(target));
            } else {
                while let Some(result) = pending.next().await {
                    if result.is_ok() || pending.is_empty() {
                        return result;
                    }
                }
                return Err(io::ErrorKind::NotConnected.into());
            }
        }
    }

    async fn connect(&self, forwarder: &Forwarder) -> io::Result<Session> {
        let mut stream = self.dial(forwarder).await?;
        if self.url.scheme() == "https" {
            let config = TLS.as_ref().map_err(|e| io::Error::other(e.clone()))?;
            let host = self.url.host_str().ok_or(io::ErrorKind::InvalidInput)?;
            let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
            let tls = TlsConnector::from(config.clone())
                .connect(name, stream)
                .await?;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            stream = Box::new(tls);
            if h2 {
                let (sender, driver) = go_http2::handshake(TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                return Ok(Session::new(Sender::H2(sender), driver));
            }
        }
        let (sender, driver) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        Ok(Session::new(Sender::H1(sender), driver))
    }

    async fn checkout(&self, forwarder: &Forwarder) -> io::Result<(Session, bool)> {
        let mut slot = self.session.lock().await;
        if let Some(session) = slot.take()
            && !session.driver.is_finished()
        {
            *slot = session.share();
            return Ok((session, true));
        }
        let session = self.connect(forwarder).await?;
        *slot = session.share();
        Ok((session, false))
    }

    pub(super) async fn post(&self, forwarder: &Forwarder, body: Bytes) -> io::Result<Bytes> {
        let mut retried = false;
        loop {
            let (mut session, cached) = self.checkout(forwarder).await?;
            let url = &self.url;
            let request = match session.sender {
                Sender::H1(_) => Request::post(&url[Position::BeforePath..Position::AfterQuery]),
                Sender::H2(_) => Request::post(url.as_str()).version(Version::HTTP_2),
            }
            .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
            .header(USER_AGENT, concat!("oxidepath/", env!("CARGO_PKG_VERSION")))
            .header(ACCEPT, MEDIA_TYPE)
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .body(Full::new(body.clone()))
            .map_err(io::Error::other)?;
            let response = match session.send(request).await {
                Ok(response) => response,
                Err(error) => {
                    let mut slot = self.session.lock().await;
                    if slot
                        .as_ref()
                        .is_some_and(|other| Arc::ptr_eq(&other.driver, &session.driver))
                    {
                        *slot = None;
                    }
                    if !cached || retried {
                        return Err(io::Error::other(error));
                    }
                    retried = true;
                    continue;
                }
            };
            if response.status() != StatusCode::OK
                || response
                    .headers()
                    .get(CONTENT_TYPE)
                    .is_none_or(|header| header != MEDIA_TYPE)
            {
                return Err(io::Error::other("invalid DNS-over-HTTPS response"));
            }
            let packet = Limited::new(response.into_body(), usize::from(u16::MAX))
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            *session.last_used.lock().unwrap() = Instant::now();
            if matches!(session.sender, Sender::H1(_)) {
                self.session.lock().await.get_or_insert(session);
            }
            return Ok(packet);
        }
    }
}
