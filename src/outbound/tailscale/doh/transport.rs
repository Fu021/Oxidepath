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

struct Session {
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

#[derive(Default)]
struct Available {
    idle: Option<Session>,
    // Concurrent HTTP/1.1 completions can race the waiter woken by the
    // first one. Reserve the others only for queries already waiting.
    handoffs: Vec<Session>,
    waiting: usize,
}

impl Available {
    fn take(&mut self) -> Option<Session> {
        while let Some(session) = self.handoffs.pop() {
            if !session.driver.is_finished() {
                return Some(session);
            }
        }
        let session = self.idle.take()?;
        if session.driver.is_finished() {
            return None;
        }
        self.idle = session.share();
        Some(session)
    }
}

/// A new handshake must not block delivery of an answer from another connection.
/// Serialize handshakes so concurrent queries share the first HTTP/2 session.
#[derive(Default)]
pub(super) struct Pool {
    available: Mutex<Available>,
    dialing: tokio::sync::Mutex<()>,
    returned: tokio::sync::Notify,
}

struct Waiter<'a>(&'a Pool);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut available = self.0.available.lock().unwrap();
        available.waiting -= 1;
        let remaining = available.waiting;
        // A cancelled checkout also gives up its reservation.
        if remaining == 0 {
            available.handoffs = Vec::new();
        } else {
            available.handoffs.truncate(remaining);
        }
    }
}

impl Pool {
    fn take(&self) -> Option<Session> {
        self.available.lock().unwrap().take()
    }

    fn recycle(&self, session: Session) {
        let mut available = self.available.lock().unwrap();
        match &available.idle {
            Some(other) if !other.driver.is_finished() => {
                if matches!(other.sender, Sender::H2(_))
                    || available.handoffs.len() >= available.waiting
                {
                    return;
                }
                available.handoffs.push(session);
            }
            _ => available.idle = Some(session),
        }
        drop(available);
        self.returned.notify_one();
    }

    fn discard(&self, session: &Session) {
        let idle = &mut self.available.lock().unwrap().idle;
        if idle
            .as_ref()
            .is_some_and(|other| Arc::ptr_eq(&other.driver, &session.driver))
        {
            *idle = None;
        }
    }

    async fn checkout<F>(&self, connect: impl FnOnce() -> F) -> io::Result<(Session, bool)>
    where
        F: Future<Output = io::Result<Session>>,
    {
        let _waiter = {
            let mut available = self.available.lock().unwrap();
            if available.waiting == 0
                && let Some(session) = available.take()
            {
                return Ok((session, true));
            }
            available.waiting += 1;
            Waiter(self)
        };
        let _dialing = self.dialing.lock().await;
        if let Some(session) = self.take() {
            return Ok((session, true));
        }
        // Allocate the large TLS handshake state only on a cache miss.
        let mut connect = Box::pin(connect());
        loop {
            // An HTTP/1.1 request can finish while the next connection is
            // opening. Prefer the returned session and drop the pending dial.
            tokio::select! {
                biased;
                () = self.returned.notified() => {
                    if let Some(session) = self.take() {
                        return Ok((session, true));
                    }
                }
                result = &mut connect => {
                    let session = result?;
                    if let Some(shared) = session.share() {
                        let mut available = self.available.lock().unwrap();
                        available.idle = Some(shared);
                        available.handoffs.clear();
                    }
                    return Ok((session, false));
                }
            }
        }
    }
}

fn http_stream(stream: tokio::net::TcpStream) -> BoxedProxyStream {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let stream = super::quick_ack::QuickAck::new(stream);
    Box::new(stream)
}

impl Client {
    async fn dial(&self, forwarder: &Forwarder) -> io::Result<BoxedProxyStream> {
        // Try the next address immediately on failure, or after a short head start.
        let mut targets = self.targets.iter();
        let mut pending = FuturesUnordered::new();
        let first = targets.next().ok_or(io::ErrorKind::InvalidInput)?;
        pending.push(forwarder.connect(first, http_stream));
        loop {
            if let Some(target) = targets.next() {
                if let Ok(Some(Ok(stream))) =
                    timeout(Duration::from_millis(100), pending.next()).await
                {
                    return Ok(stream);
                }
                pending.push(forwarder.connect(target, http_stream));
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

    pub(super) async fn post(&self, forwarder: &Forwarder, body: Bytes) -> io::Result<Bytes> {
        let mut retried = false;
        loop {
            let (mut session, cached) = self.pool.checkout(|| self.connect(forwarder)).await?;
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
                    self.pool.discard(&session);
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
                self.pool.recycle(session);
            }
            return Ok(packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn http1_session() -> (Session, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(1024);
        let (sender, driver) = http1::handshake(TokioIo::new(client)).await.unwrap();
        (Session::new(Sender::H1(sender), driver), server)
    }

    #[tokio::test]
    async fn finished_http1_request_can_satisfy_a_pending_dial() {
        let pool = Pool::default();
        let (session, _server) = http1_session().await;
        let waiting = pool.checkout(std::future::pending);
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        pool.recycle(session);
        let (reused, cached) = timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(cached && matches!(reused.sender, Sender::H1(_)));
        assert!(pool.take().is_none());
    }

    #[tokio::test]
    async fn simultaneous_returns_reach_distinct_waiters_before_a_slow_handshake() {
        let pool = Pool::default();
        let (first, _one) = http1_session().await;
        let (second, _two) = http1_session().await;
        let a = pool.checkout(std::future::pending);
        let b = pool.checkout(std::future::pending);
        tokio::pin!(a, b);
        assert!(futures_util::poll!(&mut a).is_pending());
        assert!(futures_util::poll!(&mut b).is_pending());
        // Both replies arrive before the executor polls either waiter.
        pool.recycle(first);
        pool.recycle(second);
        let ((a, cached_a), (b, cached_b)) =
            timeout(Duration::from_secs(1), async { tokio::try_join!(a, b) })
                .await
                .unwrap()
                .unwrap();
        assert!(cached_a && cached_b);
        assert!(!Arc::ptr_eq(&a.driver, &b.driver));
        assert!(pool.take().is_none());
        assert_eq!(pool.available.lock().unwrap().waiting, 0);
    }

    #[tokio::test]
    async fn cancelled_waiters_leave_only_one_idle_http1_session() {
        let pool = Pool::default();
        let (first, _one) = http1_session().await;
        let (second, _two) = http1_session().await;
        let (third, _three) = http1_session().await;
        {
            let waiting = pool.checkout(std::future::pending);
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());
            pool.recycle(first);
            pool.recycle(second);
            pool.recycle(third);
            assert_eq!(pool.available.lock().unwrap().handoffs.len(), 1);
        }
        {
            let available = pool.available.lock().unwrap();
            assert_eq!(available.waiting, 0);
            assert_eq!(available.handoffs.capacity(), 0);
        }
        assert!(pool.take().is_some());
        assert!(pool.take().is_none());
    }

    #[tokio::test]
    async fn cached_session_does_not_construct_a_handshake() {
        let pool = Pool::default();
        let (session, _server) = http1_session().await;
        pool.recycle(session);
        let (_, cached) = pool
            .checkout(|| -> std::future::Ready<_> { panic!("unexpected dial") })
            .await
            .unwrap();
        assert!(cached);
    }

    #[tokio::test]
    async fn failed_request_does_not_discard_a_different_connection() {
        let pool = Pool::default();
        let (failed, _first) = http1_session().await;
        let (ready, _second) = http1_session().await;
        let driver = ready.driver.clone();
        pool.recycle(ready);
        pool.discard(&failed);
        assert!(Arc::ptr_eq(&pool.take().unwrap().driver, &driver));
    }

    #[tokio::test]
    async fn cancelling_checkout_leaves_the_next_handshake_available() {
        let pool = Pool::default();
        {
            let waiting = pool.checkout(std::future::pending);
            tokio::pin!(waiting);
            assert!(futures_util::poll!(&mut waiting).is_pending());
        }
        let failed = pool.checkout(|| async { Err(io::ErrorKind::NotConnected.into()) });
        assert_eq!(
            timeout(Duration::from_secs(1), failed)
                .await
                .unwrap()
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }
}
