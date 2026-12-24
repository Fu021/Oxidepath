use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, OnceLock},
};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header::{ACCEPT, HOST},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
    time::{Instant, sleep_until},
};
use tokio_util::either::Either;
use url::{Position, Url};

use super::{
    Dialer, IDLE_TIMEOUT, MAX_REDIRECTS, PING_INTERVAL, PING_TIMEOUT, UpstreamOptions, check_size,
    check_status, redirect_target,
};
use crate::{
    outbound::{TlsClient, https_dns_client},
    tunnel::{Target, go_http2, shaped_tls},
};

const MAX_IDLE_H1: usize = 8;

enum Outcome {
    Body(Vec<u8>),
    Redirect(Url),
}

#[derive(Default)]
pub(super) struct Client {
    tls: OnceLock<Result<TlsClient, String>>,
    h2: AsyncMutex<Option<Arc<H2Session>>>,
    h1: Mutex<VecDeque<H1Session>>,
}

struct H2Session {
    sender: http2::SendRequest<Empty<Bytes>>,
    driver: JoinHandle<()>,
    last_used: Arc<Mutex<Instant>>,
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct H1Session {
    sender: http1::SendRequest<Empty<Bytes>>,
    driver: JoinHandle<()>,
}

impl Drop for H1Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

enum Failure {
    Transport(io::Error),
    Response(io::Error),
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Transport(error) | Failure::Response(error) => error,
        }
    }
}

impl Client {
    pub(super) fn tls_client(
        &self,
        options: &UpstreamOptions,
        server: &str,
    ) -> io::Result<&TlsClient> {
        self.tls
            .get_or_init(|| {
                https_dns_client(server, options.skip_cert_verify, &options.name_cert_verify)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))
    }

    pub(super) async fn exchange(
        &self,
        options: &UpstreamOptions,
        dialer: &Dialer<'_>,
        target: Target,
        mut url: Url,
    ) -> io::Result<Vec<u8>> {
        let initial_target = target;
        let mut current_target = initial_target.clone();
        for _ in 0..=MAX_REDIRECTS {
            let outcome = if current_target == initial_target {
                self.exchange_cached(options, dialer, &current_target, &url)
                    .await?
            } else {
                let stream = dialer.tcp(&current_target).await?;
                self.exchange_once(options, stream, &current_target.host, &url)
                    .await?
            };
            match outcome {
                Outcome::Body(packet) => return Ok(packet),
                Outcome::Redirect(next) => {
                    current_target = target_for_url(&next)?;
                    url = next;
                }
            }
        }
        Err(io::Error::other("too many DoH redirects"))
    }

    async fn exchange_cached(
        &self,
        options: &UpstreamOptions,
        dialer: &Dialer<'_>,
        target: &Target,
        url: &Url,
    ) -> io::Result<Outcome> {
        // 1. Try reusing an active HTTP/2 session first.
        if let Some(session) = self.cached_h2().await {
            match send_h2(session.sender.clone(), url).await {
                Ok(outcome) => return Ok(outcome),
                Err(Failure::Response(error)) => return Err(error),
                Err(Failure::Transport(_)) => self.invalidate_h2(&session).await,
            }
        }
        // 2. Try reusing an idle HTTP/1.1 keep-alive session.
        while let Some(mut session) = self.pop_h1() {
            match send_h1(&mut session, url).await {
                Ok(outcome) => {
                    self.push_h1(session);
                    return Ok(outcome);
                }
                Err(Failure::Response(error)) => {
                    self.push_h1(session);
                    return Err(error);
                }
                Err(Failure::Transport(_)) => {}
            }
        }
        // 3. Establish a fresh connection and cache it according to negotiated protocol.
        let stream = dialer.tcp(target).await?;
        let (stream, is_h2) = self
            .wrap_transport(options, stream, &target.host, url.scheme())
            .await?;
        let stream = TokioIo::new(stream);
        if is_h2 {
            let (sender, connection) = go_http2::client()
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_INTERVAL)
                .keep_alive_timeout(PING_TIMEOUT)
                .keep_alive_while_idle(true)
                .handshake(TokioIo::new(go_http2::Opening::new(stream.into_inner())))
                .await
                .map_err(io::Error::other)?;
            let last_used = Arc::new(Mutex::new(Instant::now()));
            let used = Arc::clone(&last_used);
            let idle = async move {
                loop {
                    let due = *used.lock().unwrap() + IDLE_TIMEOUT;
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
            let session = Arc::new(H2Session {
                sender,
                driver,
                last_used,
            });
            *self.h2.lock().await = Some(Arc::clone(&session));
            match send_h2(session.sender.clone(), url).await {
                Ok(outcome) => Ok(outcome),
                Err(Failure::Response(error)) => Err(error),
                Err(Failure::Transport(error)) => {
                    self.invalidate_h2(&session).await;
                    Err(error)
                }
            }
        } else {
            let (sender, connection) = http1::handshake(stream).await.map_err(io::Error::other)?;
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut session = H1Session { sender, driver };
            match send_h1(&mut session, url).await {
                Ok(outcome) => {
                    self.push_h1(session);
                    Ok(outcome)
                }
                Err(Failure::Response(error)) => {
                    self.push_h1(session);
                    Err(error)
                }
                Err(Failure::Transport(error)) => Err(error),
            }
        }
    }

    pub(super) async fn exchange_on(
        &self,
        options: &UpstreamOptions,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        server: &str,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        match self.exchange_once(options, stream, server, &url).await? {
            Outcome::Body(packet) => Ok(packet),
            Outcome::Redirect(_) => Err(io::Error::other("unexpected DoH redirect")),
        }
    }

    async fn exchange_once(
        &self,
        options: &UpstreamOptions,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        server: &str,
        url: &Url,
    ) -> io::Result<Outcome> {
        let (stream, is_h2) = self
            .wrap_transport(options, stream, server, url.scheme())
            .await?;
        let stream = TokioIo::new(stream);
        let request = build_request(url, is_h2)?;
        if is_h2 {
            let (mut sender, driver) = go_http2::handshake(stream)
                .await
                .map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver, url)
                .await
                .map_err(Into::into)
        } else {
            let (mut sender, driver) = http1::handshake(stream).await.map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver, url)
                .await
                .map_err(Into::into)
        }
    }

    async fn wrap_transport<S>(
        &self,
        options: &UpstreamOptions,
        stream: S,
        server: &str,
        scheme: &str,
    ) -> io::Result<(Either<S, Box<shaped_tls::Stream<S>>>, bool)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if scheme == "https" {
            let client = self.tls_client(options, server)?;
            let stream = client.connect_stream(stream).await?;
            let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            Ok((Either::Right(Box::new(stream)), is_h2))
        } else {
            Ok((Either::Left(stream), false))
        }
    }

    async fn cached_h2(&self) -> Option<Arc<H2Session>> {
        let mut guard = self.h2.lock().await;
        if let Some(session) = &*guard {
            if !session.sender.is_closed() && !session.driver.is_finished() {
                *session.last_used.lock().unwrap() = Instant::now();
                return Some(Arc::clone(session));
            }
            guard.take();
        }
        None
    }

    async fn invalidate_h2(&self, failed: &Arc<H2Session>) {
        let mut guard = self.h2.lock().await;
        if guard
            .as_ref()
            .is_some_and(|session| Arc::ptr_eq(session, failed))
        {
            guard.take();
        }
    }

    fn pop_h1(&self) -> Option<H1Session> {
        let mut idle = self.h1.lock().unwrap();
        while let Some(session) = idle.pop_back() {
            if !session.sender.is_closed() && !session.driver.is_finished() {
                return Some(session);
            }
        }
        None
    }

    fn push_h1(&self, session: H1Session) {
        if session.sender.is_closed() || session.driver.is_finished() {
            return;
        }
        let mut idle = self.h1.lock().unwrap();
        if idle.len() == MAX_IDLE_H1 {
            idle.pop_front();
        }
        idle.push_back(session);
    }
}

fn build_request(url: &Url, is_h2: bool) -> io::Result<Request<Empty<Bytes>>> {
    Request::get(if is_h2 {
        url.as_str()
    } else {
        &url[Position::BeforePath..]
    })
    .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
    .header(ACCEPT, "application/dns-message")
    .body(Empty::<Bytes>::new())
    .map_err(io::Error::other)
}

fn target_for_url(url: &Url) -> io::Result<Target> {
    let host = match url.host().ok_or(io::ErrorKind::InvalidInput)? {
        url::Host::Domain(host) => host.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    let port = url
        .port_or_known_default()
        .ok_or(io::ErrorKind::InvalidInput)?;
    Ok(Target { host, port })
}

async fn send_h2(
    mut sender: http2::SendRequest<Empty<Bytes>>,
    url: &Url,
) -> Result<Outcome, Failure> {
    sender
        .ready()
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
    let request = build_request(url, true).map_err(Failure::Response)?;
    read_response(sender.send_request(request), url).await
}

async fn send_h1(session: &mut H1Session, url: &Url) -> Result<Outcome, Failure> {
    session
        .sender
        .ready()
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
    let request = build_request(url, false).map_err(Failure::Response)?;
    read_response(session.sender.send_request(request), url).await
}

async fn read_response(
    response: impl Future<Output = hyper::Result<Response<Incoming>>>,
    base: &Url,
) -> Result<Outcome, Failure> {
    let response = response
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
    if let Some(next) = redirect_target(
        response.status(),
        response
            .headers()
            .get(hyper::header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        base,
    ) {
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let _ = frame;
        }
        return next.map(Outcome::Redirect).map_err(Failure::Response);
    }
    check_status(response.status()).map_err(Failure::Response)?;
    let mut body = response.into_body();
    let mut packet = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| Failure::Transport(io::Error::other(error)))?;
        if let Ok(data) = frame.into_data() {
            check_size(&packet, data.len()).map_err(Failure::Response)?;
            packet.extend_from_slice(&data);
        }
    }
    Ok(Outcome::Body(packet))
}

async fn exchange(
    response: impl Future<Output = hyper::Result<Response<Incoming>>>,
    driver: impl Future<Output = hyper::Result<()>>,
    base: &Url,
) -> Result<Outcome, Failure> {
    let receive = read_response(response, base);
    tokio::pin!(receive);
    tokio::select! {
        biased;
        result = &mut receive => result,
        result = driver => {
            result.map_err(|error| Failure::Transport(io::Error::other(error)))?;
            receive.await
        }
    }
}
