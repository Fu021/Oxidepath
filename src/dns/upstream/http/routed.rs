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
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
};
use tokio_util::either::Either;
use url::{Position, Url};

use super::{Dialer, UpstreamOptions, check_size, check_status, https_dns_config};
use crate::{outbound::TlsClient, tunnel::Target};

const MAX_IDLE_H1: usize = 8;

#[derive(Default)]
pub(super) struct Client {
    tls: OnceLock<Result<TlsClient, String>>,
    h2: AsyncMutex<Option<Arc<H2Session>>>,
    h1: Mutex<VecDeque<H1Session>>,
}

struct H2Session {
    sender: http2::SendRequest<Empty<Bytes>>,
    driver: JoinHandle<()>,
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
                https_dns_config(options.skip_cert_verify, &options.name_cert_verify)
                    .and_then(|config| TlsClient::with_config(server, config))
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
        url: Url,
    ) -> io::Result<Vec<u8>> {
        // 1. Try reusing an active HTTP/2 session first.
        if let Some(session) = self.cached_h2().await {
            match send_h2(session.sender.clone(), &url).await {
                Ok(packet) => return Ok(packet),
                Err(Failure::Response(error)) => return Err(error),
                Err(Failure::Transport(_)) => self.invalidate_h2(&session).await,
            }
        }
        // 2. Try reusing an idle HTTP/1.1 keep-alive session.
        while let Some(mut session) = self.pop_h1() {
            match send_h1(&mut session, &url).await {
                Ok(packet) => {
                    self.push_h1(session);
                    return Ok(packet);
                }
                Err(Failure::Response(error)) => {
                    self.push_h1(session);
                    return Err(error);
                }
                Err(Failure::Transport(_)) => {}
            }
        }
        // 3. Establish a fresh connection and cache it according to negotiated protocol.
        let stream = dialer.tcp(&target).await?;
        let (stream, is_h2) = self
            .wrap_transport(options, stream, &target.host, url.scheme())
            .await?;
        let stream = TokioIo::new(stream);
        if is_h2 {
            let (sender, connection) = http2::handshake(TokioExecutor::new(), stream)
                .await
                .map_err(io::Error::other)?;
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let session = Arc::new(H2Session { sender, driver });
            *self.h2.lock().await = Some(Arc::clone(&session));
            match send_h2(session.sender.clone(), &url).await {
                Ok(packet) => Ok(packet),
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
            match send_h1(&mut session, &url).await {
                Ok(packet) => {
                    self.push_h1(session);
                    Ok(packet)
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
        let (stream, is_h2) = self
            .wrap_transport(options, stream, server, url.scheme())
            .await?;
        let stream = TokioIo::new(stream);
        let request = build_request(&url, is_h2)?;
        if is_h2 {
            let (mut sender, driver) = http2::handshake(TokioExecutor::new(), stream)
                .await
                .map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver)
                .await
                .map_err(Into::into)
        } else {
            let (mut sender, driver) = http1::handshake(stream).await.map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver)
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
    ) -> io::Result<(Either<S, Box<tokio_rustls::client::TlsStream<S>>>, bool)>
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

async fn send_h2(
    mut sender: http2::SendRequest<Empty<Bytes>>,
    url: &Url,
) -> Result<Vec<u8>, Failure> {
    sender
        .ready()
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
    let request = build_request(url, true).map_err(Failure::Response)?;
    read_response(sender.send_request(request)).await
}

async fn send_h1(session: &mut H1Session, url: &Url) -> Result<Vec<u8>, Failure> {
    session
        .sender
        .ready()
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
    let request = build_request(url, false).map_err(Failure::Response)?;
    read_response(session.sender.send_request(request)).await
}

async fn read_response(
    response: impl Future<Output = hyper::Result<Response<Incoming>>>,
) -> Result<Vec<u8>, Failure> {
    let response = response
        .await
        .map_err(|error| Failure::Transport(io::Error::other(error)))?;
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
    Ok(packet)
}

async fn exchange(
    response: impl Future<Output = hyper::Result<Response<Incoming>>>,
    driver: impl Future<Output = hyper::Result<()>>,
) -> Result<Vec<u8>, Failure> {
    let receive = read_response(response);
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
