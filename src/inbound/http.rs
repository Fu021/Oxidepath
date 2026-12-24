use std::{
    convert::Infallible,
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::{Bytes, Frame, Incoming, SizeHint},
    client::conn::http1::{self, SendRequest},
    ext::ReasonPhrase,
    header::{self, HeaderName, HeaderValue},
    http::uri::{Authority, Scheme},
    server,
    service::service_fn,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use lru::LruCache;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{Mutex, watch},
    time::timeout,
};
use tokio_util::either::Either;

use crate::{
    outbound::connect_origin,
    runtime::Snapshot,
    tunnel::{Target, buffer, opening::Quiet, statistics::Manager},
};

use super::{DIAL_TIMEOUT, Peer, RelayStream, run};

mod head;

use head::Gate;

const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const MAX_IDLE_ORIGINS: NonZeroUsize = NonZeroUsize::new(100).unwrap();
/// How long mihomo's HTTP client keeps a connection to an origin without requests.
const ORIGIN_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_HEADERS: usize = 128;
const MAX_HEADER_SIZE: usize = 32 * 1024;

type Client<Stream> = TokioIo<Gate<BufReader<Stream>>>;
type Body = UnsyncBoxBody<Bytes, hyper::Error>;

struct Upstream {
    sender: SendRequest<Incoming>,
    cancelled: watch::Receiver<bool>,
    idle: Arc<watch::Sender<bool>>,
    task: tokio::task::JoinHandle<()>,
}

/// A response body whose connection becomes idle once it has been relayed.
struct Relayed {
    body: Incoming,
    idle: Arc<watch::Sender<bool>>,
}

impl hyper::body::Body for Relayed {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Relayed {
    fn drop(&mut self) {
        self.idle.send_replace(true);
    }
}

async fn idle_too_long(mut idle: watch::Receiver<bool>) {
    loop {
        let waiting = *idle.borrow_and_update();
        let changed = idle.changed();
        let changed = if waiting {
            match timeout(ORIGIN_IDLE_TIMEOUT, changed).await {
                Ok(changed) => changed,
                Err(_) => return,
            }
        } else {
            changed.await
        };
        if changed.is_err() {
            return;
        }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct State {
    trusted: bool,
    user: String,
    origins: LruCache<(Scheme, Authority), Upstream>,
}

struct Proxy {
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    state: Mutex<State>,
}

/// Go 把 IPv4 映射地址显示为 IPv4。
fn canonical(address: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(address.ip().to_canonical(), address.port())
}

fn authenticate(headers: &HeaderMap, proxy: &Proxy) -> (Option<StatusCode>, String) {
    let encoded = headers
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|value| value.as_bytes().split_at_checked(6))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(b"Basic "))
        .map_or(&[][..], |(_, value)| value);
    let decoded = crate::go_base64::STD.decode(encoded).ok();
    let offered = decoded.as_deref().and_then(|value| {
        let separator = value.iter().position(|byte| *byte == b':')?;
        let user = std::str::from_utf8(&value[..separator]).ok()?;
        Some((user, &value[separator + 1..]))
    });
    let users = proxy
        .peer
        .listener
        .credentials(&proxy.snapshot.config.inbound, proxy.peer.source.ip());
    let status = users.and_then(|users| {
        if encoded.is_empty() {
            Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        } else if offered.is_some_and(|(user, password)| users.verify(user, password)) {
            let source = canonical(proxy.peer.source);
            crate::logging::log(crate::config::LogLevel::Debug, || {
                let user = offered.map_or("", |(user, _)| user);
                format!("Auth success from {source} -> {user}")
            });
            None
        } else {
            crate::logging::print(
                crate::config::LogLevel::Info,
                &format!("Auth failed from {}", canonical(proxy.peer.source)),
            );
            Some(StatusCode::FORBIDDEN)
        }
    });
    (status, offered.map_or("", |(user, _)| user).to_owned())
}

fn target(authority: &Authority, default_port: Option<u16>) -> Option<Target> {
    let host = authority.host();
    let port = if host == authority.as_str() {
        default_port?
    } else {
        authority.port_u16()?
    };
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    Some(Target {
        host: host.to_owned(),
        port,
    })
}

fn header_has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case(token))
        })
    })
}

fn strip_proxy_headers(headers: &mut HeaderMap) {
    headers.remove(PROXY_CONNECTION);
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove(header::PROXY_AUTHORIZATION);
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in nominated {
        headers.remove(name);
    }
    strip_proxy_headers(headers);
    headers.remove(header::CONNECTION);
    headers.remove(header::TE);
    headers.remove("trailers");
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);
}

fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(
        Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = code;
    if code == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic"),
        );
    }
    response
}

fn persistence(response: &mut Response<Body>, keep: bool) {
    let headers = response.headers_mut();
    if keep {
        headers.insert(PROXY_CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=4"));
    } else {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

impl Proxy {
    async fn respond<Stream: RelayStream>(&self, mut request: Request<Incoming>) -> Response<Body> {
        let keep = request
            .headers()
            .get(PROXY_CONNECTION)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
        let (authorization, user) = authenticate(request.headers(), self);
        let mut state = self.state.lock().await;
        if authorization.is_none() {
            state.trusted = true;
        }
        let mut response = match authorization.filter(|_| !state.trusted) {
            Some(code) => status(code),
            None if request.method() == Method::CONNECT => {
                return self.connect::<Stream>(&mut request, user);
            }
            None => {
                if state.user != user {
                    state.origins.clear();
                    state.user = user;
                }
                match self.forward(request, &mut state).await {
                    Ok(response) if response.status() == StatusCode::SWITCHING_PROTOCOLS => {
                        return response;
                    }
                    Ok(response) => response,
                    Err(code) => status(code),
                }
            }
        };
        persistence(&mut response, keep);
        response
    }

    fn connect<Stream: RelayStream>(
        &self,
        request: &mut Request<Incoming>,
        user: String,
    ) -> Response<Body> {
        let Some(target) = request
            .uri()
            .authority()
            .and_then(|addr| target(addr, None))
        else {
            let mut response = status(StatusCode::BAD_REQUEST);
            persistence(&mut response, false);
            return response;
        };
        let peer = self.peer.clone();
        let snapshot = Arc::clone(&self.snapshot);
        let manager = Arc::clone(&self.manager);
        let upgraded = upgrade::on(request);
        tokio::spawn(async move {
            if let Ok(client) = upgraded.await
                && let Ok(parts) = client.downcast::<Client<Stream>>()
            {
                let upgrade::Parts { io, read_buf, .. } = parts;
                let (stream, unread) = io.into_inner().into_parts();
                let mut pending = read_buf.to_vec();
                pending.extend_from_slice(&unread);
                // Its 8 KiB would otherwise stay allocated while the connection relays.
                drop(read_buf);
                let _ = run(Box::pin(async move {
                    peer.relay(
                        stream,
                        target,
                        &snapshot,
                        &manager,
                        ("HTTPS", &user),
                        pending,
                    )
                    .await
                }))
                .await;
            }
        });
        let mut response = status(StatusCode::OK);
        response
            .extensions_mut()
            .insert(ReasonPhrase::from_static(b"Connection established"));
        response
    }

    async fn dial(&self, target: Target, user: &str, secure: bool) -> io::Result<Upstream> {
        let server_name = secure.then(|| target.host.clone());
        let stream = self
            .peer
            .open(target, &self.snapshot, &self.manager, "HTTP", user)
            .await?;
        let mut cancelled = stream.guard.cancelled.clone();
        let io = match server_name {
            Some(name) => Either::Right(Box::new(
                timeout(DIAL_TIMEOUT, connect_origin(stream, &name)).await??,
            )),
            None => Either::Left(Quiet::new(stream)),
        };
        let (sender, connection) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        let watch = cancelled.clone();
        let (idle, expiry) = watch::channel(false);
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = connection.with_upgrades() => {}
                () = idle_too_long(expiry) => {}
                _ = cancelled.changed() => {}
            }
        });
        Ok(Upstream {
            sender,
            cancelled: watch,
            idle: Arc::new(idle),
            task,
        })
    }

    async fn forward(
        &self,
        mut request: Request<Incoming>,
        state: &mut State,
    ) -> Result<Response<Body>, StatusCode> {
        if request.headers().contains_key(head::UNSENDABLE) {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let upgrade = header_has_token(request.headers(), header::CONNECTION, "upgrade")
            && request.headers().contains_key(header::UPGRADE);
        let uri_authority = request
            .uri()
            .authority()
            .cloned()
            .or_else(|| {
                upgrade
                    .then(|| request.headers().get(header::HOST))?
                    .and_then(|value| Authority::try_from(value.as_bytes()).ok())
            })
            .ok_or(StatusCode::BAD_REQUEST)?;
        let scheme = match request.uri().scheme() {
            Some(scheme) => scheme.clone(),
            None if upgrade => Scheme::HTTP,
            None => return Err(StatusCode::BAD_REQUEST),
        };
        let secure = scheme == Scheme::HTTPS && !upgrade;
        let default_port = if secure {
            443
        } else if scheme == Scheme::HTTP || upgrade {
            80
        } else {
            return Err(StatusCode::BAD_GATEWAY);
        };
        let authority = request
            .headers()
            .get(header::HOST)
            .and_then(|value| Authority::try_from(value.as_bytes()).ok())
            .unwrap_or(uri_authority);
        let target = target(&authority, Some(default_port)).ok_or(StatusCode::BAD_REQUEST)?;
        let host = if target.port == 80 {
            authority.host()
        } else {
            authority.as_str()
        };
        let host = HeaderValue::from_str(host).map_err(|_| StatusCode::BAD_REQUEST)?;
        let path = request.uri().path_and_query().cloned();
        *request.uri_mut() = if let Some(path) = path {
            Uri::from(path)
        } else {
            Uri::from_static("/")
        };
        *request.version_mut() = Version::HTTP_11;
        if upgrade {
            strip_proxy_headers(request.headers_mut());
        } else {
            strip_hop_headers(request.headers_mut());
        }
        request.headers_mut().insert(header::HOST, host);
        let client_upgrade = upgrade.then(|| upgrade::on(&mut request));
        let key = (scheme, authority);
        let cached = state.origins.pop(&key);
        let mut upstream = match cached.filter(|entry| !upgrade && !entry.sender.is_closed()) {
            Some(entry) => entry,
            None => self
                .dial(target, &state.user, secure)
                .await
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
        };
        upstream.idle.send_replace(false);
        upstream
            .sender
            .ready()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        let mut response = upstream
            .sender
            .send_request(request)
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        if *upstream.cancelled.borrow() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        response.extensions_mut().remove::<ReasonPhrase>();
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let client = client_upgrade.ok_or(StatusCode::BAD_GATEWAY)?;
            let origin = upgrade::on(&mut response);
            upgrade_relay(client, origin, upstream);
            strip_proxy_headers(response.headers_mut());
            return Ok(response.map(BodyExt::boxed_unsync));
        }
        let idle = Arc::clone(&upstream.idle);
        state.origins.put(key, upstream);
        strip_hop_headers(response.headers_mut());
        if upgrade {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        Ok(response.map(|body| Relayed { body, idle }.boxed_unsync()))
    }
}

fn upgrade_relay(client: OnUpgrade, origin: OnUpgrade, upstream: Upstream) {
    tokio::spawn(async move {
        let mut cancelled = upstream.cancelled.clone();
        tokio::select! {
            _ = async {
                if let (Ok(client), Ok(origin)) = tokio::join!(client, origin) {
                    let (mut client, mut origin) = (TokioIo::new(client), TokioIo::new(origin));
                    let _ = buffer::relay(&mut client, &mut origin).await;
                }
            } => {}
            _ = cancelled.changed() => {}
        }
    });
}

/// Reads the first request head like mihomo, which closes the connection without the automatic
/// `400` hyper would send when a complete line is malformed.
async fn first_head(client: &mut BufReader<impl RelayStream>) -> io::Result<Bytes> {
    let mut head = Vec::new();
    loop {
        let available = client.fill_buf().await?;
        if available.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let count = available.len();
        head.extend_from_slice(available);
        client.consume(count);
        match head::parse(&head, MAX_HEADER_SIZE) {
            head::Head::Incomplete => {}
            head::Head::Invalid => return Err(io::ErrorKind::InvalidData.into()),
            head::Head::Oversized | head::Head::Ready { .. } => return Ok(head.into()),
        }
    }
}

pub(super) async fn serve<Stream: RelayStream>(
    mut client: BufReader<Stream>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let prefix = first_head(&mut client).await?;
    let proxy = Proxy {
        peer,
        snapshot,
        manager,
        state: Mutex::new(State {
            trusted: false,
            user: String::new(),
            origins: LruCache::new(MAX_IDLE_ORIGINS),
        }),
    };
    server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(None)
        .half_close(true)
        .title_case_headers(true)
        .max_headers(MAX_HEADERS)
        .max_header_size(MAX_HEADER_SIZE)
        .auto_date_header(false)
        .serve_connection(
            TokioIo::new(Gate::new(client, prefix, MAX_HEADER_SIZE)),
            service_fn(|request| async {
                Ok::<_, Infallible>(proxy.respond::<Stream>(request).await)
            }),
        )
        .with_upgrades()
        .await
        .map_err(io::Error::other)
}
