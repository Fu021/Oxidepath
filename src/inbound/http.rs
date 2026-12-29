use std::{
    convert::Infallible,
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::{Body as _, Bytes, Frame, Incoming, SizeHint},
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
use percent_encoding::percent_decode_str;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, ReadBuf},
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

type Client<Stream> = TokioIo<Gate<Stream>>;
type Body = UnsyncBoxBody<Bytes, hyper::Error>;
/// The client's request body, or none when a request without one is sent again.
type Outgoing = http_body_util::Either<Upload, Empty<Bytes>>;

#[derive(Clone, Copy)]
enum OriginState {
    Busy,
    Idle,
    Close,
}

struct Progress {
    answered: AtomicBool,
    sent: AtomicBool,
    state: watch::Sender<OriginState>,
}

// 源站可能在客户端传完正文前就给出最终响应，此时不能再复用这条上游连接。
struct Upload {
    body: Option<Incoming>,
    progress: Arc<Progress>,
}

impl Drop for Upload {
    fn drop(&mut self) {
        // 源站提前应答后，关闭上游会释放仍在上传的 Incoming。直接丢弃会让
        // hyper 同时断开客户端。在原来的消息边界内读完余下正文，下一次请求
        // 仍交给同一条客户端连接处理，不将迟到的数据写到任何上游。
        if !self.progress.sent.load(Ordering::Relaxed)
            && self.progress.answered.load(Ordering::Relaxed)
            && let Some(mut body) = self.body.take()
        {
            tokio::spawn(async move {
                while let Ok(Some(Ok(_))) = timeout(super::IDLE_TIMEOUT, body.frame()).await {}
            });
        }
    }
}

impl hyper::body::Body for Upload {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let body = self.body.as_mut().unwrap();
        let frame = Pin::new(&mut *body).poll_frame(context);
        let complete = match &frame {
            Poll::Ready(None) => true,
            Poll::Ready(Some(Ok(frame))) => frame.is_trailers() || body.is_end_stream(),
            _ => false,
        };
        if complete {
            self.progress.sent.store(true, Ordering::Relaxed);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().unwrap().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.as_ref().unwrap().size_hint()
    }
}

struct Upstream {
    sender: SendRequest<Outgoing>,
    cancelled: watch::Receiver<bool>,
    progress: Arc<Progress>,
    task: tokio::task::JoinHandle<()>,
}

impl Upstream {
    /// Sends one request. On failure, tells whether Go's client would send it again on another
    /// connection, given whether it may be `repeatable`.
    async fn send(
        &mut self,
        request: Request<Outgoing>,
        repeatable: bool,
    ) -> Result<Response<Incoming>, bool> {
        self.progress.state.send_replace(OriginState::Busy);
        self.progress.answered.store(false, Ordering::Relaxed);
        self.progress
            .sent
            .store(request.body().is_end_stream(), Ordering::Relaxed);
        self.sender.ready().await.map_err(|_| true)?;
        self.sender
            .try_send_request(request)
            .await
            .map_err(|error| {
                error.message().is_some()
                    || (repeatable && !self.progress.answered.load(Ordering::Relaxed))
            })
    }
}

/// Whether Go's client considers sending the request twice harmless.
fn is_repeatable(request: &Request<Incoming>) -> bool {
    matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) || ["idempotency-key", "x-idempotency-key"]
        .iter()
        .any(|name| request.headers().contains_key(*name))
}

/// Notes whether the origin has sent anything.
struct Watched<Stream> {
    stream: Stream,
    progress: Arc<Progress>,
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Watched<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        if buffer.filled().len() > before {
            self.progress.answered.store(true, Ordering::Relaxed);
        }
        result
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Watched<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, slices)
    }
}

/// A response body whose connection becomes idle once it has been relayed.
struct Relayed {
    body: Incoming,
    progress: Arc<Progress>,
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
        // 传输可以重叠。响应体转发结束时才判断请求体是否已交给上游。
        let state = if self.progress.sent.load(Ordering::Relaxed) {
            OriginState::Idle
        } else {
            OriginState::Close
        };
        self.progress.state.send_replace(state);
    }
}

async fn wait_for_close(mut state: watch::Receiver<OriginState>) {
    loop {
        let current = *state.borrow_and_update();
        let changed = match current {
            OriginState::Close => return,
            OriginState::Busy => state.changed().await,
            OriginState::Idle => match timeout(ORIGIN_IDLE_TIMEOUT, state.changed()).await {
                Ok(changed) => changed,
                Err(_) => return,
            },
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

/// Orders headers like Go, which writes `leading` ones first and sorts the others by name.
fn arrange(headers: &mut HeaderMap, leading: &[HeaderName]) {
    let mut rest = std::mem::take(headers);
    headers.reserve(rest.keys_len());
    let mut names = rest
        .keys()
        .filter(|name| !leading.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    names.sort_by(|left, right| go_name(left).cmp(go_name(right)));
    for name in leading.iter().chain(&names) {
        if let header::Entry::Occupied(values) = rest.entry(name) {
            for value in values.remove_entry_mult().1 {
                headers.append(name.clone(), value);
            }
        }
    }
}

/// The bytes of a header name as Go capitalizes it.
fn go_name(name: &HeaderName) -> impl Iterator<Item = u8> {
    let mut start = true;
    name.as_str().bytes().map(move |byte| {
        let byte = if start {
            byte.to_ascii_uppercase()
        } else {
            byte
        };
        start = byte == b'-';
        byte
    })
}

/// The credentials Go's client takes from a URL such as `http://user:password@host/`.
fn basic_credentials(userinfo: &str) -> HeaderValue {
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let mut credentials = percent_decode_str(user).collect::<Vec<_>>();
    credentials.push(b':');
    credentials.extend(percent_decode_str(password));
    HeaderValue::try_from(format!("Basic {}", STANDARD.encode(credentials)))
        .expect("Base64 is a valid header value")
}

/// Completes the headers of a forwarded request like Go's `Request.Write`.
fn complete_request(request: &mut Request<Incoming>, closing: bool) {
    use header::{CONNECTION, CONTENT_LENGTH, HOST, TRAILER, TRANSFER_ENCODING, USER_AGENT};

    let empty = request.body().is_end_stream();
    let sized = matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH
    );
    let headers = request.headers_mut();
    let agent = headers
        .get(header::USER_AGENT)
        .cloned()
        .unwrap_or(HeaderValue::from_static("Go-http-client/1.1"));
    if agent.is_empty() {
        headers.remove(header::USER_AGENT);
    } else {
        headers.insert(header::USER_AGENT, agent);
    }
    if empty {
        headers.remove(header::CONTENT_LENGTH);
        if sized {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
    } else if !headers.contains_key(header::CONTENT_LENGTH) {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    if closing {
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        arrange(
            headers,
            &[
                HOST,
                USER_AGENT,
                CONNECTION,
                CONTENT_LENGTH,
                TRANSFER_ENCODING,
                TRAILER,
            ],
        );
    } else {
        arrange(
            headers,
            &[HOST, USER_AGENT, CONTENT_LENGTH, TRANSFER_ENCODING, TRAILER],
        );
    }
}

/// Completes the headers of a response like Go's `Response.Write`.
fn complete_response(response: &mut Response<Body>) {
    let bodiless = response.status().is_informational()
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        );
    let empty = response.body().is_end_stream();
    let headers = response.headers_mut();
    if bodiless {
        headers.remove(header::CONTENT_LENGTH);
    } else if !empty && !headers.contains_key(header::CONTENT_LENGTH) {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    let closing = header_has_token(headers, header::CONNECTION, "close");
    // An empty body has its length written after everything else.
    let zero = headers
        .get(header::CONTENT_LENGTH)
        .filter(|length| *length == "0")
        .cloned();
    if zero.is_some() {
        headers.remove(header::CONTENT_LENGTH);
    }
    let mut leading = Vec::with_capacity(4);
    leading.extend(closing.then_some(header::CONNECTION));
    leading.extend([
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::TRAILER,
    ]);
    arrange(headers, &leading);
    if let Some(zero) = zero {
        headers.insert(header::CONTENT_LENGTH, zero);
    }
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

/// Before a 407 promises another request on this connection, consume the refused
/// request's body. Never send a 100 Continue just to discard the upload.
async fn drain_for_retry(request: &mut Request<Incoming>) -> bool {
    const LIMIT: usize = 64 * 1024;
    if request.body().is_end_stream() {
        return true;
    }
    if request.headers().contains_key(header::EXPECT)
        || request.body().size_hint().lower() > LIMIT as u64
    {
        return false;
    }
    let drain = async {
        let mut remaining = LIMIT;
        while let Some(frame) = request.body_mut().frame().await {
            let Ok(frame) = frame else {
                return false;
            };
            let Some(left) = remaining.checked_sub(frame.data_ref().map_or(0, Bytes::len)) else {
                return false;
            };
            remaining = left;
        }
        true
    };
    timeout(Duration::from_millis(250), drain)
        .await
        .unwrap_or(false)
}

impl Proxy {
    async fn respond<Stream: RelayStream>(&self, mut request: Request<Incoming>) -> Response<Body> {
        let mut keep = request
            .headers()
            .get(PROXY_CONNECTION)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"keep-alive"));
        let old_client = request.version() == Version::HTTP_10;
        let (authorization, user) = authenticate(request.headers(), self);
        let mut state = self.state.lock().await;
        if authorization.is_none() {
            state.trusted = true;
        }
        let mut response = match authorization.filter(|_| !state.trusted) {
            Some(code) => {
                if keep && code == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    keep = drain_for_retry(&mut request).await;
                }
                status(code)
            }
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
        // Without chunks, only the end of the connection ends an answer of unknown length.
        let endless = (old_client || response.version() == Version::HTTP_10)
            && !response.body().is_end_stream()
            && !response.headers().contains_key(header::CONTENT_LENGTH);
        persistence(&mut response, keep && !endless);
        complete_response(&mut response);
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
                        BufReader::new(stream),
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
        let (state, expiry) = watch::channel(OriginState::Busy);
        let progress = Arc::new(Progress {
            answered: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            state,
        });
        let io = Watched {
            stream: io,
            progress: Arc::clone(&progress),
        };
        let (sender, connection) = http1::Builder::new()
            .title_case_headers(true)
            .handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        let watch = cancelled.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = connection.with_upgrades() => {}
                () = wait_for_close(expiry) => {}
                _ = cancelled.changed() => {}
            }
        });
        Ok(Upstream {
            sender,
            cancelled: watch,
            progress,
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
        let headers = request.headers_mut();
        let closing = headers.remove(head::CLOSING).is_some();
        if !headers.contains_key(header::UPGRADE)
            && let header::Entry::Occupied(mut values) = headers.entry(header::EXPECT)
        {
            for value in values.iter_mut() {
                if let Some(original) = value.as_bytes().strip_prefix(b"!") {
                    *value =
                        HeaderValue::from_bytes(original).map_err(|_| StatusCode::BAD_GATEWAY)?;
                }
            }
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
        let (userinfo, uri_authority) = match uri_authority.as_str().rsplit_once('@') {
            Some((userinfo, authority)) => (
                Some(userinfo.to_owned()),
                Authority::try_from(authority).map_err(|_| StatusCode::BAD_REQUEST)?,
            ),
            None => (None, uri_authority),
        };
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
        if !upgrade && let Some(userinfo) = userinfo {
            request
                .headers_mut()
                .entry(header::AUTHORIZATION)
                .or_insert_with(|| basic_credentials(&userinfo));
        }
        complete_request(&mut request, closing && !upgrade);
        let client_upgrade = upgrade.then(|| upgrade::on(&mut request));
        let key = (scheme, authority);
        let head = request.method() == Method::HEAD;
        let cached = state.origins.pop(&key);
        let cached = cached.filter(|entry| {
            !upgrade
                && !entry.sender.is_closed()
                && !matches!(*entry.progress.state.borrow(), OriginState::Close)
        });
        // Only a connection the origin may have closed in the meantime warrants another attempt.
        let spare = (cached.is_some() && request.body().is_end_stream()).then(|| {
            let mut spare = Request::new(Outgoing::Right(Empty::new()));
            *spare.method_mut() = request.method().clone();
            *spare.uri_mut() = request.uri().clone();
            *spare.headers_mut() = request.headers().clone();
            spare
        });
        let repeatable = spare.is_some() && is_repeatable(&request);
        let mut upstream = match cached {
            Some(entry) => entry,
            None => self
                .dial(target.clone(), &state.user, secure)
                .await
                .map_err(|_| StatusCode::BAD_GATEWAY)?,
        };
        let request = request.map(|body| {
            Outgoing::Left(Upload {
                body: Some(body),
                progress: Arc::clone(&upstream.progress),
            })
        });
        let sent = upstream.send(request, repeatable).await;
        let mut response = match (sent, spare) {
            (Ok(response), _) => response,
            (Err(true), Some(spare)) => {
                upstream = self
                    .dial(target, &state.user, secure)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                upstream
                    .send(spare, false)
                    .await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?
            }
            (Err(_), _) => return Err(StatusCode::BAD_GATEWAY),
        };
        if *upstream.cancelled.borrow() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let client = client_upgrade.ok_or(StatusCode::BAD_GATEWAY)?;
            let origin = upgrade::on(&mut response);
            upgrade_relay(client, origin, upstream);
            strip_proxy_headers(response.headers_mut());
            arrange(response.headers_mut(), &[]);
            return Ok(response.map(BodyExt::boxed_unsync));
        }
        let progress = Arc::clone(&upstream.progress);
        state.origins.put(key, upstream);
        // Without a body, only the origin's header tells that a longer answer would be chunked.
        let chunked = head
            .then(|| response.headers_mut().remove(header::TRANSFER_ENCODING))
            .flatten();
        strip_hop_headers(response.headers_mut());
        if let Some(chunked) = chunked {
            response
                .headers_mut()
                .insert(header::TRANSFER_ENCODING, chunked);
        }
        if upgrade {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        Ok(response.map(|body| Relayed { body, progress }.boxed_unsync()))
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
async fn first_head(client: &mut BufReader<impl RelayStream>) -> io::Result<Vec<u8>> {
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
            head::Head::Oversized | head::Head::Ready { .. } => return Ok(head),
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
    // first_head 已将最后一次 fill_buf 的内容完整移入 prefix。
    debug_assert!(client.buffer().is_empty());
    let client = client.into_inner();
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
