mod fallback;
mod upload;

use std::{
    collections::HashMap,
    convert::Infallible,
    error::Error,
    io,
    ops::RangeInclusive,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version, header},
};
use futures_util::{TryStreamExt, stream};
use http_body_util::LengthLimitError;
use hyper::{
    body::{Body as HttpBody, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use rand::Rng;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader, join},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_util::{
    io::StreamReader,
    sync::{CancellationToken, PollSender},
    task::AbortOnDropHandle,
};

use crate::{
    outbound::xhttp::{
        RangeOption,
        layout::{LayoutOptions, receive::Layout},
        normalize_path,
    },
    runtime::Snapshot,
    tunnel::{
        buffer,
        go_http1::{self, Answer},
        go_http2, grpc,
        replay::Replay,
        statistics::Manager,
        vless_encryption,
    },
};

use crate::inbound::{
    IDLE_TIMEOUT,
    websocket::{self, Accepted},
};

use super::{HANDSHAKE_TIMEOUT, Peer, User, serve_request};
use upload::{Input, Session, Sessions};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(in crate::inbound) struct Options {
    mode: String,
    path: String,
    host: String,
    no_sse_header: bool,
    sc_stream_up_server_secs: RangeOption,
    sc_max_buffered_posts: RangeOption,
    sc_max_each_post_bytes: RangeOption,
    #[serde(flatten)]
    layout: LayoutOptions,
}

pub(super) struct Server {
    mode: String,
    path: String,
    host: String,
    layout: Layout,
    sessions: Arc<Sessions>,
    stream_up_secs: RangeInclusive<usize>,
    max_post_bytes: usize,
    no_sse_header: bool,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
    decryption: Option<Arc<vless_encryption::ServerInstance>>,
}

impl Server {
    pub(super) fn new(
        options: Options,
        websocket_path: &str,
        grpc_path: Option<&Arc<str>>,
        decryption: Option<Arc<vless_encryption::ServerInstance>>,
    ) -> io::Result<Option<Self>> {
        if options.path.is_empty() && options.mode.is_empty() && options.host.is_empty() {
            return Ok(None);
        }
        if !matches!(
            options.mode.as_str(),
            "" | "auto" | "stream-one" | "stream-up" | "packet-up"
        ) {
            return Err(super::invalid("unsupported XHTTP mode"));
        }
        let stream_up_secs = options
            .sc_stream_up_server_secs
            .parse(20..=80)
            .ok_or_else(|| super::invalid("invalid XHTTP stream-up keepalive"))?;
        let max_packets = options
            .sc_max_buffered_posts
            .parse(30..=30)
            .map(|range| *range.end())
            .filter(|&limit| limit > 0)
            .ok_or_else(|| super::invalid("invalid XHTTP packet queue limit"))?;
        let max_post_bytes = options
            .sc_max_each_post_bytes
            .parse(1_000_000..=1_000_000)
            .map(|range| *range.end())
            .filter(|&limit| limit > 0)
            .ok_or_else(|| super::invalid("invalid XHTTP POST limit"))?;
        let layout = Layout::new(options.layout)?;
        Ok(Some(Self {
            path: normalize_path(options.path, layout.uses_path()),
            host: without_port(&options.host).to_lowercase(),
            mode: options.mode,
            layout,
            sessions: Arc::new(Sessions::new(max_packets)),
            stream_up_secs,
            max_post_bytes,
            no_sse_header: options.no_sse_header,
            websocket_path: websocket_path.to_owned(),
            grpc_path: grpc_path.cloned(),
            decryption,
        }))
    }

    /// 其他传输共用的 `ServeMux` 模式。只有 XHTTP 时 mihomo 不使用 `ServeMux`。
    fn mux(&self) -> Option<&str> {
        (self.grpc_path.is_some() || !self.websocket_path.is_empty())
            .then_some(&self.websocket_path)
    }

    pub(super) async fn serve(
        self: &Arc<Self>,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        negotiated: bool,
        users: &Arc<HashMap<[u8; 16], User>>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let application = Application {
            server: Arc::clone(self),
            users: Arc::clone(users),
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
        };
        if negotiated {
            return application.serve_http2(stream).await;
        }
        let (prefix, http2) = timeout(HANDSHAKE_TIMEOUT, go_http2::preface(&mut stream)).await??;
        let stream = Replay {
            prefix: prefix.into(),
            stream,
        };
        if http2 {
            return application.serve_http2(stream).await;
        }
        // 其余请求按 Go 的规则应答，遇到 XHTTP 请求时再原样交给 hyper。
        let other = |request: &go_http1::Request| {
            let path = request.decoded_path();
            path.starts_with(&self.path) || self.grpc_path.as_deref() == Some(&path)
        };
        let accepted = websocket::accept_or(BufReader::new(stream), self.mux(), other).await?;
        let (request, stream) = match accepted {
            Some(Accepted::Other(request, stream)) => (request, stream),
            Some(Accepted::Upgraded(stream, early_data)) => {
                application.relay(stream, early_data).await;
                return Ok(());
            }
            None => return Ok(()),
        };
        let service = service_fn(move |request: Request<Incoming>| {
            let application = application.clone();
            async move {
                let head = request.method() == Method::HEAD;
                let close = request.version() == Version::HTTP_11
                    && has_token(request.headers(), header::CONNECTION, "close");
                let response = application.respond(request.map(Body::new)).await;
                Ok::<_, Infallible>(arrange(response, false, head, close))
            }
        });
        let io = TokioIo::new(Replay::unbuffer(request.raw, stream));
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(IDLE_TIMEOUT)
            .half_close(true)
            .title_case_headers(true)
            .serve_connection(io, service)
            .with_upgrades()
            .await
            .map_err(io::Error::other)
    }
}

#[derive(Clone)]
struct Application {
    server: Arc<Server>,
    users: Arc<HashMap<[u8; 16], User>>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
}

impl Application {
    async fn serve_http2(
        self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> io::Result<()> {
        let mut connection = timeout(HANDSHAKE_TIMEOUT, go_http2::accept(stream))
            .await?
            .map_err(io::Error::other)?;
        while let Some(accepted) = connection.accept().await {
            let (request, sender) = accepted.map_err(io::Error::other)?;
            let application = self.clone();
            tokio::spawn(async move {
                let server = &application.server;
                if let Some(path) = &server.grpc_path
                    && request.uri().path() == &**path
                    && !path.starts_with(&server.path)
                    && grpc::matches_request(&request)
                {
                    if let Ok(Some(stream)) = grpc::accept(request, sender, path, "") {
                        application.relay(stream, Bytes::new()).await;
                    }
                    return;
                }
                let head = request.method() == Method::HEAD;
                let request = go_http2::RequestBody::wrap(request);
                let response = application.respond(request).await;
                let _ = go_http2::reply(arrange(response, true, head, false), sender).await;
            });
        }
        Ok(())
    }

    async fn respond(self, request: Request<Body>) -> Response<Body> {
        let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
        let Some(suffix) = path.strip_prefix(&self.server.path) else {
            let path = path.into_owned();
            return self.fallback(request, &path);
        };
        let host = request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .unwrap_or_default();
        if !self.server.host.is_empty() && self.server.host != without_port(host).to_lowercase() {
            return not_found(Response::new(Body::empty()));
        }
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        mirror_header(
            headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            &request,
            header::ORIGIN,
        );
        if self.server.layout.needs_credentials() {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if self.server.layout.write_padding(headers).is_err() {
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return response;
        }
        if request.method() == Method::OPTIONS {
            mirror_header(
                headers,
                header::ACCESS_CONTROL_ALLOW_METHODS,
                &request,
                header::ACCESS_CONTROL_REQUEST_METHOD,
            );
            mirror_header(
                headers,
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                &request,
                header::ACCESS_CONTROL_REQUEST_HEADERS,
            );
            return response;
        }
        if !self.server.layout.valid_padding(&request) {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xpadding\n");
        }
        let (session, sequence) = self.server.layout.metadata(&request, suffix);
        if session.is_empty() {
            if request.method() == Method::GET
                || !sequence.is_empty()
                || self.server.mode == "packet-up"
            {
                return not_found(response);
            }
            stream_headers(&mut response, false);
            *response.body_mut() = self.stream(request_body(request.into_body()), false);
            return response;
        }

        let entry = self.server.sessions.get(&session);
        if request.method() == Method::GET {
            if !sequence.is_empty() || self.server.mode == "stream-one" {
                return not_found(response);
            }
            let input = self.server.sessions.download(session, entry);
            stream_headers(&mut response, !self.server.no_sse_header);
            *response.body_mut() = self.stream(input, false);
            return response;
        }
        if sequence.is_empty() && matches!(self.server.mode.as_str(), "" | "auto" | "stream-up") {
            return self.stream_upload(response, request, entry);
        }
        if !sequence.is_empty() && matches!(self.server.mode.as_str(), "" | "auto" | "packet-up") {
            return self
                .packet_upload(response, request, entry, &sequence)
                .await;
        }
        not_found(response)
    }

    fn stream_upload(
        &self,
        mut response: Response<Body>,
        request: Request<Body>,
        session: Arc<Session>,
    ) -> Response<Body> {
        let closed = CancellationToken::new();
        let keepalive = *self.server.stream_up_secs.end() > 0
            && (self.server.layout.obfuscated_padding()
                || nonempty_header(request.headers(), header::REFERER));
        if let Err(error) = session.set_upload(request_body(request.into_body()), closed.clone()) {
            return plain_error(response, StatusCode::CONFLICT, error.message());
        }
        stream_headers(&mut response, !self.server.no_sse_header);
        let close_upload = closed.clone().drop_guard();
        let interval = self.server.stream_up_secs.clone();
        let server = Arc::clone(&self.server);
        let state = (closed, close_upload, interval, server, true);
        *response.body_mut() = Body::from_stream(stream::unfold(state, move |state| async move {
            let (closed, close_upload, interval, server, first) = state;
            if !keepalive {
                closed.cancelled().await;
                return None;
            }
            if !first {
                let delay = Duration::from_secs(rand::rng().random_range(interval.clone()) as u64);
                tokio::select! {
                    _ = closed.cancelled() => return None,
                    _ = sleep(delay) => {}
                }
            }
            let padding = server.layout.repeat_padding();
            if closed.is_cancelled() || padding.is_empty() {
                closed.cancelled().await;
                return None;
            }
            Some((
                Ok::<_, Infallible>(Bytes::from(padding)),
                (closed, close_upload, interval, server, false),
            ))
        }));
        response
    }

    async fn packet_upload(
        &self,
        mut response: Response<Body>,
        request: Request<Body>,
        session: Arc<Session>,
        sequence: &str,
    ) -> Response<Body> {
        let (parts, body) = request.into_parts();
        let mut data = match self.server.layout.packet_fields(&parts.headers) {
            Ok(data) => data,
            Err(error) => return plain_error(response, StatusCode::BAD_REQUEST, error),
        };
        let maximum = self.server.max_post_bytes;
        let body_data = if self.server.layout.packet_uses_body() {
            if body
                .size_hint()
                .exact()
                .is_some_and(|length| length > maximum as u64)
            {
                return plain_error(response, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n");
            }
            match to_bytes(body, maximum).await {
                Ok(data) => data,
                Err(error)
                    if error
                        .source()
                        .is_some_and(|cause| cause.is::<LengthLimitError>()) =>
                {
                    return plain_error(
                        response,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "body too large\n",
                    );
                }
                Err(_) => {
                    return plain_error(response, StatusCode::BAD_REQUEST, "failed to read body\n");
                }
            }
        } else {
            Bytes::new()
        };
        let length = data.len() + body_data.len();
        if length > maximum {
            return plain_error(response, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n");
        }
        if sequence.starts_with('+') {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xhttp seq\n");
        }
        let Ok(sequence) = sequence.parse::<u64>() else {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xhttp seq\n");
        };
        let payload = if data.is_empty() {
            body_data
        } else {
            data.extend_from_slice(&body_data);
            Bytes::from(data)
        };
        if let Err(error) = session.push(sequence, payload).await {
            return plain_error(response, StatusCode::INTERNAL_SERVER_ERROR, error.message());
        }
        if length == 0 {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        response
    }

    /// 下行正文。每次写入成为一段，`grpc` 时各自封装为一条消息。
    fn stream(self, input: Input, grpc: bool) -> Body {
        let (sender, receiver) = mpsc::channel(1);
        let output = Output {
            sender: PollSender::new(sender),
            grpc,
        };
        let transport = join(input, output);
        let task = AbortOnDropHandle::new(tokio::spawn(self.relay(transport, Bytes::new())));
        Body::from_stream(stream::unfold(
            (receiver, task),
            |(mut receiver, task)| async move {
                let chunk: Bytes = receiver.recv().await?;
                Some((Ok::<_, Infallible>(chunk), (receiver, task)))
            },
        ))
    }

    async fn relay(
        self,
        transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        early_data: Bytes,
    ) {
        if let Err(error) = serve_request(
            transport,
            early_data,
            self.server.decryption.as_ref(),
            &self.users,
            &self.peer,
            &self.snapshot,
            &self.manager,
        )
        .await
            && self.snapshot.config.log_level() == crate::config::LogLevel::Debug
        {
            eprintln!("oxidepath: VLESS HTTP stream {error}");
        }
    }
}

/// 把每次写入的内容作为一段交给应答正文，边界与写入相同。
struct Output {
    sender: PollSender<Bytes>,
    grpc: bool,
}

impl AsyncWrite for Output {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.grpc {
            buffer::reserve(grpc::HEADROOM);
        }
        let closed = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        ready!(self.sender.poll_reserve(context)).map_err(closed)?;
        let input = &input[..input.len().min(buffer::LARGE)];
        let chunk = if self.grpc {
            grpc::encode_frame(input)
        } else {
            Bytes::copy_from_slice(input)
        };
        self.sender.send_item(chunk).map_err(closed)?;
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.close();
        Poll::Ready(Ok(()))
    }
}

/// 按 Go 服务端的顺序排列应答头：字段按名称排序，HTTP/1.1 随后是 `Date`、`Content-Length` 与
/// `Connection`，HTTP/2 随后是 `content-length` 与 `date`。
fn arrange(response: Response<Body>, http2: bool, head: bool, close: bool) -> Response<Body> {
    let (mut parts, mut body) = response.into_parts();
    let mut fields: Vec<_> = std::mem::take(&mut parts.headers)
        .into_iter()
        .filter_map(|(name, value)| Some((name?, value)))
        .collect();
    fields.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));
    let mut length = fields
        .iter()
        .position(|(name, _)| name == header::CONTENT_LENGTH)
        .map(|index| fields.remove(index).1);
    if length.is_none() && parts.status != StatusCode::SWITCHING_PROTOCOLS {
        length = body
            .size_hint()
            .exact()
            .filter(|length| !head || *length > 0)
            .map(HeaderValue::from);
    }
    if head && body.size_hint().exact().is_some() {
        body = Body::empty();
    }
    let length = length.map(|length| (header::CONTENT_LENGTH, length));
    let date = HeaderValue::from_str(&go_http1::date())
        .ok()
        .map(|date| (header::DATE, date));
    if http2 {
        fields.extend(length.into_iter().chain(date));
    } else {
        fields.extend(date.into_iter().chain(length));
        if close {
            fields.push((header::CONNECTION, HeaderValue::from_static("close")));
        }
    }
    for (name, value) in fields {
        parts.headers.append(name, value);
    }
    Response::from_parts(parts, body)
}

/// 把 Go `ServeMux` 的应答转成 hyper 的应答。
fn answered(answer: Answer) -> Response<Body> {
    let mut response = Response::new(Body::from(answer.body));
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or_default();
    let headers = response.headers_mut();
    for (name, value) in answer.headers {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            headers.insert(name, value);
        }
    }
    if let Some(length) = answer.length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    }
    response
}

fn has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

fn stream_headers(response: &mut Response<Body>, sse: bool) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    if sse {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
    }
}

fn request_body(body: Body) -> Input {
    Box::pin(StreamReader::new(
        body.into_data_stream().map_err(io::Error::other),
    ))
}

fn nonempty_header(headers: &HeaderMap, name: header::HeaderName) -> bool {
    headers.get(name).is_some_and(|value| !value.is_empty())
}

fn without_port(host: &str) -> &str {
    if let Some((address, _)) = host
        .strip_prefix('[')
        .and_then(|host| host.split_once("]:"))
    {
        return address;
    }
    match host.split_once(':') {
        Some((address, port)) if !port.contains(':') => address,
        _ => host,
    }
}

fn mirror_header(
    response: &mut HeaderMap,
    output: header::HeaderName,
    request: &Request<Body>,
    input: header::HeaderName,
) {
    response.insert(
        output,
        request
            .headers()
            .get(input)
            .filter(|value| !value.is_empty())
            .cloned()
            .unwrap_or(HeaderValue::from_static("*")),
    );
}

fn not_found(response: Response<Body>) -> Response<Body> {
    plain_error(response, StatusCode::NOT_FOUND, "404 page not found\n")
}

fn plain_error(
    mut response: Response<Body>,
    status: StatusCode,
    message: &'static str,
) -> Response<Body> {
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    *response.body_mut() = Body::from(message);
    response
}
