//! HTTP/2 连接的参数与开头字节，取值与 mihomo 使用的 Go `net/http` 相同。
//!
//! 库默认的 64 KiB 流窗口在高延迟线路上会限制单流速度，SETTINGS 也构成可识别的特征，因此所有 HTTP/2 连接都从这里取参数。

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, Response, StatusCode, header},
    middleware::Next,
};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Instant, Sleep, sleep, timeout},
};

use super::{
    buffer,
    go_http1::{self, Answer},
};

const CLIENT_STREAM_WINDOW: u32 = 4 << 20;
/// Go 在初始的 65535 之外再追加 1 GiB。
const CLIENT_CONNECTION_WINDOW: u32 = (1 << 30) + 65_535;
const CLIENT_FRAME: u32 = 16 << 10;
const CLIENT_HEADERS: u32 = 10 << 20;

const SERVER_WINDOW: u32 = 1 << 20;
pub(crate) const SERVER_FRAME: u32 = 1 << 20;
/// 1 MiB，另加 Go 为十个字段预留的开销。
const SERVER_HEADERS: u32 = (1 << 20) + 320;
const SERVER_STREAMS: u32 = 250;
const HEADER_TABLE: u32 = 4096;

/// sing-mux 把可接收的帧长设为其缓冲区大小。
pub(crate) const MUX_FRAME: u32 = 32 << 10;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER: usize = 9;

pub(crate) type Client<Io> = (
    h2::client::SendRequest<Bytes>,
    h2::client::Connection<Opening<Io>, Bytes>,
);

pub(crate) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
) -> Result<Client<Io>, h2::Error> {
    connect_with_frame(stream, CLIENT_FRAME).await
}

pub(crate) async fn connect_with_frame<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
    frame: u32,
) -> Result<Client<Io>, h2::Error> {
    h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .max_frame_size(frame)
        .max_header_list_size(CLIENT_HEADERS)
        .handshake(Opening::new(stream))
        .await
}

/// 客户端连接在空闲时的处理，由各协议的 `http.Transport` 决定。
#[derive(Default)]
pub(crate) struct Upkeep {
    /// 多久没有读到数据就发出 PING，对端 15 秒内不应答时断开。
    pub(crate) ping: Option<Duration>,
    /// 没有流的连接保留多久。
    pub(crate) close: Option<Duration>,
}

/// 驱动客户端连接，直到断开或空闲到期。
pub(crate) async fn drive<Io: AsyncRead + AsyncWrite + Unpin>(
    mut connection: h2::client::Connection<Opening<Io>, Bytes>,
    upkeep: Upkeep,
) {
    /// Go 等待 TLS 关闭完成的时间。
    const CLOSE: Duration = Duration::from_millis(250);
    let mut idle = upkeep.close.map(Idle::new);
    let mut health = upkeep
        .ping
        .and_then(|interval| Some(Health::new(connection.ping_pong()?, interval)));
    let expired = poll_fn(|context| {
        if Pin::new(&mut connection).poll(context).is_ready() {
            return Poll::Ready(false);
        }
        if let Some(idle) = &mut idle
            && idle.poll(connection.has_streams(), context).is_ready()
        {
            return Poll::Ready(true);
        }
        if let Some(health) = &mut health {
            let last_read = connection.get_mut().last_read;
            ready!(health.poll_lost(last_read, context));
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await;
    if expired {
        let _ = timeout(CLOSE, connection.get_mut().shutdown()).await;
    }
}

/// 从最后一条流结束起计时，PING 与 SETTINGS 不影响。
struct Idle {
    limit: Duration,
    timer: Pin<Box<Sleep>>,
    busy: bool,
}

impl Idle {
    fn new(limit: Duration) -> Self {
        Self {
            limit,
            timer: Box::pin(sleep(limit)),
            busy: false,
        }
    }

    fn poll(&mut self, streams: bool, context: &mut Context<'_>) -> Poll<()> {
        if streams {
            self.busy = true;
            return Poll::Pending;
        }
        if std::mem::take(&mut self.busy) {
            self.timer.as_mut().reset(Instant::now() + self.limit);
        }
        self.timer.as_mut().poll(context)
    }
}

/// 读空闲时以 PING 确认对端仍在。
struct Health {
    handle: h2::PingPong,
    interval: Duration,
    timer: Pin<Box<Sleep>>,
    waiting: bool,
}

impl Health {
    fn new(handle: h2::PingPong, interval: Duration) -> Self {
        Self {
            handle,
            interval,
            timer: Box::pin(sleep(interval)),
            waiting: false,
        }
    }

    fn poll_lost(&mut self, last_read: Instant, context: &mut Context<'_>) -> Poll<()> {
        const TIMEOUT: Duration = Duration::from_secs(15);
        loop {
            if self.waiting
                && let Poll::Ready(answer) = self.handle.poll_pong(context)
            {
                if answer.is_err() {
                    return Poll::Ready(());
                }
                self.waiting = false;
                self.timer.as_mut().reset(last_read + self.interval);
            }
            ready!(self.timer.as_mut().poll(context));
            if self.waiting {
                return Poll::Ready(());
            }
            let due = last_read + self.interval;
            if due > Instant::now() {
                self.timer.as_mut().reset(due);
                continue;
            }
            if self.handle.send_ping(h2::Ping::opaque()).is_err() {
                return Poll::Ready(());
            }
            self.waiting = true;
            self.timer.as_mut().reset(Instant::now() + TIMEOUT);
        }
    }
}

pub(crate) type HyperClient<Io, B> = (
    hyper::client::conn::http2::SendRequest<B>,
    hyper::client::conn::http2::Connection<TokioIo<Opening<Io>>, B, TokioExecutor>,
);

pub(crate) async fn handshake<Io, B>(stream: TokioIo<Io>) -> hyper::Result<HyperClient<Io, B>>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: HttpBody<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>>
        + Unpin
        + Send
        + 'static,
{
    client()
        .handshake(TokioIo::new(Opening::new(stream.into_inner())))
        .await
}

/// hyper 客户端的参数，连接应由 [`Opening`] 包装。
pub(crate) fn client() -> hyper::client::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .initial_stream_window_size(CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .max_frame_size(CLIENT_FRAME)
        .max_header_list_size(CLIENT_HEADERS);
    builder
}

pub(crate) fn reqwest(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .http2_initial_stream_window_size(CLIENT_STREAM_WINDOW)
        .http2_initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .http2_max_frame_size(CLIENT_FRAME)
        .http2_max_header_list_size(CLIENT_HEADERS)
}

/// 服务端连接。与 Go 相同，没有流满 30 秒后发出 GOAWAY，再过 1 秒关闭。
pub(crate) struct Server<Io> {
    connection: h2::server::Connection<Frames<Io>, Bytes>,
    idle: Option<Idle>,
}

type Accepted = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);

impl<Io: AsyncRead + AsyncWrite + Unpin> Server<Io> {
    /// 等待下一个请求，可以随时取消。Go 不交给处理函数的请求在这里应答。
    pub(crate) async fn accept(&mut self) -> Option<Result<Accepted, h2::Error>> {
        poll_fn(|context| {
            loop {
                if let Poll::Ready(accepted) = self.connection.poll_accept(context) {
                    if let Some(idle) = &mut self.idle {
                        idle.busy = true;
                    }
                    let Some(Ok((request, sender))) = accepted else {
                        return Poll::Ready(accepted);
                    };
                    let Some(answer) = refusal(&request) else {
                        return Poll::Ready(Some(Ok((request, sender))));
                    };
                    let _ = self::answer(&answer.without_body(request.method().as_str()), sender);
                    continue;
                }
                let Some(idle) = &mut self.idle else {
                    return Poll::Pending;
                };
                ready!(idle.poll(self.connection.has_streams(), context));
                self.idle = None;
                self.connection.abrupt_shutdown(h2::Reason::NO_ERROR);
            }
        })
        .await
    }
}

pub(crate) async fn accept<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
) -> Result<Server<Io>, h2::Error> {
    accept_with_frame(stream, SERVER_FRAME).await
}

pub(crate) async fn accept_with_frame<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
    frame: u32,
) -> Result<Server<Io>, h2::Error> {
    accept_with_limits(stream, frame, SERVER_HEADERS, Duration::from_secs(30)).await
}

pub(crate) async fn accept_with_limits<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
    frame: u32,
    headers: u32,
    idle: Duration,
) -> Result<Server<Io>, h2::Error> {
    let mut stream = Frames::new(stream);
    stream.linger = true;
    stream.greeting = Some(Greeting::new());
    let mut builder = h2::server::Builder::new();
    if frame == MUX_FRAME {
        // sing-mux 在初始 SETTINGS 中启用扩展 CONNECT。
        builder.enable_connect_protocol();
    }
    let connection = builder
        .header_table_size(HEADER_TABLE)
        .max_concurrent_streams(SERVER_STREAMS)
        .initial_window_size(SERVER_WINDOW)
        .initial_connection_window_size(SERVER_WINDOW)
        .max_frame_size(frame)
        .max_header_list_size(headers)
        // Go 立即忘记已结束的流，对迟到的 DATA 以 STREAM_CLOSED 重置，且不限次数。
        .max_concurrent_reset_streams(0)
        .max_local_error_reset_streams(None)
        .handshake(stream)
        .await?;
    Ok(Server {
        connection,
        idle: Some(Idle::new(idle)),
    })
}

pub(crate) fn server() -> hyper::server::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .header_table_size(HEADER_TABLE)
        .max_concurrent_streams(SERVER_STREAMS)
        .initial_stream_window_size(SERVER_WINDOW)
        .initial_connection_window_size(SERVER_WINDOW)
        .max_frame_size(SERVER_FRAME)
        .max_header_list_size(SERVER_HEADERS);
    builder
}

/// Go 的 HTTP/2 服务端自行应答的请求。
pub(crate) fn refusal(request: &Request<impl Sized>) -> Option<Answer> {
    if request
        .extensions()
        .get::<h2::ext::HeaderListTooLong>()
        .is_some()
    {
        let body = "<h1>HTTP Error 431</h1><p>Request Header Field(s) Too Large</p>".to_owned();
        return Some(Answer {
            status: 431,
            headers: vec![("Content-Type", "text/html; charset=utf-8".to_owned())],
            length: Some(body.len()),
            body,
        });
    }
    let headers = request.headers();
    for name in [
        "Connection",
        "Keep-Alive",
        "Proxy-Connection",
        "Transfer-Encoding",
        "Upgrade",
    ] {
        if headers.contains_key(name) {
            let message = format!("request header \"{name}\" is not valid in HTTP/2");
            return Some(Answer::text(400, &message));
        }
    }
    let mut encodings = headers.get_all(header::TE).iter();
    if let Some(first) = encodings.next()
        && (encodings.next().is_some() || !matches!(first.as_bytes(), b"" | b"trailers"))
    {
        let message = "request header \"TE\" may only be \"trailers\" in HTTP/2";
        return Some(Answer::text(400, message));
    }
    (request.method() == Method::OPTIONS && request.uri().path() == "*").then(Answer::options)
}

/// 在由 hyper 处理的服务端前应答 [`refusal`] 选出的请求。
pub(crate) async fn screen(request: Request<Body>, next: Next) -> Response<Body> {
    match refusal(&request) {
        Some(answer) => answer
            .without_body(request.method().as_str())
            .into_response(),
        None => next.run(request).await,
    }
}

/// 发出内容已知的应答。
pub(crate) fn answer(
    answer: &Answer,
    mut sender: h2::server::SendResponse<Bytes>,
) -> io::Result<()> {
    let body = Bytes::from(answer.body.clone());
    let mut stream = sender
        .send_response(answer_head(answer)?, body.is_empty())
        .map_err(io::Error::other)?;
    if !body.is_empty() {
        stream.send_data(body, true).map_err(io::Error::other)?;
    }
    Ok(())
}

/// 应答头，字段顺序与 Go 的 HTTP/2 服务端相同。
pub(crate) fn answer_head(answer: &Answer) -> io::Result<Response<()>> {
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(*name, value);
    }
    if let Some(length) = answer.length {
        response = response.header(header::CONTENT_LENGTH, length);
    }
    response
        .header(header::DATE, go_http1::date())
        .body(())
        .map_err(io::Error::other)
}

/// 请求的目标主机，相当于 Go 的 `Request.Host`。
pub(crate) fn host(request: &Request<impl Sized>) -> String {
    let extensions = request.extensions();
    if let Some(authority) = request.uri().authority() {
        authority.as_str().to_owned()
    } else if let Some(authority) = extensions.get::<h2::ext::RawAuthority>() {
        authority.0.clone()
    } else {
        let host = request.headers().get(header::HOST);
        host.map_or_else(String::new, |host| {
            String::from_utf8_lossy(host.as_bytes()).into_owned()
        })
    }
}

/// HTTP/2 请求的正文。
pub(crate) struct RequestBody {
    stream: h2::RecvStream,
    length: Option<u64>,
}

impl RequestBody {
    pub(crate) fn wrap(request: Request<h2::RecvStream>) -> Request<Body> {
        let length = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok()?.parse().ok());
        request.map(|stream| Body::new(Self { stream, length }))
    }
}

impl HttpBody for RequestBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        let Some(chunk) = ready!(self.stream.poll_data(context)) else {
            return Poll::Ready(None);
        };
        Poll::Ready(Some(chunk.and_then(|chunk| {
            self.stream.flow_control().release_capacity(chunk.len())?;
            Ok(Frame::data(chunk))
        })))
    }

    fn is_end_stream(&self) -> bool {
        self.stream.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.length
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

/// 发出应答，对端重置流时丢弃其余正文。
pub(crate) async fn reply(
    response: Response<Body>,
    mut sender: h2::server::SendResponse<Bytes>,
) -> Result<(), h2::Error> {
    let (parts, mut body) = response.into_parts();
    let mut ended = body.is_end_stream();
    let mut stream = sender.send_response(Response::from_parts(parts, ()), ended)?;
    while !ended {
        let frame = tokio::select! {
            frame = body.frame() => frame,
            reset = poll_fn(|context| stream.poll_reset(context)) => return reset.map(drop),
        };
        let Some(frame) = frame else {
            return stream.send_data(Bytes::new(), true);
        };
        let Some(mut data) = frame.ok().and_then(|frame| frame.into_data().ok()) else {
            stream.send_reset(h2::Reason::INTERNAL_ERROR);
            return Ok(());
        };
        ended = body.is_end_stream();
        while !data.is_empty() {
            stream.reserve_capacity(data.len());
            let Some(capacity) = poll_fn(|context| stream.poll_capacity(context)).await else {
                return Ok(());
            };
            let chunk = data.split_to(capacity?.min(data.len()));
            stream.send_data(chunk, ended && data.is_empty())?;
        }
    }
    Ok(())
}

/// 处理函数只写状态码时的应答头。没有正文就结束的应答带长度。
pub(crate) fn head(status: StatusCode, end: bool) -> Response<()> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    if end {
        let length = HeaderValue::from_static("0");
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length);
    }
    if let Ok(date) = HeaderValue::from_str(&go_http1::date()) {
        response.headers_mut().insert(header::DATE, date);
    }
    response
}

/// 识别明文的 HTTP/2 前言，返回读出的字节和是否匹配。
///
/// 与 Go 相同，先比较前 14 字节，相符才等待其余部分。
pub(crate) async fn preface(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<(Vec<u8>, bool)> {
    let mut prefix = Vec::with_capacity(PREFACE.len());
    for end in [14, PREFACE.len()] {
        while prefix.len() < end {
            let mut left = (&mut *stream).take((end - prefix.len()) as u64);
            if left.read_buf(&mut prefix).await? == 0 {
                return Ok((prefix, false));
            }
        }
        if prefix != PREFACE[..end] {
            return Ok((prefix, false));
        }
    }
    Ok((prefix, true))
}

/// 按 Go 的方式切分写出：DATA 与 HEADERS 帧的首部和内容合在一起，每帧单独写出一次，其他帧可以合并。
///
/// 经 TLS 传输时写出的边界就是记录的边界。首部与内容分开会让每个 DATA 帧多出一条长度固定的记录，几帧
/// 合并又会少掉 Go 必有的短记录。
pub(crate) struct Frames<Io> {
    inner: Io,
    /// 当前 DATA 或 HEADERS 帧尚未收下的长度。
    left: usize,
    pending: Vec<u8>,
    sent: usize,
    /// 发出 GOAWAY 后是否等待片刻再关闭，让对端来得及读完。
    linger: bool,
    /// Go 的客户端正常关闭时不发 GOAWAY，直接结束连接。
    client: bool,
    closing: Option<Pin<Box<Sleep>>>,
    /// 服务端尚未收到客户端的 SETTINGS。
    greeting: Option<Greeting>,
}

/// Go 的服务端在 10 秒内没有收齐连接前言，或此后 2 秒内没有收到 SETTINGS 时直接断开。
struct Greeting {
    received: usize,
    deadline: Pin<Box<Sleep>>,
}

impl Greeting {
    fn new() -> Self {
        Self {
            received: 0,
            deadline: Box::pin(sleep(Duration::from_secs(10))),
        }
    }

    /// 记下新收到的长度，返回是否已经收到 SETTINGS。前言之后的第一帧只能是 SETTINGS。
    fn advance(&mut self, count: usize) -> bool {
        let before = self.received;
        self.received += count;
        if before < PREFACE.len() && self.received >= PREFACE.len() {
            let deadline = Instant::now() + Duration::from_secs(2);
            self.deadline.as_mut().reset(deadline);
        }
        self.received >= PREFACE.len() + FRAME_HEADER
    }
}

/// 一次写出的上限，为 TLS 记录长度的整数倍，长帧分几次写出时记录仍与一次写出相同。
const MAX_WRITE: usize = 2 * (16 << 10);

impl<Io> Frames<Io> {
    pub(crate) fn new(inner: Io) -> Self {
        Self {
            inner,
            left: 0,
            pending: Vec::new(),
            sent: 0,
            linger: false,
            client: false,
            closing: None,
            greeting: None,
        }
    }

    /// 从 `input` 中收下接下来应当一次写出的内容，返回用掉的长度。
    fn collect(&mut self, input: &[io::IoSlice<'_>]) -> usize {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const GOAWAY: u8 = 7;
        const CONTINUATION: u8 = 9;
        let mut source = Source { input, offset: 0 };
        let total = source.remaining();
        self.pending = buffer::take(total.min(MAX_WRITE));
        if self.left > 0 {
            self.left -= source.copy(self.left.min(MAX_WRITE), &mut self.pending);
            return self.pending.len();
        }
        while let Some(header) = source.peek() {
            if self.client && header[3] == GOAWAY {
                let start = self.pending.len();
                source.copy(FRAME_HEADER + 8, &mut self.pending);
                if self.pending[start..].ends_with(&[0; 4]) {
                    self.pending.truncate(start);
                }
                continue;
            }
            let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            let frame = FRAME_HEADER + length;
            let alone = matches!(header[3], DATA | HEADERS);
            let room = MAX_WRITE - self.pending.len();
            if !self.pending.is_empty() && (alone || frame > room) {
                break;
            }
            self.left = frame - source.copy(frame.min(room), &mut self.pending);
            // 分成几帧的头部不拆开。
            if self.left > 0
                || header[3] == DATA
                || alone && source.peek().is_none_or(|next| next[3] != CONTINUATION)
            {
                break;
            }
        }
        if self.pending.is_empty() && source.remaining() == total {
            source.copy(total.min(MAX_WRITE), &mut self.pending);
        }
        total - source.remaining()
    }
}

/// 依次读取分散的输入。
struct Source<'a, 'b> {
    input: &'a [io::IoSlice<'b>],
    offset: usize,
}

impl Source<'_, '_> {
    fn remaining(&self) -> usize {
        self.input.iter().map(|part| part.len()).sum::<usize>() - self.offset
    }

    fn copy(&mut self, length: usize, output: &mut Vec<u8>) -> usize {
        let start = output.len();
        while output.len() - start < length
            && let Some(part) = self.input.first()
        {
            let part = &part[self.offset..];
            let count = part.len().min(length - (output.len() - start));
            output.extend_from_slice(&part[..count]);
            self.offset += count;
            if count == part.len() {
                self.input = &self.input[1..];
                self.offset = 0;
            }
        }
        output.len() - start
    }

    /// 接下来一帧的首部，不移动位置。
    fn peek(&self) -> Option<[u8; FRAME_HEADER]> {
        let mut header = [0; FRAME_HEADER];
        let mut bytes = self
            .input
            .iter()
            .flat_map(|part| part.iter())
            .skip(self.offset);
        for byte in &mut header {
            *byte = *bytes.next()?;
        }
        Some(header)
    }
}

impl<Io: AsyncWrite + Unpin> Frames<Io> {
    fn poll_drain(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let count =
                ready!(Pin::new(&mut self.inner).poll_write(context, &self.pending[self.sent..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        if self.sent > 0 {
            self.sent = 0;
            buffer::put(&mut self.pending);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io> Drop for Frames<Io> {
    fn drop(&mut self) {
        buffer::put(&mut self.pending);
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Frames<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let Poll::Ready(result) = Pin::new(&mut self.inner).poll_read(context, output) else {
            if let Some(greeting) = &mut self.greeting {
                ready!(greeting.deadline.as_mut().poll(context));
                self.linger = false;
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            return Poll::Pending;
        };
        let count = output.filled().len() - before;
        if result.is_err() || count == 0 {
            // 对端已经离开，不必再等。
            self.linger = false;
        }
        if let Some(greeting) = &mut self.greeting
            && greeting.advance(count)
        {
            self.greeting = None;
        }
        Poll::Ready(result)
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Frames<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(context, &[io::IoSlice::new(input)])
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(context))?;
        let count = self.collect(input);
        // 数据已收下，未写完的部分由后续的写出或刷新继续。
        match self.poll_drain(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(count)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(context))?;
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        const LINGER: Duration = Duration::from_secs(1);
        ready!(self.poll_drain(context))?;
        if self.linger {
            ready!(Pin::new(&mut self.inner).poll_flush(context))?;
            let timer = self.closing.get_or_insert_with(|| Box::pin(sleep(LINGER)));
            ready!(timer.as_mut().poll(context));
            self.linger = false;
        }
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// 让客户端的连接前言、SETTINGS 和连接窗口更新合为一次写出。
///
/// Go 在一次写入中发出这三部分，随后才发请求头。h2 会单独写出 24 字节的前言，在外层 TLS 上多出一条长度固定的记录。
pub(crate) struct Opening<Io> {
    inner: Frames<Io>,
    held: Vec<u8>,
    sent: usize,
    state: State,
    last_read: Instant,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Holding,
    Sending,
    Done,
}

impl<Io> Opening<Io> {
    pub(crate) fn new(inner: Io) -> Self {
        let mut inner = Frames::new(inner);
        inner.client = true;
        Self {
            inner,
            held: Vec::new(),
            sent: 0,
            state: State::Holding,
            last_read: Instant::now(),
        }
    }
}

impl<Io: AsyncWrite + Unpin> Opening<Io> {
    /// 暂存开头的字节，返回本次接收的长度。前言之后的一次写入截到连接窗口更新为止。
    fn hold(&mut self, input: &[u8]) -> usize {
        if self.held.len() < PREFACE.len() {
            let length = input.len().min(PREFACE.len() - self.held.len());
            self.held.extend_from_slice(&input[..length]);
            return length;
        }
        let length = opening_frames(input);
        self.held.extend_from_slice(&input[..length]);
        self.state = State::Sending;
        length
    }

    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state != State::Sending {
            return Poll::Ready(Ok(()));
        }
        while self.sent < self.held.len() {
            let count = ready!(
                Pin::new(&mut self.inner.inner).poll_write(context, &self.held[self.sent..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.held = Vec::new();
        self.state = State::Done;
        Poll::Ready(Ok(()))
    }
}

/// 开头的 SETTINGS 与连接窗口更新的总长度。内容与预期不符时返回全部长度。
fn opening_frames(input: &[u8]) -> usize {
    const SETTINGS: u8 = 4;
    const WINDOW_UPDATE: u8 = 8;
    let mut end = 0;
    for kind in [SETTINGS, WINDOW_UPDATE] {
        let Some(header) = input.get(end..end + FRAME_HEADER) else {
            break;
        };
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        if header[3] != kind || input.len() < end + FRAME_HEADER + length {
            break;
        }
        end += FRAME_HEADER + length;
    }
    if end == 0 { input.len() } else { end }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Opening<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = ready!(Pin::new(&mut self.inner).poll_read(context, output));
        self.last_read = Instant::now();
        Poll::Ready(result)
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Opening<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == State::Holding {
            return Poll::Ready(Ok(self.hold(input)));
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_write(context, input)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.state == State::Holding {
            let first = input.iter().find(|part| !part.is_empty());
            return Poll::Ready(Ok(first.map_or(0, |part| self.hold(part))));
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_write_vectored(context, input)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;

    /// 逐次记录写入的长度。
    struct Writes<Io>(Io, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl<Io: AsyncRead + Unpin> AsyncRead for Writes<Io> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, output)
        }
    }

    impl<Io: AsyncWrite + Unpin> AsyncWrite for Writes<Io> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let result = Pin::new(&mut self.0).poll_write(context, input);
            if let Poll::Ready(Ok(count)) = result {
                self.1.lock().unwrap().push(input[..count].to_vec());
            }
            result
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(context)
        }
    }

    #[tokio::test]
    async fn mux_server_appends_extended_connect_after_go_settings() {
        let (local, mut remote) = duplex(1024);
        remote.write_all(PREFACE).await.unwrap();
        remote
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _server = accept_with_frame(local, MUX_FRAME).await.unwrap();

        let mut expected = vec![0, 0, 36, 4, 0, 0, 0, 0, 0];
        for (key, value) in [
            (5_u16, 32768_u32),
            (3, 250),
            (6, 1_048_896),
            (1, 4096),
            (4, 1_048_576),
            (8, 1),
        ] {
            expected.extend(key.to_be_bytes());
            expected.extend(value.to_be_bytes());
        }
        let mut received = vec![0; expected.len()];
        timeout(Duration::from_secs(2), remote.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn client_opening_is_one_write_with_go_settings() {
        let (local, mut remote) = duplex(1 << 16);
        let writes = std::sync::Arc::default();
        let (mut sender, connection) = connect(Writes(local, std::sync::Arc::clone(&writes)))
            .await
            .unwrap();
        let request = Request::get("https://edge.test/").body(()).unwrap();
        let _response = sender.send_request(request, true).unwrap();
        let driver = tokio::spawn(connection);

        // Go 发出的字节：前言、四项 SETTINGS、1 GiB 连接窗口。
        let mut expected = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        expected.extend([0, 0, 24, 4, 0, 0, 0, 0, 0]);
        for (key, value) in [(2_u16, 0_u32), (4, 4 << 20), (5, 16384), (6, 10 << 20)] {
            expected.extend(key.to_be_bytes());
            expected.extend(value.to_be_bytes());
        }
        expected.extend([0, 0, 4, 8, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]);
        let mut received = vec![0; expected.len() + FRAME_HEADER];
        remote.read_exact(&mut received).await.unwrap();
        assert_eq!(received[..expected.len()], expected);
        assert_eq!(received[expected.len() + 3], 1);
        assert_eq!(writes.lock().unwrap()[0], expected);
        driver.abort();
    }

    #[tokio::test]
    async fn data_frames_are_written_one_by_one() {
        let frame = |kind: u8, length: usize| {
            let mut frame = (length as u32).to_be_bytes()[1..].to_vec();
            frame.extend([kind, 0, 0, 0, 0, 1]);
            frame.resize(FRAME_HEADER + length, 7);
            frame
        };
        let (local, mut remote) = duplex(1 << 20);
        let writes = std::sync::Arc::<std::sync::Mutex<Vec<Vec<u8>>>>::default();
        let mut frames = Frames::new(Writes(local, std::sync::Arc::clone(&writes)));
        let sent = [
            frame(4, 6),
            frame(8, 4),
            frame(1, 40),
            frame(9, 5),
            frame(0, 100),
            frame(0, 70_000),
            frame(8, 4),
            frame(0, 0),
        ]
        .concat();
        let (first, second) = sent.split_at(150);
        let mut buffer = tokio_util::bytes::Buf::chain(first, second);
        while tokio_util::bytes::Buf::has_remaining(&buffer) {
            tokio::io::AsyncWriteExt::write_buf(&mut frames, &mut buffer)
                .await
                .unwrap();
        }
        let mut received = vec![0; sent.len()];
        remote.read_exact(&mut received).await.unwrap();
        assert_eq!(received, sent);
        let lengths = writes
            .lock()
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>();
        assert_eq!(lengths, [28, 63, 109, 32768, 32768, 4473, 13, 9]);
    }

    #[test]
    fn unexpected_opening_is_forwarded_whole() {
        assert_eq!(opening_frames(b"short"), 5);
        assert_eq!(opening_frames(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 7]), 10);
        assert_eq!(opening_frames(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 7]), 9);
    }
}
