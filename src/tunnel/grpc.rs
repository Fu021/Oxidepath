pub(crate) mod client;

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::http::{Method, Request, Response, StatusCode, header};
use futures_util::Stream as StreamSource;
use h2::{RecvStream, SendStream, client::ResponseFuture, server::SendResponse};
use hyper::body::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    buffer,
    go_http1::{self, Answer, Route},
};

pub(crate) const CONTENT_TYPE: &str = "application/grpc";
/// 每条消息承载一次写入的内容，与 mihomo 相同。转发缓冲为它的首部留出这么多字节。
pub(crate) const HEADROOM: usize = 16;
/// 对端的 SETTINGS 到达前建立的流，Go 客户端始终按默认帧长切分。
pub(crate) const DEFAULT_FRAME: usize = 16 << 10;

pub(crate) fn service_path(service: &str) -> String {
    if service.starts_with('/') {
        service.to_owned()
    } else {
        format!("/{service}/Tun")
    }
}

/// 接受 gRPC 请求。其他请求按 Go 的 `ServeMux` 应答，此时返回 `None`。
pub(crate) fn accept(
    request: Request<RecvStream>,
    mut response: SendResponse<Bytes>,
    path: &str,
    websocket_path: &str,
) -> io::Result<Option<Stream>> {
    if request.uri().path() == path && matches_request(&request) {
        return Ok(Some(Stream::new(
            Incoming::Ready(request.into_body()),
            Outgoing::Answering(response),
        )));
    }
    let (method, uri) = (request.method().as_str(), request.uri());
    let answer = match go_http1::route(Some(websocket_path), method, uri.path(), uri.query()) {
        Route::Answered(answer) => answer,
        // HTTP/2 不能升级为 WebSocket。
        Route::Matched => Answer::text(400, "Bad Request"),
    };
    let body = Bytes::from(answer.body.clone());
    let mut send = response
        .send_response(http2_head(&answer)?, body.is_empty())
        .map_err(io::Error::other)?;
    if !body.is_empty() {
        send.send_data(body, true).map_err(io::Error::other)?;
    }
    Ok(None)
}

/// 应答头，字段顺序与 Go 的 HTTP/2 服务端相同。
fn http2_head(answer: &Answer) -> io::Result<Response<()>> {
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

pub(crate) fn matches_request(request: &Request<impl Sized>) -> bool {
    request.method() == Method::POST
        && request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(CONTENT_TYPE.as_bytes()))
}

enum Incoming {
    Waiting(ResponseFuture),
    Ready(RecvStream),
}

enum Outgoing {
    /// 服务端的应答头随首段数据发出，与 Go 的处理函数未刷新时相同。
    Answering(SendResponse<Bytes>),
    Open(SendStream<Bytes>),
}

pub(crate) struct Stream {
    incoming: Incoming,
    outgoing: Outgoing,
    /// 单个 DATA 帧的上限，对端允许的更小时由 h2 再切分。
    frame: usize,
    server: bool,
    decoder: Decoder,
    pending: Bytes,
    send_closed: bool,
    leases: Option<(client::Lease, client::Lease)>,
}

impl Stream {
    fn new(incoming: Incoming, outgoing: Outgoing) -> Self {
        Self {
            incoming,
            server: matches!(outgoing, Outgoing::Answering(_)),
            outgoing,
            frame: usize::MAX,
            decoder: Decoder::default(),
            pending: Bytes::new(),
            send_closed: false,
            leases: None,
        }
    }

    /// 发出尚未发送的应答头。`end` 表示没有正文。
    fn answer(&mut self, end: bool) -> io::Result<&mut SendStream<Bytes>> {
        if let Outgoing::Answering(response) = &mut self.outgoing {
            let head = Answer {
                status: 200,
                headers: vec![
                    ("Content-Type", CONTENT_TYPE.to_owned()),
                    ("TE", "trailers".to_owned()),
                ],
                body: String::new(),
                length: end.then_some(0),
            };
            let send = response
                .send_response(http2_head(&head)?, end)
                .map_err(io::Error::other)?;
            self.outgoing = Outgoing::Open(send);
        }
        match &mut self.outgoing {
            Outgoing::Open(send) => Ok(send),
            Outgoing::Answering(_) => unreachable!(),
        }
    }

    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let length = self.pending.len().min(self.frame);
            let send = self.answer(false)?;
            send.reserve_capacity(length);
            if send.capacity() == 0 {
                ready!(send.poll_capacity(context))
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .map_err(io::Error::other)?;
            }
            let count = length.min(send.capacity());
            let data = self.pending.split_to(count);
            self.answer(false)?
                .send_data(data, false)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }

    fn finish(&mut self) -> io::Result<()> {
        if self.send_closed {
            return Ok(());
        }
        self.send_closed = true;
        if matches!(self.outgoing, Outgoing::Answering(_)) {
            return self.answer(true).map(drop);
        }
        self.answer(false)?
            .send_data(Bytes::new(), true)
            .map_err(io::Error::other)
    }
}

impl Drop for Stream {
    /// Go 的处理函数返回后总会正常结束应答，不会重置流。
    fn drop(&mut self) {
        if self.server {
            let _ = self.finish();
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.as_mut().get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Incoming::Waiting(response) = &mut stream.incoming {
            let response = ready!(Pin::new(response).poll(context)).map_err(io::Error::other)?;
            if response.status() != StatusCode::OK {
                return Poll::Ready(Err(io::Error::other(format!(
                    "gRPC upstream returned {}",
                    response.status(),
                ))));
            }
            stream.incoming = Incoming::Ready(response.into_body());
        }
        let Incoming::Ready(receive) = &mut stream.incoming else {
            unreachable!();
        };
        stream.decoder.poll_read(context, output, |context| {
            receive.poll_data(context).map(|chunk| {
                chunk.map(|chunk| {
                    let chunk = chunk.map_err(io::Error::other)?;
                    receive
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(io::Error::other)?;
                    Ok(chunk)
                })
            })
        })
    }
}

pub(crate) struct BodyReader<Source> {
    source: Source,
    decoder: Decoder,
}

impl<Source> BodyReader<Source> {
    pub(crate) fn new(source: Source) -> Self {
        Self {
            source,
            decoder: Decoder::default(),
        }
    }
}

impl<Source: StreamSource<Item = io::Result<Bytes>> + Unpin> AsyncRead for BodyReader<Source> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let input = self.as_mut().get_mut();
        input.decoder.poll_read(context, output, |context| {
            Pin::new(&mut input.source).poll_next(context)
        })
    }
}

/// mihomo 直接跳过内容长度之前的 6 字节，不校验其取值。
const FIXED_PREFIX: u32 = 6;

#[derive(Default)]
struct Decoder {
    received: Bytes,
    /// 当前消息中已读过的首部长度：gRPC 首部、字段标记和变长的内容长度。
    prefix: u32,
    remaining: u64,
}

impl Decoder {
    fn poll_read(
        &mut self,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
        mut next: impl FnMut(&mut Context<'_>) -> Poll<Option<io::Result<Bytes>>>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.received.is_empty() {
                let Some(chunk) = ready!(next(context)) else {
                    return Poll::Ready(if self.prefix < FIXED_PREFIX {
                        Ok(())
                    } else {
                        Err(invalid_message())
                    });
                };
                let chunk = chunk?;
                if chunk.is_empty() {
                    continue;
                }
                self.received = chunk;
            }
            if self.prefix == 0 && self.remaining != 0 {
                let count = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(self.received.len())
                    .min(output.remaining());
                output.put_slice(&self.received.split_to(count));
                self.remaining -= count as u64;
                return Poll::Ready(Ok(()));
            }
            let byte = self.received.get_u8();
            if self.prefix >= FIXED_PREFIX {
                let shift = (self.prefix - FIXED_PREFIX) * 7;
                if shift == 63 && byte > 1 {
                    return Poll::Ready(Err(invalid_message()));
                }
                self.remaining |= u64::from(byte & 0x7f) << shift;
                if byte < 0x80 {
                    self.prefix = 0;
                    continue;
                }
            }
            self.prefix += 1;
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.send_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        buffer::reserve(HEADROOM);
        ready!(self.poll_send(context))?;
        self.pending = encode_frame(input);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            ready!(self.poll_send(context))?;
            self.finish()?;
        }
        Poll::Ready(Ok(()))
    }
}

pub(crate) fn encode_frame(input: &[u8]) -> Bytes {
    let mut length = input.len() as u32;
    let varint_bytes = (u32::BITS - length.leading_zeros()).div_ceil(7).max(1);
    let mut frame = Vec::with_capacity(input.len() + 11);
    frame.push(0);
    frame.extend_from_slice(&(length + 1 + varint_bytes).to_be_bytes());
    frame.push(10);
    while length >= 128 {
        frame.push((length as u8 & 0x7f) | 0x80);
        length >>= 7;
    }
    frame.push(length as u8);
    frame.extend_from_slice(input);
    frame.into()
}

fn invalid_message() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC tunnel message")
}
