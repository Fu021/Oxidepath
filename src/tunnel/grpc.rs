pub(crate) mod client;

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use futures_util::Stream as StreamSource;
use h2::{RecvStream, SendStream, client::ResponseFuture, server::SendResponse};
use hyper::body::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const CONTENT_TYPE: &str = "application/grpc";
pub(crate) const MAX_WRITE: usize = 8192;

pub(crate) fn service_path(service: &str) -> String {
    if service.starts_with('/') {
        service.to_owned()
    } else {
        format!("/{service}/Tun")
    }
}

pub(crate) fn accept(
    request: Request<RecvStream>,
    mut response: SendResponse<Bytes>,
    path: &str,
) -> io::Result<Option<Stream>> {
    if request.uri().path() != path || !matches_request(&request) {
        let mut rejected = Response::new(());
        *rejected.status_mut() = StatusCode::NOT_FOUND;
        response
            .send_response(rejected, true)
            .map_err(io::Error::other)?;
        return Ok(None);
    }
    let mut reply = Response::new(());
    reply
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    reply
        .headers_mut()
        .insert(header::TE, HeaderValue::from_static("trailers"));
    let send = response
        .send_response(reply, false)
        .map_err(io::Error::other)?;
    Ok(Some(Stream::new(
        Incoming::Ready(request.into_body()),
        send,
    )))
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

pub(crate) struct Stream {
    incoming: Incoming,
    send: SendStream<Bytes>,
    decoder: Decoder,
    pending: Bytes,
    send_closed: bool,
    leases: Option<(client::Lease, client::Lease)>,
}

impl Stream {
    fn new(incoming: Incoming, send: SendStream<Bytes>) -> Self {
        Self {
            incoming,
            send,
            decoder: Decoder::default(),
            pending: Bytes::new(),
            send_closed: false,
            leases: None,
        }
    }

    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            self.send.reserve_capacity(self.pending.len());
            if self.send.capacity() == 0 {
                ready!(self.send.poll_capacity(context))
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .map_err(io::Error::other)?;
            }
            let count = self.pending.len().min(self.send.capacity());
            self.send
                .send_data(self.pending.split_to(count), false)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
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

#[derive(Default)]
struct Decoder {
    received: Bytes,
    prefix: [u8; 11],
    prefix_len: usize,
    remaining: u32,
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
                    return Poll::Ready(if self.prefix_len == 0 && self.remaining == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                };
                let chunk = chunk?;
                if chunk.is_empty() {
                    continue;
                }
                self.received = chunk;
            }
            if self.remaining != 0 {
                let count = (self.remaining as usize)
                    .min(self.received.len())
                    .min(output.remaining());
                output.put_slice(&self.received.split_to(count));
                self.remaining -= count as u32;
                return Poll::Ready(Ok(()));
            }
            let byte = self.received.get_u8();
            self.prefix[self.prefix_len] = byte;
            self.prefix_len += 1;
            if self.prefix_len >= 7 && (byte < 128 || self.prefix_len == self.prefix.len()) {
                self.remaining = payload_len(&self.prefix[..self.prefix_len])?;
                self.prefix_len = 0;
            }
        }
    }
}

fn payload_len(prefix: &[u8]) -> io::Result<u32> {
    let encoded = &prefix[6..];
    if prefix[0] != 0
        || prefix[5] != 10
        || encoded.last().is_some_and(|byte| *byte >= 128)
        || encoded.get(4).is_some_and(|byte| *byte > 15)
    {
        return Err(invalid_message());
    }
    let payload = encoded.iter().enumerate().fold(0, |length, (index, byte)| {
        length | (u32::from(byte & 0x7f) << (index * 7))
    });
    let envelope = u32::from_be_bytes(prefix[1..5].try_into().unwrap());
    if payload.checked_add(1 + encoded.len() as u32) != Some(envelope) {
        return Err(invalid_message());
    }
    Ok(payload)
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
        ready!(self.poll_send(context))?;
        let count = input.len().min(MAX_WRITE);
        self.pending = encode_frame(&input[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            ready!(self.poll_send(context))?;
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.send_closed = true;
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
