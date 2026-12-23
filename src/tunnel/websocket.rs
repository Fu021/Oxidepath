use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::body::Bytes;
use futures_util::{Sink, Stream as FuturesStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        error::ProtocolError,
        protocol::{
            Role, WebSocketConfig,
            frame::{
                Frame,
                coding::{Data, OpCode},
            },
        },
    },
};

use super::buffer;

const MAX_WRITE: usize = 64 * 1024;
const READ_BUFFER: usize = 16 * 1024;
/// 转发缓冲为帧首部留出的最大长度。
const HEADROOM: usize = 14;

/// 按需把一帧的首部与内容分两次写出。
///
/// mihomo 的客户端写协议请求头和预读数据时先写帧首部再写内容，转发数据时才合成一次。
/// 经 TLS 传输时，这决定了记录的条数和长度。
struct Splitter<Stream> {
    stream: Stream,
    /// 下一次写出从帧首开始，且需要分开。
    split: bool,
    header: usize,
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Splitter<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Splitter<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.split
            && let [_, length, ..] = *input
        {
            self.split = false;
            self.header = match length & 0x7f {
                126 => 4,
                127 => 10,
                _ => 2,
            } + if length & 0x80 == 0 { 0 } else { 4 };
        }
        if self.header == 0 {
            return Pin::new(&mut self.stream).poll_write(context, input);
        }
        let limit = self.header.min(input.len());
        let count = ready!(Pin::new(&mut self.stream).poll_write(context, &input[..limit]))?;
        self.header -= count;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

pub(crate) struct Websocket<Stream> {
    socket: WebSocketStream<Splitter<Stream>>,
    received: Bytes,
    role: Role,
    /// Frames still to be written after the peer ended its stream without a
    /// closing handshake. tungstenite refuses further writes at that point,
    /// but the peer may only have half-closed, so frames go out directly.
    detached: Option<Vec<u8>>,
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> Websocket<Stream> {
    pub async fn new(stream: Stream, role: Role) -> Self {
        Self::with_prefix(stream, role, Vec::new()).await
    }

    /// 下一帧的首部与内容分两次写出。此前的数据须已刷新。
    pub fn split_next_frame(&mut self) {
        self.socket.get_mut().split = true;
    }

    pub async fn with_prefix(stream: Stream, role: Role, prefix: Vec<u8>) -> Self {
        let stream = Splitter {
            stream,
            split: false,
            header: 0,
        };
        // 每帧各写一次，与 mihomo 相同。库默认给收发各备 128 KiB，按连接计过大。
        let config = WebSocketConfig::default()
            .read_buffer_size(READ_BUFFER)
            .write_buffer_size(0);
        Self {
            socket: WebSocketStream::from_partially_read(stream, prefix, role, Some(config)).await,
            received: Bytes::new(),
            role,
            detached: None,
        }
    }

    fn poll_drain(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            socket, detached, ..
        } = self;
        let Some(pending) = detached else {
            return Poll::Ready(Ok(()));
        };
        while !pending.is_empty() {
            let written = ready!(Pin::new(socket.get_mut()).poll_write(context, pending))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            pending.drain(..written);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> AsyncRead for Websocket<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.received.is_empty() {
            match ready!(Pin::new(&mut self.socket).poll_next(context)) {
                Some(Ok(Message::Binary(data))) => self.received = data,
                Some(Ok(Message::Text(data))) => self.received = data.into(),
                Some(Ok(Message::Close(_))) => {
                    ready!(Pin::new(&mut self.socket).poll_flush(context))
                        .map_err(io::Error::other)?;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(_)) => {}
                Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) | None => {
                    self.detached.get_or_insert_with(Vec::new);
                    return Poll::Ready(Ok(()));
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            }
        }
        let count = output.remaining().min(self.received.len());
        output.put_slice(&self.received.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Websocket<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = input.len().min(MAX_WRITE);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        buffer::reserve(HEADROOM);
        if self.detached.is_some() {
            ready!(self.poll_drain(context))?;
            let mut frame = Frame::message(
                Bytes::copy_from_slice(&input[..count]),
                OpCode::Data(Data::Binary),
                true,
            );
            if self.role == Role::Client {
                let mut mask = [0; 4];
                aws_lc_rs::rand::fill(&mut mask).map_err(io::Error::other)?;
                frame.header_mut().mask = Some(mask);
            }
            let pending = self.detached.as_mut().unwrap();
            frame.format(pending).map_err(io::Error::other)?;
            let _ = self.poll_drain(context)?;
            return Poll::Ready(Ok(count));
        }
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(context)).map_err(io::Error::other)?;
        socket
            .start_send(Message::Binary(Bytes::copy_from_slice(&input[..count])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.detached.is_some() {
            ready!(self.poll_drain(context))?;
            return Pin::new(self.socket.get_mut()).poll_flush(context);
        }
        Pin::new(&mut self.socket)
            .poll_flush(context)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.detached.is_some() {
            ready!(self.poll_drain(context))?;
            return Pin::new(self.socket.get_mut()).poll_shutdown(context);
        }
        Pin::new(&mut self.socket)
            .poll_close(context)
            .map_err(io::Error::other)
    }
}
