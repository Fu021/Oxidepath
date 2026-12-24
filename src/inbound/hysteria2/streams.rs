use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use h3::quic::{
    BidiStream, Connection as H3Connection, ConnectionErrorIncoming, OpenStreams, RecvStream,
    SendStream, SendStreamUnframed, StreamErrorIncoming, StreamId, WriteBuf,
};
use hyper::body::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

use crate::tunnel::hysteria2::{decode_varint, varint_width};

const TCP_REQUEST: u64 = 0x401;
type RawStream = h3_quinn::BidiStream<Bytes>;
type Classified = Result<(u64, Stream), StreamErrorIncoming>;

pub(super) struct Incoming {
    quic: h3_quinn::Connection,
    classify: FuturesUnordered<BoxFuture<'static, Classified>>,
    tcp: mpsc::Sender<Stream>,
    authenticated: Arc<AtomicBool>,
}

impl Incoming {
    pub(super) fn new(
        quic: quinn::Connection,
        tcp: mpsc::Sender<Stream>,
        authenticated: Arc<AtomicBool>,
    ) -> Self {
        Self {
            quic: h3_quinn::Connection::new(quic),
            classify: FuturesUnordered::new(),
            tcp,
            authenticated,
        }
    }
}

impl H3Connection<Bytes> for Incoming {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        H3Connection::<Bytes>::poll_accept_recv(&mut self.quic, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, ConnectionErrorIncoming>> {
        // Several streams may be waiting for their first frame. A partial frame on
        // one stream must not prevent the others from reaching HTTP or the relay.
        for _ in 0..64 {
            match self.classify.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok((TCP_REQUEST, stream))))
                    if self.authenticated.load(Ordering::Acquire) =>
                {
                    let _ = self.tcp.try_send(stream);
                    continue;
                }
                Poll::Ready(Some(Ok((_, stream)))) => return Poll::Ready(Ok(stream)),
                Poll::Ready(Some(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error,
                }))) => {
                    return Poll::Ready(Err(connection_error));
                }
                Poll::Ready(Some(Err(_))) => continue,
                Poll::Ready(None) | Poll::Pending => {}
            }
            let stream = ready!(self.quic.poll_accept_bidi(cx))?;
            self.classify.push(Box::pin(classify(stream)));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn opener(&self) -> Self::OpenStreams {
        Opener(H3Connection::<Bytes>::opener(&self.quic))
    }
}

pub(super) struct Opener(h3_quinn::OpenStreams);

impl OpenStreams<Bytes> for Opener {
    type BidiStream = Stream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, StreamErrorIncoming>> {
        self.0.poll_open_bidi(cx).map_ok(Stream::new)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.0.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.0, code, reason);
    }
}

impl OpenStreams<Bytes> for Incoming {
    type BidiStream = Stream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, StreamErrorIncoming>> {
        self.quic.poll_open_bidi(cx).map_ok(Stream::new)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.quic.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        OpenStreams::<Bytes>::close(&mut self.quic, code, reason);
    }
}

async fn classify(mut stream: RawStream) -> Classified {
    let mut saved = VecDeque::new();
    let mut header = [0; 8];
    let mut used = 0;
    let mut expected = 1;
    while used < expected {
        let chunk = poll_fn(|cx| stream.poll_data(cx)).await?.ok_or_else(|| {
            StreamErrorIncoming::Unknown(Box::new(io::Error::from(io::ErrorKind::UnexpectedEof)))
        })?;
        if chunk.is_empty() {
            continue;
        }
        if used == 0 {
            expected = varint_width(chunk[0]);
        }
        let count = chunk.len().min(expected - used);
        header[used..used + count].copy_from_slice(&chunk[..count]);
        used += count;
        saved.push_back(chunk);
    }
    let mut stream = Stream::new(stream);
    stream.receive.prefix = saved;
    Ok((decode_varint(&header[..expected]), stream))
}

pub(super) struct Stream {
    send: h3_quinn::SendStream<Bytes>,
    receive: Buffered,
    /// 与已读出的数据同时遇到的错误，留给下一次读取。
    error: Option<io::Error>,
}

impl Stream {
    fn new(stream: RawStream) -> Self {
        let (send, receive) = stream.split();
        Self {
            send,
            receive: Buffered {
                inner: receive,
                prefix: VecDeque::new(),
            },
            error: None,
        }
    }
}

impl BidiStream<Bytes> for Stream {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = Buffered;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.receive)
    }
}

impl SendStream<Bytes> for Stream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_data<D: Into<WriteBuf<Bytes>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl RecvStream for Stream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.receive.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.receive.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.receive.recv_id()
    }
}

pub(super) struct Buffered {
    inner: h3_quinn::RecvStream,
    prefix: VecDeque<Bytes>,
}

impl RecvStream for Buffered {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if let Some(data) = self.prefix.pop_front() {
            return Poll::Ready(Ok(Some(data)));
        }
        self.inner.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.inner.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.error.take() {
            return Poll::Ready(Err(error));
        }
        // 每块只有一个 QUIC 包的内容，读满缓冲可免去下游逐包写出。
        let empty = buf.filled().len();
        while buf.remaining() > 0 {
            match self.poll_data(cx) {
                Poll::Ready(Ok(Some(mut data))) => {
                    let count = data.remaining().min(buf.remaining());
                    buf.put_slice(&data.split_to(count));
                    if !data.is_empty() {
                        self.receive.prefix.push_front(data);
                    }
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(error)) => {
                    let error = io::Error::other(error);
                    if buf.filled().len() == empty {
                        return Poll::Ready(Err(error));
                    }
                    self.error = Some(error);
                    break;
                }
                Poll::Pending if buf.filled().len() == empty => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send.poll_send(cx, &mut data).map_err(io::Error::other)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_finish(cx).map_err(io::Error::other)
    }
}
