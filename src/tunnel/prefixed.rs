use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use axum::body::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};

/// 先重放已经读出的字节，再读取底层连接。
pub(crate) struct Prefixed<Stream> {
    prefix: Bytes,
    stream: Stream,
}

impl<Stream> Prefixed<Stream> {
    pub fn new(prefix: impl Into<Bytes>, stream: Stream) -> Self {
        Self {
            prefix: prefix.into(),
            stream,
        }
    }
}

/// 接管读缓冲中剩余的字节并释放缓冲。
impl<Stream: AsyncRead> From<BufReader<Stream>> for Prefixed<Stream> {
    fn from(stream: BufReader<Stream>) -> Self {
        let prefix = Bytes::copy_from_slice(stream.buffer());
        Self::new(prefix, stream.into_inner())
    }
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Prefixed<Stream> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.prefix.is_empty() {
            return Pin::new(&mut this.stream).poll_read(context, output);
        }
        let count = output.remaining().min(this.prefix.len());
        output.put_slice(&this.prefix.split_to(count));
        if this.prefix.is_empty() {
            this.prefix = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Prefixed<Stream> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(context, input)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}
