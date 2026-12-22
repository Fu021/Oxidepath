use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio_util::bytes::Bytes;

/// A stream whose first bytes were already read.
pub(crate) struct Replay<Stream> {
    pub(crate) prefix: Bytes,
    pub(crate) stream: Stream,
}

impl<Stream: AsyncRead> Replay<Stream> {
    /// Returns `prefix` and the buffered bytes before reading on. The read buffer is freed, so
    /// that it does not stay allocated for the lifetime of a relayed connection.
    pub(crate) fn unbuffer(mut prefix: Vec<u8>, client: BufReader<Stream>) -> Self {
        prefix.extend_from_slice(client.buffer());
        Self {
            prefix: prefix.into(),
            stream: client.into_inner(),
        }
    }
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Replay<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = output.remaining().min(self.prefix.len());
            output.put_slice(&self.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Replay<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
