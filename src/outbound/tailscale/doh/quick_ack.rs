//! Some resolvers send HTTP headers and a small DNS body in separate writes.
//! Once the read queue drains, a delayed ACK can leave the body waiting on
//! Nagle's algorithm. Ask for an immediate ACK once per read burst.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

pub(super) struct QuickAck {
    stream: TcpStream,
    received: bool,
}

impl QuickAck {
    pub(super) fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            received: false,
        }
    }
}

impl AsyncRead for QuickAck {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.received = true;
        } else if result.is_pending() && std::mem::take(&mut self.received) {
            // A failed hint must not change the read result or cancel the query.
            let _ = self.stream.set_quickack(true);
        }
        result
    }
}

impl AsyncWrite for QuickAck {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn drains_each_burst_once_and_preserves_eof() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = QuickAck::new(
            TcpStream::connect(server.local_addr().unwrap())
                .await
                .unwrap(),
        );
        let (mut peer, _) = server.accept().await.unwrap();
        let mut buf = [0; 4];
        for data in [b"head", b"body"] {
            peer.write_all(data).await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, data);
            assert!(client.received);
            for _ in 0..2 {
                assert!(futures_util::poll!(Box::pin(client.read(&mut buf))).is_pending());
                assert!(!client.received);
            }
        }
        peer.shutdown().await.unwrap();
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        client.write_all(b"done").await.unwrap();
        client.shutdown().await.unwrap();
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"done");
    }
}
