use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep},
};

/// mihomo holds `REJECT-DROP` reads for 12 times its 5-second TCP timeout.
const DROP_TIME: Duration = Duration::from_secs(60);

/// The remote end of a connection routed to `REJECT` or `REJECT-DROP`.
///
/// `REJECT` reports end of stream at once and fails writes, so the relay ends
/// when the client sends data or closes. `REJECT-DROP` discards writes and
/// holds reads until the drop time passes, like mihomo's `dropConn`.
pub(crate) struct Rejected {
    drop: Option<Pin<Box<Sleep>>>,
}

impl Rejected {
    pub(crate) fn new(drop: bool) -> Self {
        Self {
            drop: drop.then(|| Box::pin(sleep(DROP_TIME))),
        }
    }
}

impl AsyncRead for Rejected {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.drop {
            Some(timer) => timer.as_mut().poll(context).map(Ok),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Rejected {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(if self.drop.is_some() {
            Ok(buffer.len())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
