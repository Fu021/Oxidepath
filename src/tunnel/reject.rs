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
/// when the client sends data or closes. `REJECT-DROP` holds reads until the
/// drop time passes, like mihomo's `dropConn`. mihomo's failed write only ends
/// the upload direction, so the connection closes fully when the hold ends if
/// the client sent data, and only half-closes otherwise. Data arriving after
/// the hold then closes the connection.
pub(crate) struct Rejected {
    drop: Option<Pin<Box<Sleep>>>,
    written: bool,
}

impl Rejected {
    pub(crate) fn new(drop: bool) -> Self {
        Self::holding(drop.then_some(DROP_TIME))
    }

    fn holding(hold: Option<Duration>) -> Self {
        Self {
            drop: hold.map(|hold| Box::pin(sleep(hold))),
            written: false,
        }
    }

    fn expired(&self) -> bool {
        self.drop.as_ref().is_some_and(|timer| timer.is_elapsed())
    }
}

impl AsyncRead for Rejected {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let written = self.written;
        match &mut self.drop {
            Some(timer) => timer.as_mut().poll(context).map(|()| {
                if written {
                    Err(io::ErrorKind::ConnectionAborted.into())
                } else {
                    Ok(())
                }
            }),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Rejected {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(if self.drop.is_some() && !self.expired() {
            self.written = true;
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

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const HOLD: Option<Duration> = Some(Duration::from_millis(20));

    #[tokio::test]
    async fn neither_reject_policy_confirms_a_successful_dial() {
        for drop in [false, true] {
            assert!(super::super::is_rejected(&super::super::rejected(drop)));
        }
        let (client, _server) = tokio::io::duplex(64);
        assert!(!super::super::is_rejected(&super::super::chained_stream(
            Box::new(client)
        )));
    }

    #[tokio::test]
    async fn drop_ends_like_reference() {
        let mut idle = Rejected::holding(HOLD);
        let mut buffer = [0; 1];
        assert_eq!(idle.read(&mut buffer).await.unwrap(), 0);
        assert!(idle.write(b"late").await.is_err());

        let mut written = Rejected::holding(HOLD);
        assert_eq!(written.write(b"early").await.unwrap(), 5);
        let error = written.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);

        let mut rejected = Rejected::new(false);
        assert_eq!(rejected.read(&mut buffer).await.unwrap(), 0);
        assert!(rejected.write(b"data").await.is_err());
    }
}
