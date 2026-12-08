use std::{future::poll_fn, io, task::Poll};

use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::tunnel::BoxedProxyStream;

pub(super) struct Client {
    requests: mpsc::Sender<oneshot::Sender<Result<::yamux::Stream, ::yamux::ConnectionError>>>,
    driver: JoinHandle<()>,
}

impl Client {
    pub(super) fn new(stream: BoxedProxyStream) -> Self {
        let (requests, mut pending) = mpsc::channel::<oneshot::Sender<_>>(32);
        let mut connection = ::yamux::Connection::new(
            stream.compat(),
            ::yamux::Config::default(),
            ::yamux::Mode::Client,
        );
        let driver = tokio::spawn(async move {
            loop {
                tokio::select! {
                    value = pending.recv() => {
                        let Some(response) = value else { break };
                        let result = poll_fn(|context| {
                            match connection.poll_new_outbound(context) {
                                Poll::Ready(result) => Poll::Ready(result),
                                Poll::Pending => {
                                    match connection.poll_next_inbound(context) {
                                        Poll::Ready(Some(Err(error))) => Poll::Ready(Err(error)),
                                        Poll::Ready(None) => Poll::Ready(Err(::yamux::ConnectionError::Closed)),
                                        Poll::Ready(Some(Ok(_))) => {
                                            context.waker().wake_by_ref();
                                            Poll::Pending
                                        }
                                        Poll::Pending => Poll::Pending,
                                    }
                                }
                            }
                        }).await;
                        let failed = result.is_err();
                        let _ = response.send(result);
                        if failed {
                            break;
                        }
                    }
                    stream = poll_fn(|context| connection.poll_next_inbound(context)) => {
                        if !matches!(stream, Some(Ok(_))) {
                            break;
                        }
                    }
                }
            }
        });
        Self { requests, driver }
    }

    pub(super) async fn open(&self) -> io::Result<BoxedProxyStream> {
        let (response, result) = oneshot::channel();
        self.requests
            .send(response)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let stream = result
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?
            .map_err(io::Error::other)?;
        Ok(Box::new(stream.compat()))
    }

    pub(super) fn is_closed(&self) -> bool {
        self.driver.is_finished()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
