use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::http::{Method, Request, StatusCode, Uri, header};
use h2::{RecvStream, SendStream, client};
use hyper::body::{Buf, Bytes};
use rand::seq::IndexedRandom;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tunnel::{ProxyIo, go_http2};

use super::v2ray_http::escape_path;

const MAX_WRITE: usize = 16_384;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    host: Vec<String>,
    path: String,
}

pub(super) struct Client {
    uris: Vec<Uri>,
}

impl Client {
    pub fn new(options: Options) -> io::Result<Self> {
        let hosts = if options.host.is_empty() {
            vec!["www.example.com".into()]
        } else {
            options.host
        };
        let path = escape_path(&options.path);
        let uris = hosts
            .into_iter()
            .map(|host| {
                Uri::builder()
                    .scheme("https")
                    .authority(host)
                    .path_and_query(path.as_str())
                    .build()
                    .map_err(io::Error::other)
            })
            .collect::<io::Result<_>>()?;
        Ok(Self { uris })
    }

    pub async fn connect(&self, stream: impl ProxyIo + 'static) -> io::Result<Stream> {
        let (client, connection) = go_http2::connect(stream).await.map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let uri = self.uris.choose(&mut rand::rng()).unwrap().clone();
        let request = Request::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(header::ACCEPT_ENCODING, "identity")
            .body(())
            .map_err(io::Error::other)?;
        let (response, send) = client
            .ready()
            .await
            .map_err(io::Error::other)?
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let receive = response.await.map_err(io::Error::other)?.into_body();
        Ok(Stream::from_streams(receive, send))
    }
}

pub(crate) struct Stream {
    receive: Receive,
    send: SendStream<Bytes>,
    pending: Bytes,
    send_closed: bool,
    reset: bool,
}

enum Receive {
    Waiting(client::ResponseFuture),
    Ready(RecvStream),
}

impl Stream {
    pub(crate) fn from_streams(receive: RecvStream, send: SendStream<Bytes>) -> Self {
        Self::new(Receive::Ready(receive), send)
    }

    pub(crate) fn connect(response: client::ResponseFuture, send: SendStream<Bytes>) -> Self {
        Self::new(Receive::Waiting(response), send)
    }

    /// Abandons both directions, as mihomo does for HTTP/2 tunnels without half-close support.
    pub(crate) fn reset(&mut self) {
        if !self.send_closed {
            self.send_closed = true;
            self.send.send_reset(h2::Reason::CANCEL);
        }
        self.reset = true;
    }

    fn new(receive: Receive, send: SendStream<Bytes>) -> Self {
        Self {
            receive,
            send,
            pending: Bytes::new(),
            send_closed: false,
            reset: false,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 || stream.reset {
            return Poll::Ready(Ok(()));
        }
        if let Receive::Waiting(response) = &mut stream.receive {
            let response = ready!(Pin::new(response).poll(context)).map_err(io::Error::other)?;
            if response.status() != StatusCode::OK {
                return Poll::Ready(Err(io::Error::other(format!(
                    "HTTP/2 CONNECT returned {}",
                    response.status()
                ))));
            }
            stream.receive = Receive::Ready(response.into_body());
        }
        let Receive::Ready(receive) = &mut stream.receive else {
            unreachable!()
        };
        while stream.pending.is_empty() {
            let Some(data) = ready!(receive.poll_data(context)) else {
                return Poll::Ready(Ok(()));
            };
            stream.pending = data.map_err(io::Error::other)?;
        }
        let size = output.remaining().min(stream.pending.len());
        receive
            .flow_control()
            .release_capacity(size)
            .map_err(io::Error::other)?;
        output.put_slice(&stream.pending[..size]);
        stream.pending.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if stream.send_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let requested = input.len().min(MAX_WRITE);
        stream.send.reserve_capacity(requested);
        while stream.send.capacity() == 0 {
            ready!(stream.send.poll_capacity(context))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        }
        let accepted = requested.min(stream.send.capacity());
        stream
            .send
            .send_data(Bytes::copy_from_slice(&input[..accepted]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if !stream.send_closed {
            stream.send_closed = true;
            stream
                .send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}
