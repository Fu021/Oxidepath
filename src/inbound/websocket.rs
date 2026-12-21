use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{body::Bytes, http::Uri};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};
use tokio_util::either::Either;

use crate::tunnel::{http::read_header, websocket::Websocket};

const MAX_REQUEST_HEADER: u64 = 64 * 1024;

pub(super) async fn accept<Stream: AsyncRead + AsyncWrite + Unpin>(
    mut stream: BufReader<Stream>,
    path: &str,
) -> io::Result<(
    Either<BufReader<Stream>, Websocket<BufReader<Stream>>>,
    Bytes,
)> {
    let header = read_header(&mut stream, MAX_REQUEST_HEADER).await?;
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut fields);
    if request
        .parse(&header)
        .map_err(io::Error::other)?
        .is_partial()
    {
        return Err(invalid("incomplete WebSocket request"));
    }
    let uri = request
        .path
        .unwrap_or_default()
        .parse::<Uri>()
        .map_err(io::Error::other)?;
    if uri.path() != path && !(path.ends_with('/') && uri.path().starts_with(path)) {
        stream
            .write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\n\
                  X-Content-Type-Options: nosniff\r\nConnection: close\r\n\
                  Content-Length: 19\r\n\r\n404 page not found\n",
            )
            .await?;
        stream.shutdown().await?;
        return Err(invalid("unknown WebSocket path"));
    }
    let field = |name: &str| {
        request
            .headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
            .unwrap_or_default()
    };
    // mihomo v1.19.35 answers a request without a WebSocket upgrade with 400 instead of 101.
    if !field("upgrade").eq_ignore_ascii_case(b"websocket") {
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n\
                  X-Content-Type-Options: nosniff\r\nConnection: close\r\n\
                  Content-Length: 12\r\n\r\nBad Request\n",
            )
            .await?;
        stream.shutdown().await?;
        return Err(invalid("not a websocket upgrade request"));
    }
    let key = field("sec-websocket-key");
    let raw = key.is_empty();
    let (accept, early_data) = handshake(raw, key, field("sec-websocket-protocol"));
    let mut response =
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n"
            .to_vec();
    if let Some(accept) = accept {
        response.extend_from_slice(b"Sec-WebSocket-Accept: ");
        response.extend_from_slice(accept.as_bytes());
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"\r\n");
    stream.write_all(&response).await?;
    stream.flush().await?;
    let stream = if raw {
        Either::Left(stream)
    } else {
        Either::Right(Websocket::new(stream, Role::Server).await)
    };
    Ok((stream, early_data))
}

pub(super) fn handshake(raw: bool, key: &[u8], early_data: &[u8]) -> (Option<String>, Bytes) {
    let accept = (!raw).then(|| derive_accept_key(key));
    let early_data = String::from_utf8_lossy(early_data)
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "");
    let early_data = Bytes::from(
        crate::go_base64::RAW_URL
            .decode(early_data)
            .unwrap_or_default(),
    );
    (accept, early_data)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) struct Replay<Stream> {
    pub prefix: Bytes,
    pub stream: Stream,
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
