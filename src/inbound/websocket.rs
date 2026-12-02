use std::io;

use axum::{body::Bytes, http::Uri};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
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
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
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
    let key = field("sec-websocket-key");
    let raw = field("upgrade") == b"websocket" && key.is_empty();
    let mut response =
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n"
            .to_vec();
    if !raw {
        response.extend_from_slice(b"Sec-WebSocket-Accept: ");
        response.extend_from_slice(derive_accept_key(key).as_bytes());
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"\r\n");

    let early_data = String::from_utf8_lossy(field("sec-websocket-protocol"))
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "");
    let early_data = Bytes::from(URL_SAFE_NO_PAD.decode(early_data).unwrap_or_default());
    stream.write_all(&response).await?;
    stream.flush().await?;
    let stream = if raw {
        Either::Left(stream)
    } else {
        Either::Right(Websocket::new(stream, Role::Server).await)
    };
    Ok((stream, early_data))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
