use std::io;

use axum::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    time::timeout,
};
use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};
use tokio_util::either::Either;

use crate::tunnel::{
    go_http1::{self, Answer, Request, Route},
    websocket::Websocket,
};

use super::{HANDSHAKE_TIMEOUT, IDLE_TIMEOUT};

/// 没有密钥的升级请求随后直接传输数据，不分帧。
type Upgraded<Stream> = Either<BufReader<Stream>, Websocket<BufReader<Stream>>>;

pub(super) enum Accepted<Stream> {
    Upgraded(Box<Upgraded<Stream>>, Bytes),
    /// 由调用方处理的请求。
    Other(Request, BufReader<Stream>),
}

/// 应答请求直到 WebSocket 升级成功。连接在此之前结束时返回 `None`。
pub(super) async fn accept<Stream: AsyncRead + AsyncWrite + Unpin>(
    stream: BufReader<Stream>,
    path: &str,
) -> io::Result<Option<(Upgraded<Stream>, Bytes)>> {
    Ok(match accept_or(stream, Some(path), |_| false).await? {
        Some(Accepted::Upgraded(stream, early_data)) => Some((*stream, early_data)),
        _ => None,
    })
}

/// 同上，但遇到 `other` 选中的请求就连同连接一起交还。`path` 的含义见 [`go_http1::route`]。
pub(super) async fn accept_or<Stream: AsyncRead + AsyncWrite + Unpin>(
    mut stream: BufReader<Stream>,
    path: Option<&str>,
    other: impl Fn(&Request) -> bool,
) -> io::Result<Option<Accepted<Stream>>> {
    let mut patience = HANDSHAKE_TIMEOUT;
    let request = loop {
        let Some(request) = timeout(patience, go_http1::receive(&mut stream)).await?? else {
            return Ok(None);
        };
        if other(&request) {
            return Ok(Some(Accepted::Other(request, stream)));
        }
        let answer = match request.route(path) {
            Route::Answered(answer) => answer,
            Route::Matched if is_upgrade(request.header("upgrade")) => break request,
            Route::Matched => Answer::text(400, "Bad Request").without_body(&request.method),
        };
        if !request.answer(&mut stream, &answer).await? {
            return Ok(None);
        }
        patience = IDLE_TIMEOUT;
    };
    let key = request.header("sec-websocket-key");
    let raw = key.is_empty();
    let (accept, early_data) = handshake(raw, key, request.header("sec-websocket-protocol"));
    let mut response = format!(
        "{} 101 Switching Protocols\r\nConnection: upgrade\r\n",
        request.protocol()
    );
    if let Some(accept) = accept {
        response.push_str(&format!("Sec-Websocket-Accept: {accept}\r\n"));
    }
    response.push_str(&format!(
        "Upgrade: websocket\r\nDate: {}\r\n\r\n",
        go_http1::date()
    ));
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let stream = if raw {
        Either::Left(stream)
    } else {
        Either::Right(Websocket::new(stream, Role::Server).await)
    };
    Ok(Some(Accepted::Upgraded(Box::new(stream), early_data)))
}

pub(super) fn is_upgrade(value: &[u8]) -> bool {
    value.eq_ignore_ascii_case(b"websocket")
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
