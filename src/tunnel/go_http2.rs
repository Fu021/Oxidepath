//! HTTP/2 连接的参数与开头字节，取值与 mihomo 使用的 Go `net/http` 相同。
//!
//! 库默认的 64 KiB 流窗口在高延迟线路上会限制单流速度，SETTINGS 也构成可识别的特征，因此所有 HTTP/2 连接都从这里取参数。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use hyper::body::{Body, Bytes};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CLIENT_STREAM_WINDOW: u32 = 4 << 20;
/// Go 在初始的 65535 之外再追加 1 GiB。
const CLIENT_CONNECTION_WINDOW: u32 = (1 << 30) + 65_535;
const CLIENT_FRAME: u32 = 16 << 10;
const CLIENT_HEADERS: u32 = 10 << 20;

const SERVER_WINDOW: u32 = 1 << 20;
const SERVER_FRAME: u32 = 1 << 20;
/// 1 MiB，另加 Go 为十个字段预留的开销。
const SERVER_HEADERS: u32 = (1 << 20) + 320;
const SERVER_STREAMS: u32 = 250;
const HEADER_TABLE: u32 = 4096;

/// sing-mux 把可接收的帧长设为其缓冲区大小。
pub(crate) const MUX_FRAME: u32 = 32 << 10;

const PREFACE: usize = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len();
const FRAME_HEADER: usize = 9;

pub(crate) type Client<Io> = (
    h2::client::SendRequest<Bytes>,
    h2::client::Connection<Opening<Io>, Bytes>,
);

pub(crate) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
) -> Result<Client<Io>, h2::Error> {
    connect_with_frame(stream, CLIENT_FRAME).await
}

pub(crate) async fn connect_with_frame<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
    frame: u32,
) -> Result<Client<Io>, h2::Error> {
    h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .max_frame_size(frame)
        .max_header_list_size(CLIENT_HEADERS)
        .handshake(Opening::new(stream))
        .await
}

pub(crate) type HyperClient<Io, B> = (
    hyper::client::conn::http2::SendRequest<B>,
    hyper::client::conn::http2::Connection<TokioIo<Opening<Io>>, B, TokioExecutor>,
);

pub(crate) async fn handshake<Io, B>(stream: TokioIo<Io>) -> hyper::Result<HyperClient<Io, B>>
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: Body<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>>
        + Unpin
        + Send
        + 'static,
{
    client()
        .handshake(TokioIo::new(Opening::new(stream.into_inner())))
        .await
}

/// hyper 客户端的参数，连接应由 [`Opening`] 包装。
pub(crate) fn client() -> hyper::client::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .initial_stream_window_size(CLIENT_STREAM_WINDOW)
        .initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .max_frame_size(CLIENT_FRAME)
        .max_header_list_size(CLIENT_HEADERS);
    builder
}

pub(crate) fn reqwest(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder
        .http2_initial_stream_window_size(CLIENT_STREAM_WINDOW)
        .http2_initial_connection_window_size(CLIENT_CONNECTION_WINDOW)
        .http2_max_frame_size(CLIENT_FRAME)
        .http2_max_header_list_size(CLIENT_HEADERS)
}

pub(crate) async fn accept<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
) -> Result<h2::server::Connection<Io, Bytes>, h2::Error> {
    accept_with_frame(stream, SERVER_FRAME).await
}

pub(crate) async fn accept_with_frame<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: Io,
    frame: u32,
) -> Result<h2::server::Connection<Io, Bytes>, h2::Error> {
    h2::server::Builder::new()
        .header_table_size(HEADER_TABLE)
        .max_concurrent_streams(SERVER_STREAMS)
        .initial_window_size(SERVER_WINDOW)
        .initial_connection_window_size(SERVER_WINDOW)
        .max_frame_size(frame)
        .max_header_list_size(SERVER_HEADERS)
        .handshake(stream)
        .await
}

pub(crate) fn server() -> hyper::server::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .header_table_size(HEADER_TABLE)
        .max_concurrent_streams(SERVER_STREAMS)
        .initial_stream_window_size(SERVER_WINDOW)
        .initial_connection_window_size(SERVER_WINDOW)
        .max_frame_size(SERVER_FRAME)
        .max_header_list_size(SERVER_HEADERS);
    builder
}

/// 让客户端的连接前言、SETTINGS 和连接窗口更新合为一次写出。
///
/// Go 在一次写入中发出这三部分，随后才发请求头。h2 会单独写出 24 字节的前言，在外层 TLS 上多出一条长度固定的记录。
pub(crate) struct Opening<Io> {
    inner: Io,
    held: Vec<u8>,
    sent: usize,
    state: State,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Holding,
    Sending,
    Done,
}

impl<Io> Opening<Io> {
    pub(crate) fn new(inner: Io) -> Self {
        Self {
            inner,
            held: Vec::new(),
            sent: 0,
            state: State::Holding,
        }
    }
}

impl<Io: AsyncWrite + Unpin> Opening<Io> {
    /// 暂存开头的字节，返回本次接收的长度。前言之后的一次写入截到连接窗口更新为止。
    fn hold(&mut self, input: &[u8]) -> usize {
        if self.held.len() < PREFACE {
            let length = input.len().min(PREFACE - self.held.len());
            self.held.extend_from_slice(&input[..length]);
            return length;
        }
        let length = opening_frames(input);
        self.held.extend_from_slice(&input[..length]);
        self.state = State::Sending;
        length
    }

    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state != State::Sending {
            return Poll::Ready(Ok(()));
        }
        while self.sent < self.held.len() {
            let count =
                ready!(Pin::new(&mut self.inner).poll_write(context, &self.held[self.sent..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.held = Vec::new();
        self.state = State::Done;
        Poll::Ready(Ok(()))
    }
}

/// 开头的 SETTINGS 与连接窗口更新的总长度。内容与预期不符时返回全部长度。
fn opening_frames(input: &[u8]) -> usize {
    const SETTINGS: u8 = 4;
    const WINDOW_UPDATE: u8 = 8;
    let mut end = 0;
    for kind in [SETTINGS, WINDOW_UPDATE] {
        let Some(header) = input.get(end..end + FRAME_HEADER) else {
            break;
        };
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        if header[3] != kind || input.len() < end + FRAME_HEADER + length {
            break;
        }
        end += FRAME_HEADER + length;
    }
    if end == 0 { input.len() } else { end }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Opening<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, output)
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Opening<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == State::Holding {
            return Poll::Ready(Ok(self.hold(input)));
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_write(context, input)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.state == State::Holding {
            let first = input.iter().find(|part| !part.is_empty());
            return Poll::Ready(Ok(first.map_or(0, |part| self.hold(part))));
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_write_vectored(context, input)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;

    /// 逐次记录写入的长度。
    struct Writes<Io>(Io, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl<Io: AsyncRead + Unpin> AsyncRead for Writes<Io> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, output)
        }
    }

    impl<Io: AsyncWrite + Unpin> AsyncWrite for Writes<Io> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let result = Pin::new(&mut self.0).poll_write(context, input);
            if let Poll::Ready(Ok(count)) = result {
                self.1.lock().unwrap().push(input[..count].to_vec());
            }
            result
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(context)
        }
    }

    #[tokio::test]
    async fn client_opening_is_one_write_with_go_settings() {
        let (local, mut remote) = duplex(1 << 16);
        let writes = std::sync::Arc::default();
        let (mut sender, connection) = connect(Writes(local, std::sync::Arc::clone(&writes)))
            .await
            .unwrap();
        let request = Request::get("https://edge.test/").body(()).unwrap();
        let _response = sender.send_request(request, true).unwrap();
        let driver = tokio::spawn(connection);

        // Go 发出的字节：前言、四项 SETTINGS、1 GiB 连接窗口。
        let mut expected = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        expected.extend([0, 0, 24, 4, 0, 0, 0, 0, 0]);
        for (key, value) in [(2_u16, 0_u32), (4, 4 << 20), (5, 16384), (6, 10 << 20)] {
            expected.extend(key.to_be_bytes());
            expected.extend(value.to_be_bytes());
        }
        expected.extend([0, 0, 4, 8, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]);
        let mut received = vec![0; expected.len() + FRAME_HEADER];
        remote.read_exact(&mut received).await.unwrap();
        assert_eq!(received[..expected.len()], expected);
        assert_eq!(received[expected.len() + 3], 1);
        assert_eq!(writes.lock().unwrap()[0], expected);
        driver.abort();
    }

    #[test]
    fn unexpected_opening_is_forwarded_whole() {
        assert_eq!(opening_frames(b"short"), 5);
        assert_eq!(opening_frames(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 7]), 10);
        assert_eq!(opening_frames(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 7]), 9);
    }
}
