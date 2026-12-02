use std::{
    collections::BTreeMap,
    io,
    net::Ipv6Addr,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue},
};
use futures_util::{Sink, Stream as FuturesStream};
use rand::distr::{Alphanumeric, SampleString};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        error::ProtocolError,
        handshake::{client::generate_key, derive_accept_key},
        protocol::Role,
    },
};
use tokio_util::either::Either;
use url::Url;

use crate::tunnel::http::read_header;

use super::tls::Stream;

const MAX_RESPONSE_HEADER: u64 = 64 * 1024;
const MAX_WRITE: usize = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    path: String,
    headers: BTreeMap<String, String>,
    max_early_data: i64,
    v2ray_http_upgrade: bool,
    v2ray_http_upgrade_fast_open: bool,
}

pub(super) struct Client {
    path: String,
    headers: HeaderMap,
    server: String,
    tls: bool,
    raw_upgrade: bool,
    fast_open: bool,
}

pub(super) type Transport = Either<BufReader<Stream>, Websocket>;

pub(super) struct Websocket {
    socket: WebSocketStream<BufReader<Stream>>,
    received: Bytes,
}

impl Client {
    pub fn new(server: &str, tls: bool, options: Options) -> io::Result<Self> {
        let base = Url::parse("http://localhost/").expect("valid WebSocket path base");
        let mut url = base.join(&options.path).map_err(io::Error::other)?;
        let query_limit = url
            .query_pairs()
            .find(|(name, _)| name == "ed")
            .and_then(|(_, value)| value.parse::<i64>().ok());
        if query_limit.unwrap_or(options.max_early_data) > 0 {
            return Err(invalid("WebSocket early data is not yet supported"));
        }
        if query_limit.is_some() {
            let pairs: Vec<_> = url
                .query_pairs()
                .filter(|(name, _)| name != "ed")
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect();
            url.set_query(None);
            if !pairs.is_empty() {
                url.query_pairs_mut().extend_pairs(pairs);
            }
        }
        let mut path = url.path().to_owned();
        if let Some(query) = url.query().filter(|query| !query.is_empty()) {
            path.push('?');
            path.push_str(query);
        }
        let mut headers = HeaderMap::new();
        for (name, value) in options.headers {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?,
                HeaderValue::from_str(&value).map_err(io::Error::other)?,
            );
        }
        Ok(Self {
            path,
            headers,
            server: server.to_owned(),
            tls,
            raw_upgrade: options.v2ray_http_upgrade,
            fast_open: options.v2ray_http_upgrade && options.v2ray_http_upgrade_fast_open,
        })
    }

    pub fn host_override(&self) -> Option<&str> {
        self.headers
            .get("host")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
    }

    pub async fn connect(&self, stream: Stream, initial: &[u8]) -> io::Result<Transport> {
        let mut stream = BufReader::new(stream);
        let mut headers = self.headers.clone();
        if self.host_override().is_none() {
            let host = if !self.tls {
                let label = Alphanumeric
                    .sample_string(&mut rand::rng(), 13)
                    .to_ascii_lowercase();
                format!(
                    "{}---{}-{}.alicdn.com",
                    &label[..3],
                    &label[3..5],
                    &label[5..]
                )
            } else if self.server.parse::<Ipv6Addr>().is_ok() {
                format!("[{}]", self.server)
            } else {
                self.server.clone()
            };
            headers.insert(
                "host",
                HeaderValue::from_str(&host).map_err(io::Error::other)?,
            );
        }
        headers
            .entry("user-agent")
            .or_insert(HeaderValue::from_static("Go-http-client/1.1"));
        headers.insert("connection", HeaderValue::from_static("Upgrade"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        let key = (!self.raw_upgrade).then(generate_key);
        if let Some(key) = &key {
            headers.insert("sec-websocket-version", HeaderValue::from_static("13"));
            headers.insert("sec-websocket-key", HeaderValue::from_str(key).unwrap());
        }

        let mut request = format!("GET {} HTTP/1.1\r\n", self.path).into_bytes();
        for (name, value) in &headers {
            request.extend_from_slice(name.as_str().as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        if self.fast_open {
            request.extend_from_slice(initial);
        }
        stream.write_all(&request).await?;
        stream.flush().await?;

        let header = read_header(&mut stream, MAX_RESPONSE_HEADER).await?;
        check_response(&header, key.as_deref())?;

        let mut transport = if self.raw_upgrade {
            Either::Left(stream)
        } else {
            Either::Right(Websocket {
                socket: WebSocketStream::from_raw_socket(stream, Role::Client, None).await,
                received: Bytes::new(),
            })
        };
        if !self.fast_open {
            transport.write_all(initial).await?;
            transport.flush().await?;
        }
        Ok(transport)
    }
}

fn check_response(header: &[u8], key: Option<&str>) -> io::Result<()> {
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut fields);
    if response
        .parse(header)
        .map_err(io::Error::other)?
        .is_partial()
    {
        return Err(invalid("incomplete WebSocket upgrade response"));
    }
    let field = |name: &str| {
        response
            .headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
            .unwrap_or_default()
    };
    if response.code != Some(101)
        || !field("connection").eq_ignore_ascii_case(b"upgrade")
        || !field("upgrade").eq_ignore_ascii_case(b"websocket")
    {
        return Err(invalid("WebSocket upgrade rejected"));
    }
    if let Some(key) = key
        && field("sec-websocket-accept") != derive_accept_key(key.as_bytes()).as_bytes()
    {
        return Err(invalid("invalid Sec-WebSocket-Accept response"));
    }
    Ok(())
}

impl AsyncRead for Websocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.received.is_empty() {
            match ready!(Pin::new(&mut self.socket).poll_next(context)) {
                Some(Ok(Message::Binary(data))) => self.received = data,
                Some(Ok(Message::Text(data))) => self.received = data.into(),
                Some(Ok(Message::Close(_))) => {
                    ready!(Pin::new(&mut self.socket).poll_flush(context))
                        .map_err(io::Error::other)?;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(_)) => {}
                Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) | None => {
                    return Poll::Ready(Ok(()));
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            }
        }
        let count = output.remaining().min(self.received.len());
        output.put_slice(&self.received.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Websocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = input.len().min(MAX_WRITE);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(context)).map_err(io::Error::other)?;
        socket
            .start_send(Message::Binary(Bytes::copy_from_slice(&input[..count])))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_flush(context)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_close(context)
            .map_err(io::Error::other)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
