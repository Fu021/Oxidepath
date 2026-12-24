use std::{
    collections::BTreeMap,
    io,
    net::Ipv6Addr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use crate::go_url;
use crate::tunnel::{
    ProxyIo,
    http::read_header,
    prefixed::Prefixed,
    websocket::{Role, Websocket},
};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::future::BoxFuture;
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use tokio_util::either::Either;

use super::{disguise, tls::Stream};

const MAX_RESPONSE_HEADER: u64 = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    pub(super) path: String,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) max_early_data: i64,
    pub(super) early_data_header_name: String,
    pub(super) v2ray_http_upgrade: bool,
    pub(super) v2ray_http_upgrade_fast_open: bool,
}

pub(crate) struct Client {
    /// The escaped request path and query, or `None` when the reference fails the dial because
    /// the configured path is not a URL.
    target: Option<(String, String)>,
    headers: HeaderMap,
    server: String,
    disguise: bool,
    raw_upgrade: bool,
    fast_open: bool,
    early_data: Option<EarlyData>,
}

struct EarlyData {
    limit: usize,
    header: Option<HeaderName>,
}

pub(super) type Transport<Io = Stream> = Either<Prefixed<Io>, Websocket<Io>>;

impl Client {
    /// `disguise` reproduces mihomo's plain VLESS behavior: without a `Host` header, each
    /// connection uses a random CDN host and, when unset, a random browser user agent.
    pub fn new(server: &str, tls: bool, disguise: bool, options: Options) -> io::Result<Self> {
        // `StreamWebsocketConn`: an integer `ed` query parameter takes over the early data
        // settings and is dropped from the path, the rest of the query re-encoded in key order.
        let mut path = options.path;
        let mut limit = options.max_early_data;
        let mut header_name = options.early_data_header_name;
        if let Some(mut url) = go_url::Url::parse(&path) {
            let mut pairs = url.query();
            let early = pairs
                .iter()
                .find(|(name, _)| name == "ed")
                .and_then(|(_, value)| value.parse::<i64>().ok());
            if let Some(early) = early {
                limit = early;
                header_name = "Sec-WebSocket-Protocol".into();
                pairs.retain(|(name, _)| name != "ed");
                url.raw_query = go_url::encode_query(&pairs);
                path = url.to_go_string();
            }
        }
        // `streamWebsocketConn` sends the parsed path, rooted, with the raw query.
        let target = go_url::Url::parse(&path).map(|url| {
            let path = if url.path.starts_with('/') {
                url.path.clone()
            } else {
                format!("/{}", url.path)
            };
            (go_url::escape_path(&path), url.raw_query)
        });
        let early_data = if limit > 0 {
            let header = if header_name.is_empty() {
                None
            } else {
                Some(HeaderName::from_bytes(header_name.as_bytes()).map_err(io::Error::other)?)
            };
            Some(EarlyData {
                limit: usize::try_from(limit).unwrap_or(usize::MAX),
                header,
            })
        } else {
            None
        };
        let mut headers = HeaderMap::new();
        for (name, value) in options.headers {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?,
                HeaderValue::from_str(&value).map_err(io::Error::other)?,
            );
        }
        Ok(Self {
            target,
            headers,
            server: server.to_owned(),
            disguise: disguise && !tls,
            raw_upgrade: options.v2ray_http_upgrade,
            fast_open: options.v2ray_http_upgrade && options.v2ray_http_upgrade_fast_open,
            early_data,
        })
    }

    pub fn host_override(&self) -> Option<&str> {
        self.headers
            .get("host")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
    }

    pub fn is_fast_open(&self) -> bool {
        self.fast_open
    }

    /// 启用早期数据时，mihomo 等到首次写出才发升级请求。
    pub fn sends_early_data(&self) -> bool {
        self.early_data.is_some()
    }

    /// 像 mihomo 一样完成升级。启用早期数据时推迟到首次写出，以便把首段数据编入请求。
    pub async fn open<Io: ProxyIo + 'static>(
        self: &Arc<Self>,
        stream: Io,
    ) -> io::Result<Opened<Io>> {
        Ok(if self.sends_early_data() {
            Opened::Waiting {
                client: Arc::clone(self),
                stream: Some(stream),
                reader: None,
            }
        } else if self.fast_open {
            Opened::FastOpen(self.connect_fast_open(stream).await?)
        } else {
            Opened::Ready(self.connect(stream, &[]).await?)
        })
    }

    fn build_request<'a>(
        &self,
        initial: &'a [u8],
    ) -> io::Result<(Vec<u8>, Option<String>, &'a [u8])> {
        let mut headers = self.headers.clone();
        if self.host_override().is_none() {
            let host = if self.disguise {
                let empty_agent = headers
                    .get("user-agent")
                    .is_none_or(|value| value.is_empty());
                if empty_agent {
                    headers.insert(
                        "user-agent",
                        HeaderValue::from_static(disguise::user_agent()),
                    );
                }
                disguise::host()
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

        let (path, query) = self
            .target
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid WebSocket path"))?;
        let mut path = path.clone();
        let mut initial = initial;
        if let Some(early_data) = &self.early_data {
            let (early, remaining) = initial.split_at(initial.len().min(early_data.limit));
            let encoded = URL_SAFE_NO_PAD.encode(early);
            if let Some(header) = &early_data.header {
                headers.insert(
                    header.clone(),
                    HeaderValue::from_str(&encoded).map_err(io::Error::other)?,
                );
            } else {
                path.push_str(&encoded);
            }
            initial = remaining;
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(query);
        }
        let mut request = format!("GET {path} HTTP/1.1\r\n").into_bytes();
        for (name, value) in &headers {
            request.extend_from_slice(name.as_str().as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        Ok((request, key, initial))
    }

    pub async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: Io,
        initial: &[u8],
    ) -> io::Result<Transport<Io>> {
        let mut stream = BufReader::new(stream);
        let (mut request, key, initial) = self.build_request(initial)?;
        if self.fast_open {
            request.extend_from_slice(initial);
        }
        stream.write_all(&request).await?;
        stream.flush().await?;

        let header = read_header(&mut stream, MAX_RESPONSE_HEADER).await?;
        check_response(&header, key.as_deref())?;

        let mut transport = if self.raw_upgrade {
            Either::Left(stream.into())
        } else {
            let mut socket = Websocket::from_buffered(stream, Role::Client);
            if self.early_data.is_none() || !initial.is_empty() {
                // 首帧是协议的请求头。
                socket.split_next_frame();
            }
            Either::Right(socket)
        };
        if !self.fast_open {
            transport.write_all(initial).await?;
            transport.flush().await?;
        }
        Ok(transport)
    }

    /// Sends the HTTP Upgrade request without waiting for `101 Switching Protocols` so the caller
    /// can write early protocol data immediately; the response is verified on the first read.
    pub async fn connect_fast_open<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: Io,
    ) -> io::Result<FastOpenUpgrade<Io>> {
        let mut stream = BufReader::new(stream);
        let (request, _, _) = self.build_request(&[])?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(FastOpenUpgrade {
            stream,
            response_header: Vec::new(),
            confirmed: false,
        })
    }
}

/// 随后写出的是预读到的数据，见 [`Websocket::split_next_frame`]。
pub(crate) fn split_next_frame<Io: AsyncRead + AsyncWrite + Unpin>(stream: &mut Transport<Io>) {
    if let Either::Right(socket) = stream {
        socket.split_next_frame();
    }
}

/// [`Client::open`] 建立的连接，使用方都把它放在堆上。
#[allow(clippy::large_enum_variant)]
pub(crate) enum Opened<Io = Stream> {
    Ready(Transport<Io>),
    FastOpen(FastOpenUpgrade<Io>),
    Waiting {
        client: Arc<Client>,
        stream: Option<Io>,
        reader: Option<Waker>,
    },
    Dialing(BoxFuture<'static, io::Result<Transport<Io>>>),
}

impl<Io: ProxyIo + 'static> Opened<Io> {
    fn poll_open(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Self::Dialing(dial) = self {
            *self = Self::Ready(ready!(dial.as_mut().poll(context))?);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io: ProxyIo + 'static> AsyncRead for Opened<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_open(context))?;
        match this {
            Self::Ready(stream) => Pin::new(stream).poll_read(context, output),
            Self::FastOpen(stream) => Pin::new(stream).poll_read(context, output),
            Self::Waiting { reader, .. } => {
                *reader = Some(context.waker().clone());
                Poll::Pending
            }
            Self::Dialing(_) => unreachable!(),
        }
    }
}

impl<Io: ProxyIo + 'static> AsyncWrite for Opened<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Self::Waiting {
            client,
            stream,
            reader,
        } = this
        {
            let (client, data) = (Arc::clone(client), input.to_vec());
            let stream = stream.take().expect("the transport is taken only once");
            if let Some(reader) = reader.take() {
                reader.wake();
            }
            *this = Self::Dialing(Box::pin(async move { client.connect(stream, &data).await }));
            // 数据已随升级请求收下，失败在后续的刷新或写出时报告。
            return match this.poll_open(context) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Ready(Ok(input.len())),
            };
        }
        ready!(this.poll_open(context))?;
        match this {
            Self::Ready(stream) => Pin::new(stream).poll_write(context, input),
            Self::FastOpen(stream) => Pin::new(stream).poll_write(context, input),
            Self::Waiting { .. } | Self::Dialing(_) => unreachable!(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_open(context))?;
        match this {
            Self::Ready(stream) => Pin::new(stream).poll_flush(context),
            Self::FastOpen(stream) => Pin::new(stream).poll_flush(context),
            Self::Waiting { .. } | Self::Dialing(_) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_open(context))?;
        match this {
            Self::Ready(stream) => Pin::new(stream).poll_shutdown(context),
            Self::FastOpen(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Waiting { stream, .. } => match stream {
                Some(stream) => Pin::new(stream).poll_shutdown(context),
                None => Poll::Ready(Ok(())),
            },
            Self::Dialing(_) => Poll::Ready(Ok(())),
        }
    }
}

pub(crate) struct FastOpenUpgrade<Io = Stream> {
    stream: BufReader<Io>,
    response_header: Vec<u8>,
    confirmed: bool,
}

impl<Io: AsyncRead + Unpin> AsyncRead for FastOpenUpgrade<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.confirmed {
            let available = ready!(Pin::new(&mut this.stream).poll_fill_buf(cx))?;
            if available.is_empty() {
                return Poll::Ready(Err(invalid("incomplete WebSocket upgrade response")));
            }
            let mut consumed = 0;
            for &byte in available {
                this.response_header.push(byte);
                consumed += 1;
                if this.response_header.len() as u64 > MAX_RESPONSE_HEADER {
                    return Poll::Ready(Err(invalid("WebSocket upgrade response too large")));
                }
                if this.response_header.ends_with(b"\r\n\r\n") {
                    this.confirmed = true;
                    break;
                }
            }
            Pin::new(&mut this.stream).consume(consumed);
            if this.confirmed {
                check_response(&this.response_header, None)?;
                this.response_header.clear();
                this.response_header.shrink_to_fit();
            }
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FastOpenUpgrade<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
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

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
