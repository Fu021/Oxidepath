use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::http::{HeaderName, HeaderValue, Method, header};
use rand::seq::IndexedRandom;
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

use super::tls;

const MAX_RESPONSE_HEADER: usize = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    method: String,
    path: Vec<String>,
    headers: BTreeMap<String, Vec<String>>,
}

pub(super) struct Client {
    method: Method,
    paths: Vec<String>,
    default_host: HeaderValue,
    hosts: Vec<HeaderValue>,
    headers: Vec<(HeaderName, Vec<HeaderValue>)>,
}

impl Client {
    pub fn new(server: &str, mut options: Options) -> io::Result<Self> {
        let method = if options.method.is_empty() {
            Method::GET
        } else {
            Method::from_bytes(options.method.as_bytes()).map_err(io::Error::other)?
        };
        let parse_values = |values: Vec<String>| -> io::Result<Vec<HeaderValue>> {
            values
                .iter()
                .map(|value| HeaderValue::from_str(value).map_err(io::Error::other))
                .collect()
        };
        let hosts = parse_values(options.headers.remove("Host").unwrap_or_default())?;
        let mut headers = Vec::new();
        for (name, values) in options.headers {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?;
            if !values.is_empty()
                && !matches!(
                    name,
                    header::HOST
                        | header::CONTENT_LENGTH
                        | header::TRANSFER_ENCODING
                        | header::TRAILER
                )
            {
                headers.push((name, parse_values(values)?));
            }
        }
        if !headers.iter().any(|(name, _)| name == header::USER_AGENT) {
            headers.push((
                header::USER_AGENT,
                vec![HeaderValue::from_static("Go-http-client/1.1")],
            ));
        }
        Ok(Self {
            method,
            paths: options.path.iter().map(|path| escape_path(path)).collect(),
            default_host: HeaderValue::from_str(server).map_err(io::Error::other)?,
            hosts,
            headers,
        })
    }

    /// 请求在首次写出时才发出，正文就是那一次写出的内容。
    pub fn connect<Io: AsyncRead + AsyncWrite + Unpin>(&self, stream: Io) -> Stream<Io> {
        let (start, rest) = {
            let mut rng = rand::rng();
            let path = self.paths.choose(&mut rng).map_or("/", String::as_str);
            let host = self.hosts.choose(&mut rng).unwrap_or(&self.default_host);
            let start = format!("{} {path} HTTP/1.1\r\nContent-Length: ", self.method);
            let mut request = b"\r\nHost: ".to_vec();
            request.extend_from_slice(host.as_bytes());
            request.extend_from_slice(b"\r\n");
            for (name, values) in &self.headers {
                let value = values.choose(&mut rng).unwrap();
                if name != header::USER_AGENT || !value.is_empty() {
                    request.extend_from_slice(name.as_str().as_bytes());
                    request.extend_from_slice(b": ");
                    request.extend_from_slice(value.as_bytes());
                    request.extend_from_slice(b"\r\n");
                }
            }
            request.extend_from_slice(b"\r\n");
            (start, request)
        };
        Stream {
            inner: BufReader::new(stream),
            head: Some((start, rest)),
            outgoing: Vec::new(),
            written: 0,
            header_remaining: MAX_RESPONSE_HEADER,
            line_break: false,
            body_started: false,
        }
    }
}

pub(super) fn escape_path(path: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~/:@&=+$;,".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push('%');
            escaped.push(char::from(HEX[usize::from(byte >> 4)]));
            escaped.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    escaped
}

pub(crate) struct Stream<Io = tls::Stream> {
    inner: BufReader<Io>,
    /// 尚未发出的请求首部，分为正文长度之前和之后两段。
    head: Option<(String, Vec<u8>)>,
    outgoing: Vec<u8>,
    written: usize,
    header_remaining: usize,
    line_break: bool,
    body_started: bool,
}

impl<Io: AsyncRead + Unpin> AsyncRead for Stream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while !stream.body_started {
            let buffered = ready!(Pin::new(&mut stream.inner).poll_fill_buf(context))?;
            if buffered.is_empty() || stream.header_remaining == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing or oversized HTTP transport response header",
                )));
            }
            let mut consumed = 0;
            for &byte in &buffered[..buffered.len().min(stream.header_remaining)] {
                consumed += 1;
                match byte {
                    b'\n' if stream.line_break => {
                        stream.body_started = true;
                        break;
                    }
                    b'\n' => stream.line_break = true,
                    b'\r' => {}
                    _ => stream.line_break = false,
                }
            }
            stream.header_remaining -= consumed;
            Pin::new(&mut stream.inner).consume(consumed);
        }
        Pin::new(&mut stream.inner).poll_read(context, output)
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.outgoing.len() {
            let count = ready!(
                Pin::new(&mut self.inner).poll_write(context, &self.outgoing[self.written..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.outgoing = Vec::new();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if let Some((start, rest)) = stream.head.take() {
            stream.outgoing = format!("{start}{}", input.len()).into_bytes();
            stream.outgoing.extend_from_slice(&rest);
            stream.outgoing.extend_from_slice(input);
            // 数据已收下，未写完的部分由后续的写出或刷新继续。
            return match stream.poll_send(context) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Ready(Ok(input.len())),
            };
        }
        ready!(stream.poll_send(context))?;
        Pin::new(&mut stream.inner).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(context))?;
        Pin::new(&mut stream.inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(context))?;
        Pin::new(&mut stream.inner).poll_shutdown(context)
    }
}
