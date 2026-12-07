use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_util::bytes::{Buf, BytesMut};

const MAX_HTTP_HEADER: usize = 65536;
const TLS_CHUNK: usize = 1 << 14;

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Options {
    mode: String,
    host: Option<String>,
}

#[derive(Clone)]
pub(crate) enum Mode {
    None,
    Http { host: String, port: u16 },
    Tls { host: String },
}

impl Options {
    pub fn mode(self, port: u16, version: u8) -> io::Result<Mode> {
        let host = self.host.unwrap_or_else(|| "bing.com".into());
        match self.mode.as_str() {
            "" => Ok(Mode::None),
            "http" if version != 6 => Ok(Mode::Http { host, port }),
            "tls" if version != 6 => Ok(Mode::Tls { host }),
            _ => Err(invalid("unsupported Snell obfs mode")),
        }
    }
}

impl Mode {
    pub(crate) fn from_shadowsocks(
        mode: &str,
        host: Option<String>,
        port: u16,
    ) -> io::Result<Self> {
        let host = host.unwrap_or_else(|| "bing.com".into());
        match mode {
            "http" => Ok(Self::Http { host, port }),
            "tls" => Ok(Self::Tls { host }),
            _ => Err(invalid("unsupported Shadowsocks obfs mode")),
        }
    }
}

pub(crate) struct Socket {
    socket: TcpStream,
    mode: Mode,
    first_write: bool,
    first_read: bool,
    header: BytesMut,
    remaining: usize,
    outgoing: Vec<u8>,
    written: usize,
}

impl Socket {
    pub fn new(socket: TcpStream, mode: Mode) -> Self {
        Self {
            socket,
            mode,
            first_write: true,
            first_read: true,
            header: BytesMut::new(),
            remaining: 0,
            outgoing: Vec::new(),
            written: 0,
        }
    }

    pub fn peer_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.socket.peer_addr()
    }

    fn flush_pending(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.outgoing.len() {
            let count = ready!(
                Pin::new(&mut self.socket).poll_write(context, &self.outgoing[self.written..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.outgoing.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    fn read_http_header(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut scratch = [0; 1024];
        while self.header.len() < MAX_HTTP_HEADER {
            let previous = self.header.len();
            let size = (MAX_HTTP_HEADER - previous).min(scratch.len());
            let mut buffer = ReadBuf::new(&mut scratch[..size]);
            ready!(Pin::new(&mut self.socket).poll_read(context, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.header.extend_from_slice(buffer.filled());
            let start = previous.saturating_sub(3);
            if let Some(end) = self.header[start..]
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
            {
                self.header.advance(start + end + 4);
                return Poll::Ready(Ok(()));
            }
        }
        Poll::Ready(Err(invalid("oversized HTTP obfs response")))
    }

    fn read_tls_header(
        &mut self,
        context: &mut Context<'_>,
        length: usize,
    ) -> Poll<io::Result<bool>> {
        let mut scratch = [0; 107];
        while self.header.len() < length {
            let size = length - self.header.len();
            let mut buffer = ReadBuf::new(&mut scratch[..size]);
            ready!(Pin::new(&mut self.socket).poll_read(context, &mut buffer))?;
            if buffer.filled().is_empty() {
                if self.header.is_empty() {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.header.extend_from_slice(buffer.filled());
        }
        Poll::Ready(Ok(true))
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &stream.mode {
            Mode::None => Pin::new(&mut stream.socket).poll_read(context, output),
            Mode::Http { .. } => {
                if stream.first_read {
                    ready!(stream.read_http_header(context))?;
                    stream.first_read = false;
                }
                if !stream.header.is_empty() {
                    let count = stream.header.len().min(output.remaining());
                    output.put_slice(&stream.header[..count]);
                    stream.header.advance(count);
                    return Poll::Ready(Ok(()));
                }
                Pin::new(&mut stream.socket).poll_read(context, output)
            }
            Mode::Tls { .. } => {
                while stream.remaining == 0 {
                    let header_length = if stream.first_read { 107 } else { 5 };
                    if !ready!(stream.read_tls_header(context, header_length))? {
                        return Poll::Ready(Ok(()));
                    }
                    stream.remaining = usize::from(u16::from_be_bytes([
                        stream.header[header_length - 2],
                        stream.header[header_length - 1],
                    ]));
                    stream.header.clear();
                    stream.first_read = false;
                }
                let limit = stream.remaining.min(output.remaining());
                let mut buffer = ReadBuf::new(output.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut stream.socket).poll_read(context, &mut buffer))?;
                let count = buffer.filled().len();
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                stream.remaining -= count;
                output.advance(count);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.flush_pending(context))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match &stream.mode {
            Mode::None => Pin::new(&mut stream.socket).poll_write(context, input),
            Mode::Http { host, port } if stream.first_write => {
                if host.contains(['\r', '\n']) {
                    return Poll::Ready(Err(invalid("invalid HTTP obfs host")));
                }
                let mut key = [0; 16];
                rand::fill(&mut key).map_err(io::Error::other)?;
                let host = if *port == 80 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                let agent = format!(
                    "curl/7.{}.{}",
                    ::rand::random_range(0..54),
                    ::rand::random_range(0..2)
                );
                let request = format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nContent-Length: {}\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nUpgrade: websocket\r\n\r\n",
                    input.len(),
                    URL_SAFE.encode(key),
                );
                stream.outgoing.extend_from_slice(request.as_bytes());
                stream.outgoing.extend_from_slice(input);
                stream.first_write = false;
                Poll::Ready(Ok(input.len()))
            }
            Mode::Http { .. } => Pin::new(&mut stream.socket).poll_write(context, input),
            Mode::Tls { host } => {
                let count = input.len().min(TLS_CHUNK);
                if stream.first_write {
                    stream.outgoing = client_hello(&input[..count], host)?;
                    stream.first_write = false;
                } else {
                    stream.outgoing.extend_from_slice(&[0x17, 0x03, 0x03]);
                    stream
                        .outgoing
                        .extend_from_slice(&(count as u16).to_be_bytes());
                    stream.outgoing.extend_from_slice(&input[..count]);
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.flush_pending(context))?;
        Pin::new(&mut stream.socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.flush_pending(context))?;
        Pin::new(&mut stream.socket).poll_shutdown(context)
    }
}

fn client_hello(data: &[u8], host: &str) -> io::Result<Vec<u8>> {
    let length = |size: usize| u16::try_from(size).map_err(|_| invalid("TLS obfs hello too large"));
    let mut frame = Vec::with_capacity(217 + data.len() + host.len());
    frame.extend_from_slice(&[0x16, 0x03, 0x01]);
    frame.extend_from_slice(&length(212 + data.len() + host.len())?.to_be_bytes());
    frame.extend_from_slice(&[1, 0]);
    frame.extend_from_slice(&length(208 + data.len() + host.len())?.to_be_bytes());
    frame.extend_from_slice(&[0x03, 0x03]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    frame.extend_from_slice(&(now.as_secs() as u32).to_be_bytes());
    let mut random = [0; 60];
    rand::fill(&mut random).map_err(io::Error::other)?;
    frame.extend_from_slice(&random[..28]);
    frame.push(32);
    frame.extend_from_slice(&random[28..]);
    frame.extend_from_slice(&[
        0x00, 0x38, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0,
        0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
        0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00,
        0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff, 0x01, 0x00,
    ]);
    frame.extend_from_slice(&length(79 + data.len() + host.len())?.to_be_bytes());
    frame.extend_from_slice(&[0, 0x23]);
    frame.extend_from_slice(&length(data.len())?.to_be_bytes());
    frame.extend_from_slice(data);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&length(host.len() + 5)?.to_be_bytes());
    frame.extend_from_slice(&length(host.len() + 3)?.to_be_bytes());
    frame.push(0);
    frame.extend_from_slice(&length(host.len())?.to_be_bytes());
    frame.extend_from_slice(host.as_bytes());
    frame.extend_from_slice(&[
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00,
        0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01,
        0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
        0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16,
        0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
    ]);
    Ok(frame)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
