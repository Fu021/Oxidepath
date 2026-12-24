use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_util::bytes::{Buf, BytesMut};

use crate::tunnel::buffer;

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
    /// `address` is the node's `host:port` for mihomo's error text.
    pub fn mode(self, port: u16, address: &str) -> io::Result<Mode> {
        let host = self.host.unwrap_or_else(|| "bing.com".into());
        match self.mode.as_str() {
            "" => Ok(Mode::None),
            "http" => Ok(Mode::Http { host, port }),
            "tls" => Ok(Mode::Tls { host }),
            mode => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snell {address} obfs mode error: {mode}"),
            )),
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

pub(crate) struct Socket<Io = TcpStream> {
    socket: Io,
    mode: Mode,
    first_write: bool,
    first_read: bool,
    header: BytesMut,
    remaining: usize,
    outgoing: Vec<u8>,
    written: usize,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Socket<Io> {
    pub fn new(socket: Io, mode: Mode) -> Self {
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

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for Socket<Io> {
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

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Socket<Io> {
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
        if matches!(stream.mode, Mode::None) {
            return Pin::new(&mut stream.socket).poll_shutdown(context);
        }
        ready!(Pin::new(&mut stream.socket).poll_flush(context))?;
        buffer::close_whole();
        Poll::Ready(Ok(()))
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
    frame.extend_from_slice(&(crate::ntp::unix_seconds() as u32).to_be_bytes());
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

#[derive(Clone, Copy)]
pub(crate) enum ServerMode {
    Http,
    Tls,
}

enum ServerReadState {
    HttpHeader,
    HttpBody,
    TlsDiscard {
        remaining: usize,
        next: TlsAfterDiscard,
    },
    TlsLength {
        buf: [u8; 2],
        pos: usize,
        next: TlsAfterLength,
    },
    TlsPayload {
        remaining: usize,
        first_record: bool,
    },
}

#[derive(Clone, Copy)]
enum TlsAfterDiscard {
    FirstLength,
    SniLength,
    RecordHeader,
    RecordLength,
}

#[derive(Clone, Copy)]
enum TlsAfterLength {
    FirstPayload,
    SkipSni,
    RecordPayload,
}

pub(crate) struct ServerSocket<Io> {
    socket: Io,
    mode: ServerMode,
    read_state: ServerReadState,
    buffered: BytesMut,
    first_write: bool,
    outgoing: Vec<u8>,
    written: usize,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> ServerSocket<Io> {
    pub fn new(socket: Io, mode: ServerMode) -> Self {
        let read_state = match mode {
            ServerMode::Http => ServerReadState::HttpHeader,
            ServerMode::Tls => ServerReadState::TlsDiscard {
                remaining: 140,
                next: TlsAfterDiscard::FirstLength,
            },
        };
        Self {
            socket,
            mode,
            read_state,
            buffered: BytesMut::new(),
            first_write: true,
            outgoing: Vec::new(),
            written: 0,
        }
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

    fn poll_discard(
        &mut self,
        context: &mut Context<'_>,
        remaining: &mut usize,
        allow_eof: bool,
    ) -> Poll<io::Result<bool>> {
        let mut scratch = [0u8; 256];
        while *remaining > 0 {
            let take = (*remaining).min(scratch.len());
            let mut buffer = ReadBuf::new(&mut scratch[..take]);
            ready!(Pin::new(&mut self.socket).poll_read(context, &mut buffer))?;
            let read = buffer.filled().len();
            if read == 0 {
                if allow_eof {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            *remaining -= read;
        }
        Poll::Ready(Ok(true))
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerSocket<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        loop {
            match &mut stream.read_state {
                ServerReadState::HttpHeader => {
                    let mut scratch = [0u8; 1024];
                    while stream.buffered.len() < MAX_HTTP_HEADER {
                        let previous = stream.buffered.len();
                        let size = (MAX_HTTP_HEADER - previous).min(scratch.len());
                        let mut buffer = ReadBuf::new(&mut scratch[..size]);
                        ready!(Pin::new(&mut stream.socket).poll_read(context, &mut buffer))?;
                        if buffer.filled().is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        stream.buffered.extend_from_slice(buffer.filled());
                        let start = previous.saturating_sub(3);
                        if let Some(end) = stream.buffered[start..]
                            .windows(4)
                            .position(|bytes| bytes == b"\r\n\r\n")
                        {
                            let header_end = start + end;
                            let header = &stream.buffered[..header_end];
                            let valid = header.starts_with(b"GET ")
                                && header
                                    .windows(b"connection: upgrade".len())
                                    .any(|w| w.eq_ignore_ascii_case(b"connection: upgrade"));
                            if !valid {
                                return Poll::Ready(Ok(()));
                            }
                            stream.buffered.advance(header_end + 4);
                            stream.read_state = ServerReadState::HttpBody;
                            break;
                        }
                    }
                    if matches!(stream.read_state, ServerReadState::HttpHeader) {
                        return Poll::Ready(Err(invalid("oversized HTTP obfs request")));
                    }
                }
                ServerReadState::HttpBody => {
                    if !stream.buffered.is_empty() {
                        let count = output.remaining().min(stream.buffered.len());
                        output.put_slice(&stream.buffered[..count]);
                        stream.buffered.advance(count);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut stream.socket).poll_read(context, output);
                }
                ServerReadState::TlsDiscard { remaining, next } => {
                    let next = *next;
                    let allow_eof =
                        matches!(next, TlsAfterDiscard::RecordLength) && *remaining == 3;
                    let mut rem = *remaining;
                    let res = stream.poll_discard(context, &mut rem, allow_eof);
                    if let ServerReadState::TlsDiscard { remaining, .. } = &mut stream.read_state {
                        *remaining = rem;
                    }
                    if !ready!(res)? {
                        return Poll::Ready(Ok(()));
                    }
                    stream.read_state = match next {
                        TlsAfterDiscard::FirstLength => ServerReadState::TlsLength {
                            buf: [0; 2],
                            pos: 0,
                            next: TlsAfterLength::FirstPayload,
                        },
                        TlsAfterDiscard::SniLength => ServerReadState::TlsLength {
                            buf: [0; 2],
                            pos: 0,
                            next: TlsAfterLength::SkipSni,
                        },
                        TlsAfterDiscard::RecordHeader => ServerReadState::TlsDiscard {
                            remaining: 3,
                            next: TlsAfterDiscard::RecordLength,
                        },
                        TlsAfterDiscard::RecordLength => ServerReadState::TlsLength {
                            buf: [0; 2],
                            pos: 0,
                            next: TlsAfterLength::RecordPayload,
                        },
                    };
                }
                ServerReadState::TlsLength { buf, pos, next } => {
                    while *pos < 2 {
                        let mut slice = ReadBuf::new(&mut buf[*pos..]);
                        ready!(Pin::new(&mut stream.socket).poll_read(context, &mut slice))?;
                        let read = slice.filled().len();
                        if read == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        *pos += read;
                    }
                    let length = usize::from(u16::from_be_bytes(*buf));
                    let next = *next;
                    stream.read_state = match next {
                        TlsAfterLength::FirstPayload => {
                            if length == 0 {
                                ServerReadState::TlsDiscard {
                                    remaining: 7,
                                    next: TlsAfterDiscard::SniLength,
                                }
                            } else {
                                ServerReadState::TlsPayload {
                                    remaining: length,
                                    first_record: true,
                                }
                            }
                        }
                        TlsAfterLength::SkipSni => ServerReadState::TlsDiscard {
                            remaining: length + 66,
                            next: TlsAfterDiscard::RecordHeader,
                        },
                        TlsAfterLength::RecordPayload => {
                            if length == 0 {
                                ServerReadState::TlsDiscard {
                                    remaining: 3,
                                    next: TlsAfterDiscard::RecordLength,
                                }
                            } else {
                                ServerReadState::TlsPayload {
                                    remaining: length,
                                    first_record: false,
                                }
                            }
                        }
                    };
                }
                ServerReadState::TlsPayload {
                    remaining,
                    first_record,
                } => {
                    let limit = output.remaining().min(*remaining);
                    if limit == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let dest = output.initialize_unfilled_to(limit);
                    let mut slice = ReadBuf::new(dest);
                    ready!(Pin::new(&mut stream.socket).poll_read(context, &mut slice))?;
                    let read = slice.filled().len();
                    if read == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    output.advance(read);
                    *remaining -= read;
                    if *remaining == 0 {
                        let was_first = *first_record;
                        stream.read_state = if was_first {
                            ServerReadState::TlsDiscard {
                                remaining: 7,
                                next: TlsAfterDiscard::SniLength,
                            }
                        } else {
                            ServerReadState::TlsDiscard {
                                remaining: 3,
                                next: TlsAfterDiscard::RecordLength,
                            }
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerSocket<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.flush_pending(context))?;
        if payload.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match stream.mode {
            ServerMode::Http => {
                if stream.first_write {
                    let mut random = [0u8; 16];
                    rand::fill(&mut random).map_err(io::Error::other)?;
                    let accept = URL_SAFE.encode(random);
                    let header = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Server: nginx/1.0.0\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    stream.outgoing.extend_from_slice(header.as_bytes());
                    stream.outgoing.extend_from_slice(payload);
                    stream.first_write = false;
                    let _ = stream.flush_pending(context)?;
                    return Poll::Ready(Ok(payload.len()));
                }
                Pin::new(&mut stream.socket).poll_write(context, payload)
            }
            ServerMode::Tls => {
                let count = payload.len().min(TLS_CHUNK);
                let chunk = &payload[..count];
                if stream.first_write {
                    stream.outgoing = server_hello(chunk)?;
                    stream.first_write = false;
                } else {
                    stream.outgoing.reserve(5 + count);
                    stream.outgoing.extend_from_slice(&[0x17, 0x03, 0x03]);
                    stream
                        .outgoing
                        .extend_from_slice(&(count as u16).to_be_bytes());
                    stream.outgoing.extend_from_slice(chunk);
                }
                let _ = stream.flush_pending(context)?;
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

fn server_hello(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(107 + data.len());
    frame.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 91, 2, 0, 0, 87, 0x03, 0x03]);
    frame.extend_from_slice(&(crate::ntp::unix_seconds() as u32).to_be_bytes());
    let mut random = [0u8; 60];
    rand::fill(&mut random).map_err(io::Error::other)?;
    frame.extend_from_slice(&random[..28]);
    frame.push(32);
    frame.extend_from_slice(&random[28..]);
    frame.extend_from_slice(&[
        0xcc, 0xa8, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00,
        0x0b, 0x00, 0x02, 0x01, 0x00, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03, 0x03,
    ]);
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    Ok(frame)
}
