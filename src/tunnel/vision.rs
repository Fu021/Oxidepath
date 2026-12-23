use std::{
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_util::either::Either;

use crate::outbound::SecuredStream;

use super::{vless::ResponseHeader, vless_encryption::EncryptedStream};

pub(crate) const FLOW: &[u8; 16] = b"xtls-rprx-vision";
const TLS_HEADER: usize = 5;
const MAX_TLS_RECORD: usize = 16384 + TLS_HEADER;
const MAX_CONTENT: usize = 8192 - 16 - 5;
const FRAME_HEADER: usize = 5;
const TLS_APPLICATION_DATA: &[u8] = &[0x17, 0x03, 0x03];
const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;

pub(crate) struct RecordStream<Io = TcpStream> {
    socket: Io,
    preserve_record_boundaries: bool,
    header: [u8; TLS_HEADER],
    header_read: usize,
    remaining: usize,
}

impl<Io> RecordStream<Io> {
    pub fn new(socket: Io) -> Self {
        Self {
            socket,
            preserve_record_boundaries: true,
            header: [0; TLS_HEADER],
            header_read: 0,
            remaining: 0,
        }
    }

    pub(crate) fn allow_buffering(&mut self) {
        self.preserve_record_boundaries = false;
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for RecordStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if !stream.preserve_record_boundaries {
            return Pin::new(&mut stream.socket).poll_read(context, output);
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if stream.remaining == 0 {
            let end = TLS_HEADER.min(stream.header_read + output.remaining());
            let mut buffer = ReadBuf::new(&mut stream.header[stream.header_read..end]);
            ready!(Pin::new(&mut stream.socket).poll_read(context, &mut buffer))?;
            stream.header_read += buffer.filled().len();
            output.put_slice(buffer.filled());
            if stream.header_read == TLS_HEADER {
                stream.remaining =
                    usize::from(u16::from_be_bytes([stream.header[3], stream.header[4]]));
                stream.header_read = 0;
            }
        } else {
            let limit = stream.remaining.min(output.remaining());
            let mut buffer = ReadBuf::new(output.initialize_unfilled_to(limit));
            ready!(Pin::new(&mut stream.socket).poll_read(context, &mut buffer))?;
            let count = buffer.filled().len();
            stream.remaining -= count;
            output.advance(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for RecordStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(context)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Padded,
    Tls,
    Direct,
}

enum OuterStream<Io> {
    ClientTls(Box<SecuredStream<RecordStream<Io>>>),
    ServerTls(Box<ServerTlsStream<RecordStream<Io>>>),
    Encrypted(Box<EncryptedStream<Io>>),
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for OuterStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OuterStream::ClientTls(tls) => Pin::new(tls).poll_read(context, output),
            OuterStream::ServerTls(tls) => Pin::new(tls).poll_read(context, output),
            OuterStream::Encrypted(stream) => Pin::new(stream).poll_read(context, output),
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for OuterStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            OuterStream::ClientTls(tls) => Pin::new(tls).poll_write(context, input),
            OuterStream::ServerTls(tls) => Pin::new(tls).poll_write(context, input),
            OuterStream::Encrypted(stream) => Pin::new(stream).poll_write(context, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OuterStream::ClientTls(tls) => Pin::new(tls).poll_flush(context),
            OuterStream::ServerTls(tls) => Pin::new(tls).poll_flush(context),
            OuterStream::Encrypted(stream) => Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            OuterStream::ClientTls(tls) => Pin::new(tls).poll_shutdown(context),
            OuterStream::ServerTls(tls) => Pin::new(tls).poll_shutdown(context),
            OuterStream::Encrypted(stream) => Pin::new(stream).poll_shutdown(context),
        }
    }
}

pub(crate) struct Stream<Io = TcpStream> {
    tls: OuterStream<Io>,
    uuid: [u8; 16],
    filter: TlsFilter,
    response: Option<ResponseHeader>,
    /// 首帧之前的 VLESS 头，客户端为请求头，服务端为应答头。首帧随它一起发出，并带 UUID。
    opening: Option<Vec<u8>>,
    first_frame: bool,
    drain_tls: bool,
    read_mode: Mode,
    write_mode: Mode,
    received: Vec<u8>,
    content: Vec<u8>,
    content_read: usize,
    outgoing: Vec<u8>,
    written: usize,
    switch_after_flush: bool,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    /// `request` 是尚未发出的 VLESS 请求头，与首段数据合并发出；没有数据时由刷新单独发出。
    pub fn new(tls: SecuredStream<RecordStream<Io>>, uuid: [u8; 16], request: Vec<u8>) -> Self {
        Self::with_role(OuterStream::ClientTls(Box::new(tls)), uuid, Some(request))
    }

    pub(crate) fn server(tls: ServerTlsStream<RecordStream<Io>>, uuid: [u8; 16]) -> Self {
        Self::with_role(OuterStream::ServerTls(Box::new(tls)), uuid, None)
    }

    pub(crate) fn client_encrypted(
        stream: EncryptedStream<Io>,
        uuid: [u8; 16],
        request: Vec<u8>,
    ) -> Self {
        Self::with_role(
            OuterStream::Encrypted(Box::new(stream)),
            uuid,
            Some(request),
        )
    }

    pub(crate) fn server_encrypted(stream: EncryptedStream<Io>, uuid: [u8; 16]) -> Self {
        Self::with_role(OuterStream::Encrypted(Box::new(stream)), uuid, None)
    }

    fn with_role(tls: OuterStream<Io>, uuid: [u8; 16], request: Option<Vec<u8>>) -> Self {
        let server = request.is_none();
        Self {
            tls,
            uuid,
            filter: TlsFilter::new(server),
            response: (!server).then(ResponseHeader::default),
            opening: Some(request.unwrap_or_else(|| vec![0, 0])),
            first_frame: true,
            drain_tls: false,
            read_mode: Mode::Padded,
            write_mode: Mode::Padded,
            received: Vec::new(),
            content: Vec::new(),
            content_read: 0,
            outgoing: Vec::new(),
            written: 0,
            switch_after_flush: false,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn direct_socket(&self) -> Option<&Io> {
        if self.write_mode != Mode::Direct || !self.outgoing.is_empty() || self.switch_after_flush {
            return None;
        }
        let socket = self.direct_read_socket()?;
        let wants_write = match &self.tls {
            OuterStream::ClientTls(tls) => match tls.as_ref() {
                Either::Left(tls) => tls.get_ref().1.wants_write(),
                Either::Right(tls) => tls.get_ref().1.wants_write(),
            },
            OuterStream::ServerTls(tls) => tls.get_ref().1.wants_write(),
            OuterStream::Encrypted(_) => return None,
        };
        (!wants_write).then_some(socket)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn direct_read_socket(&self) -> Option<&Io> {
        let record = match &self.tls {
            OuterStream::ClientTls(tls) => match tls.as_ref() {
                Either::Left(tls) => tls.get_ref().0,
                Either::Right(tls) => tls.get_ref().0,
            },
            OuterStream::ServerTls(tls) => tls.get_ref().0,
            OuterStream::Encrypted(_) => return None,
        };
        (self.read_mode == Mode::Direct
            && self.content_read == self.content.len()
            && !self.drain_tls
            && record.header_read == 0
            && record.remaining == 0)
            .then_some(&record.socket)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn continues_tls(&self) -> bool {
        self.read_mode == Mode::Tls || self.write_mode == Mode::Tls
    }

    fn allow_tls_buffering(&mut self) {
        match &mut self.tls {
            OuterStream::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => tls.get_mut().0.preserve_record_boundaries = false,
                Either::Right(tls) => tls.get_mut().0.preserve_record_boundaries = false,
            },
            OuterStream::ServerTls(tls) => {
                tls.get_mut().0.preserve_record_boundaries = false;
            }
            OuterStream::Encrypted(_) => {}
        }
    }

    fn poll_read_direct(
        &mut self,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.tls {
            OuterStream::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => {
                    Pin::new(&mut tls.get_mut().0.socket).poll_read(context, output)
                }
                Either::Right(tls) => {
                    Pin::new(&mut tls.get_mut().0.socket).poll_read(context, output)
                }
            },
            OuterStream::ServerTls(tls) => {
                Pin::new(&mut tls.get_mut().0.socket).poll_read(context, output)
            }
            OuterStream::Encrypted(stream) => {
                Pin::new(stream.inner_mut()).poll_read(context, output)
            }
        }
    }

    fn poll_write_direct(
        &mut self,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.tls {
            OuterStream::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => {
                    Pin::new(&mut tls.get_mut().0.socket).poll_write(context, input)
                }
                Either::Right(tls) => {
                    Pin::new(&mut tls.get_mut().0.socket).poll_write(context, input)
                }
            },
            OuterStream::ServerTls(tls) => {
                Pin::new(&mut tls.get_mut().0.socket).poll_write(context, input)
            }
            OuterStream::Encrypted(stream) => {
                Pin::new(stream.inner_mut()).poll_write(context, input)
            }
        }
    }

    fn poll_flush_direct(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.tls {
            OuterStream::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => Pin::new(&mut tls.get_mut().0.socket).poll_flush(context),
                Either::Right(tls) => Pin::new(&mut tls.get_mut().0.socket).poll_flush(context),
            },
            OuterStream::ServerTls(tls) => {
                Pin::new(&mut tls.get_mut().0.socket).poll_flush(context)
            }
            OuterStream::Encrypted(stream) => Pin::new(stream.inner_mut()).poll_flush(context),
        }
    }

    fn poll_shutdown_direct(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.tls {
            OuterStream::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => Pin::new(&mut tls.get_mut().0.socket).poll_shutdown(context),
                Either::Right(tls) => Pin::new(&mut tls.get_mut().0.socket).poll_shutdown(context),
            },
            OuterStream::ServerTls(tls) => {
                Pin::new(&mut tls.get_mut().0.socket).poll_shutdown(context)
            }
            OuterStream::Encrypted(stream) => Pin::new(stream.inner_mut()).poll_shutdown(context),
        }
    }

    fn read_frame(&mut self) -> io::Result<Option<usize>> {
        let prefix = if self.first_frame { self.uuid.len() } else { 0 };
        let start = prefix + FRAME_HEADER;
        let Some(header) = self.received.get(prefix..start) else {
            return Ok(Some(start - self.received.len()));
        };
        if self.first_frame && self.received[..prefix] != self.uuid {
            return Err(invalid("unexpected Vision UUID"));
        }
        let mode = match header[0] {
            CONTINUE => Mode::Padded,
            END => Mode::Tls,
            DIRECT => Mode::Direct,
            _ => return Err(invalid("invalid Vision frame command")),
        };
        let content = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let end = start + content + padding;
        if self.received.len() < end {
            return Ok(Some(end - self.received.len()));
        }
        self.content.clear();
        self.content
            .extend_from_slice(&self.received[start..start + content]);
        self.content_read = 0;
        self.filter.received(&self.content);
        self.received.clear();
        self.first_frame = false;
        self.read_mode = mode;
        self.drain_tls = mode == Mode::Direct;
        if mode == Mode::Tls {
            self.allow_tls_buffering();
        }
        Ok(None)
    }

    fn flush_pending(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.outgoing.len() {
            let count = ready!(
                Pin::new(&mut self.tls).poll_write(context, &self.outgoing[self.written..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.outgoing.clear();
        self.written = 0;
        if self.switch_after_flush {
            ready!(Pin::new(&mut self.tls).poll_flush(context))?;
            self.switch_after_flush = false;
            self.write_mode = Mode::Direct;
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(response) = &mut stream.response {
            ready!(response.poll_read(&mut stream.tls, context))?;
        }
        loop {
            if stream.content_read < stream.content.len() {
                let end = stream
                    .content
                    .len()
                    .min(stream.content_read + output.remaining());
                output.put_slice(&stream.content[stream.content_read..end]);
                stream.content_read = end;
                return Poll::Ready(Ok(()));
            }
            match stream.read_mode {
                Mode::Tls => return Pin::new(&mut stream.tls).poll_read(context, output),
                Mode::Direct => {
                    if stream.drain_tls {
                        if let OuterStream::Encrypted(encrypted) = &mut stream.tls {
                            if encrypted.take_pending_plain(output) > 0 {
                                return Poll::Ready(Ok(()));
                            }
                            stream.drain_tls = false;
                        } else {
                            let buffer = output.initialize_unfilled();
                            let pending = match &mut stream.tls {
                                OuterStream::ClientTls(tls) => match tls.as_mut() {
                                    Either::Left(tls) => tls.get_mut().1.reader().read(buffer),
                                    Either::Right(tls) => tls.get_mut().1.reader().read(buffer),
                                },
                                OuterStream::ServerTls(tls) => {
                                    tls.get_mut().1.reader().read(buffer)
                                }
                                OuterStream::Encrypted(_) => unreachable!(),
                            };
                            match pending {
                                Ok(count) if count > 0 => {
                                    output.advance(count);
                                    return Poll::Ready(Ok(()));
                                }
                                Ok(_) => {}
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                                Err(error) => return Poll::Ready(Err(error)),
                            }
                            stream.drain_tls = false;
                        }
                    }
                    return stream.poll_read_direct(context, output);
                }
                Mode::Padded => {}
            }
            let Some(missing) = stream.read_frame()? else {
                continue;
            };
            let mut scratch = [0; 8192];
            let limit = missing.min(scratch.len());
            let mut buffer = ReadBuf::new(&mut scratch[..limit]);
            ready!(Pin::new(&mut stream.tls).poll_read(context, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(if stream.received.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            stream.received.extend_from_slice(buffer.filled());
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.flush_pending(context))?;
        match stream.write_mode {
            Mode::Tls => Pin::new(&mut stream.tls).poll_write(context, input),
            Mode::Direct => stream.poll_write_direct(context, input),
            Mode::Padded => {
                if input.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let length = if input.len() < MAX_CONTENT {
                    input.len()
                } else {
                    input
                        .windows(TLS_APPLICATION_DATA.len())
                        .rposition(|window| window == TLS_APPLICATION_DATA)
                        .filter(|offset| (21..=MAX_CONTENT).contains(offset))
                        .unwrap_or(4096)
                };
                let content = &input[..length];
                let command = stream.filter.sent(content);
                let uuid = stream.opening.take().map(|opening| {
                    stream.outgoing = opening;
                    &stream.uuid
                });
                append_frame(
                    &mut stream.outgoing,
                    uuid,
                    command,
                    content,
                    stream.filter.tls,
                );
                match command {
                    END => stream.write_mode = Mode::Tls,
                    DIRECT => stream.switch_after_flush = true,
                    _ => {}
                }
                Poll::Ready(Ok(length))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if stream.response.is_some()
            && let Some(request) = stream.opening.take()
        {
            // 没有数据可以同行，请求头带一帧长填充单独发出。
            stream.outgoing = request;
            append_frame(
                &mut stream.outgoing,
                Some(&stream.uuid),
                CONTINUE,
                &[],
                true,
            );
        }
        ready!(stream.flush_pending(context))?;
        if stream.write_mode == Mode::Direct {
            stream.poll_flush_direct(context)
        } else {
            Pin::new(&mut stream.tls).poll_flush(context)
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(context))?;
        let stream = self.get_mut();
        if stream.write_mode == Mode::Direct {
            stream.poll_shutdown_direct(context)
        } else {
            Pin::new(&mut stream.tls).poll_shutdown(context)
        }
    }
}

fn append_frame(
    output: &mut Vec<u8>,
    uuid: Option<&[u8; 16]>,
    command: u8,
    content: &[u8],
    tls: bool,
) {
    let length = content.len();
    let padding = if length >= 900 {
        0
    } else if tls {
        900 - length + rand::random_range(0..500)
    } else {
        rand::random_range(0..256)
    };
    if let Some(uuid) = uuid {
        output.extend_from_slice(uuid);
    }
    output.push(command);
    output.extend_from_slice(&(length as u16).to_be_bytes());
    output.extend_from_slice(&(padding as u16).to_be_bytes());
    output.extend_from_slice(content);
    output.resize(output.len() + padding, 0);
}

struct TlsFilter {
    server: bool,
    budget: u8,
    tls: bool,
    server_hello: Vec<u8>,
    saw_server_hello: bool,
    direct: bool,
}

impl TlsFilter {
    fn new(server: bool) -> Self {
        Self {
            server,
            budget: 8,
            tls: false,
            server_hello: Vec::new(),
            saw_server_hello: false,
            direct: false,
        }
    }

    fn received(&mut self, content: &[u8]) {
        if self.server {
            self.client_hello(content);
        } else {
            self.server_hello(content);
        }
    }

    fn server_hello(&mut self, content: &[u8]) {
        if content.is_empty() || self.budget == 0 && self.server_hello.is_empty() {
            return;
        }
        self.budget = self.budget.saturating_sub(1);
        let content = if self.server_hello.is_empty() {
            if self.saw_server_hello {
                return;
            }
            let Some(start) = content
                .windows(6)
                .position(|header| header.starts_with(&[0x16, 0x03, 0x03]) && header[5] == 2)
            else {
                return;
            };
            &content[start..]
        } else {
            content
        };
        let available = MAX_TLS_RECORD - self.server_hello.len();
        self.server_hello
            .extend_from_slice(&content[..content.len().min(available)]);
        self.tls = true;
        self.saw_server_hello = true;
        let size = TLS_HEADER
            + usize::from(u16::from_be_bytes([
                self.server_hello[3],
                self.server_hello[4],
            ]));
        if let Some(record) = self.server_hello.get(..size) {
            self.direct = eligible_server_hello(record);
            self.server_hello.clear();
            self.budget = 0;
        } else if size > MAX_TLS_RECORD {
            self.server_hello.clear();
        }
    }

    fn client_hello(&mut self, content: &[u8]) {
        if self.budget != 0 && !content.is_empty() {
            self.budget -= 1;
            if content
                .windows(6)
                .any(|header| header.starts_with(&[0x16, 0x03]) && header[5] == 1)
            {
                self.tls = true;
            }
        }
    }

    fn sent(&mut self, content: &[u8]) -> u8 {
        if self.server {
            self.server_hello(content);
        } else {
            self.client_hello(content);
        }
        if self.tls && content.len() > 6 && content.starts_with(TLS_APPLICATION_DATA) {
            if self.direct { DIRECT } else { END }
        } else if !self.saw_server_hello && self.budget <= 1 {
            END
        } else {
            CONTINUE
        }
    }
}

fn eligible_server_hello(record: &[u8]) -> bool {
    let Some(session_length) = record.get(43) else {
        return false;
    };
    let cipher = 44 + usize::from(*session_length);
    let Some(entry) = record.get(cipher..cipher + 5) else {
        return false;
    };
    if !matches!(u16::from_be_bytes([entry[0], entry[1]]), 0x1301..=0x1304) {
        return false;
    }
    let length = usize::from(u16::from_be_bytes([entry[3], entry[4]]));
    let Some(mut extensions) = record.get(cipher + 5..cipher + 5 + length) else {
        return false;
    };
    while let Some(header) = extensions.first_chunk::<4>() {
        let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if header[..2] == [0, 0x2b] && size == 2 && extensions.get(4..6) == Some(&[3, 4]) {
            return true;
        }
        let Some(rest) = extensions.get(4 + size..) else {
            break;
        };
        extensions = rest;
    }
    false
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
