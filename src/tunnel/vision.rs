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

use super::{buffer, vless::ResponseHeader, vless_encryption::EncryptedStream};

pub(crate) const FLOW: &[u8; 16] = b"xtls-rprx-vision";
const TLS_HEADER: usize = 5;
const MAX_CONTENT: usize = 8192 - 16 - 5;
/// mihomo 转发时在缓冲中为一帧的首部和最长填充留出的长度。服务端开始转发时已读过首帧，不再为 UUID 留位。
const CLIENT_ROOM: usize = 16 + FRAME_HEADER + 500 + 900;
const SERVER_ROOM: usize = FRAME_HEADER + 500 + 900;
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

impl<Io: AsyncRead + AsyncWrite + Unpin> OuterStream<Io> {
    /// 任一方向转入直传后，mihomo 关闭连接时不再发送 `close_notify`。
    fn drop_silently(&mut self) {
        match self {
            Self::ClientTls(tls) => match tls.as_mut() {
                Either::Left(tls) => tls.drop_silently(),
                Either::Right(tls) => tls.drop_silently(),
            },
            Self::ServerTls(tls) => tls.drop_silently(),
            Self::Encrypted(_) => {}
        }
    }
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
    /// 一次写入中已经过滤、尚待切块发出的长度。
    reshaping: usize,
    switch_after_flush: bool,
    close_whole: bool,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    /// `request` 是尚未发出的 VLESS 请求头，与首段数据合并发出；没有数据时由刷新单独发出。
    pub fn new(tls: SecuredStream<RecordStream<Io>>, uuid: [u8; 16], request: Vec<u8>) -> Self {
        Self::with_role(OuterStream::ClientTls(Box::new(tls)), uuid, Some(request))
    }

    /// `close_whole` 表示外层不支持半关闭，转入直传后不再受其限制。
    pub(crate) fn server(
        tls: ServerTlsStream<RecordStream<Io>>,
        uuid: [u8; 16],
        close_whole: bool,
    ) -> Self {
        let mut stream = Self::with_role(OuterStream::ServerTls(Box::new(tls)), uuid, None);
        stream.close_whole = close_whole;
        stream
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
            filter: TlsFilter::new(),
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
            reshaping: 0,
            switch_after_flush: false,
            close_whole: false,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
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

    #[cfg(any(target_os = "linux", target_os = "android"))]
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
        self.filter.inspect(&self.content);
        self.received.clear();
        self.first_frame = false;
        self.read_mode = mode;
        self.drain_tls = mode == Mode::Direct;
        match mode {
            Mode::Tls => self.allow_tls_buffering(),
            Mode::Direct => self.tls.drop_silently(),
            Mode::Padded => {}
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
            self.tls.drop_silently();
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
        if stream.write_mode == Mode::Direct {
            return stream.poll_write_direct(context, input);
        }
        // 填充结束后仍沿用同样的预留，mihomo 只在开始转发时计算一次。
        if stream.reshaping == 0 {
            buffer::reserve(if stream.response.is_some() {
                CLIENT_ROOM
            } else {
                SERVER_ROOM
            });
        }
        if stream.write_mode == Mode::Tls && stream.reshaping == 0 {
            return Pin::new(&mut stream.tls).poll_write(context, input);
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 每次写入只过滤一次，随后切成若干块各自发出。填充中途结束时，余下的块仍按同样的长度发出。
        if stream.reshaping == 0 {
            stream.filter.inspect(input);
            stream.reshaping = input.len();
        }
        let input = &input[..stream.reshaping.min(input.len())];
        let content = &input[..chunk(input)];
        if stream.write_mode == Mode::Tls {
            let count = ready!(Pin::new(&mut stream.tls).poll_write(context, content))?;
            stream.reshaping -= count;
            return Poll::Ready(Ok(count));
        }
        let command = stream.filter.command(content);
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
        stream.reshaping -= content.len();
        match command {
            END => stream.write_mode = Mode::Tls,
            DIRECT => stream.switch_after_flush = true,
            _ => {}
        }
        Poll::Ready(Ok(content.len()))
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
        // mihomo 只要有一个方向转入直传，就直接结束底层连接的写方向。
        if stream.write_mode == Mode::Direct || stream.read_mode == Mode::Direct {
            stream.poll_shutdown_direct(context)
        } else if stream.close_whole {
            buffer::close_whole();
            Poll::Ready(Ok(()))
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

/// 一次写入的首块长度。整段不足一块时原样发出，否则在最后一条应用数据记录前切开，找不到合适的位置时
/// 取半块。
fn chunk(input: &[u8]) -> usize {
    if input.len() < MAX_CONTENT {
        return input.len();
    }
    input
        .windows(TLS_APPLICATION_DATA.len())
        .rposition(|window| window == TLS_APPLICATION_DATA)
        .filter(|offset| (21..=MAX_CONTENT).contains(offset))
        .unwrap_or(4096)
}

fn find(content: &[u8], pattern: &[u8]) -> Option<usize> {
    content
        .windows(pattern.len())
        .position(|window| window == pattern)
}

/// 识别内层 TLS，判断方式和计数与 mihomo 一致：收发两个方向共用一份状态。
struct TlsFilter {
    budget: u8,
    tls: bool,
    tls12_or_above: bool,
    direct: bool,
    cipher: u16,
    server_hello: usize,
}

impl TlsFilter {
    fn new() -> Self {
        Self {
            budget: 8,
            tls: false,
            tls12_or_above: false,
            direct: false,
            cipher: 0,
            server_hello: 0,
        }
    }

    fn inspect(&mut self, content: &[u8]) {
        if self.budget == 0 || content.is_empty() {
            return;
        }
        self.budget -= 1;
        let short = |offset: usize| {
            content
                .get(offset..offset + 2)
                .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        };
        let mut start = 0;
        if let Some(index) = find(content, &[0x16, 0x03, 0x03]) {
            start = index;
            if content.len() > index + 5 && content.starts_with(&[0x16, 0x03, 0x03]) {
                self.tls = true;
                if content[5] == 2 {
                    self.server_hello = usize::from(short(3).unwrap_or(0)) + TLS_HEADER;
                    self.tls12_or_above = true;
                    if content.len() >= 79
                        && self.server_hello >= 79
                        && let Some(cipher) = short(44 + usize::from(content[43]))
                    {
                        self.cipher = cipher;
                    }
                }
            }
        } else if let Some(index) = find(content, &[0x16, 0x03]) {
            start = index;
            if content.get(index + 5) == Some(&1) {
                self.tls = true;
            }
        }
        if self.server_hello > 0 {
            let end = content.len().min(start + self.server_hello);
            self.server_hello -= end - start;
            if find(&content[start..end], &[0, 0x2b, 0, 2, 3, 4]).is_some() {
                self.direct |= matches!(self.cipher, 0x1301..=0x1304);
                self.budget = 0;
            } else if self.server_hello == 0 {
                self.budget = 0;
            }
        }
    }

    fn command(&self, content: &[u8]) -> u8 {
        if self.tls && content.len() > 6 && content.starts_with(TLS_APPLICATION_DATA) {
            if self.direct { DIRECT } else { END }
        } else if !self.tls12_or_above && self.budget <= 1 {
            END
        } else {
            CONTINUE
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
