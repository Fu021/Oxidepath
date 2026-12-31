//! 入站与出站共用 HTTP/3 帧首部读写。服务端对异常输入的反应与固定版所用的 quic-go 一致。
//!
//! 探测者不必认证就能发来任意帧，连接的关闭码与原因、流的重置码和停止码都是可见的特征，因此这里
//! 逐项照搬 quic-go：不完整的请求只重置所在的流，乱序的帧关闭连接，已经无用的单向流保持打开而不
//! 停止读取。连接上的请求由调用方逐条接收并处理。

mod headers;
mod qpack;

use std::{
    future::{pending, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use hyper::{
    HeaderMap, Response, StatusCode,
    body::{Buf, Bytes},
    header::{self, HeaderValue},
};
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::{
    buffer, go_http1,
    hysteria2::{decode_varint, varint_width},
};
pub(crate) use headers::Head;
use headers::Refusal;

/// 静态 QPACK，应答必须只有一个 :status，且伪字段先于普通头。
pub(crate) fn response_head(block: &[u8]) -> io::Result<(StatusCode, HeaderMap)> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP/3 response headers",
        )
    };
    let mut decoder = qpack::Decoder::new(block).map_err(|_| bad())?;
    let mut status = None;
    let mut headers = HeaderMap::new();
    while let Some((name, value)) = decoder.next().map_err(|_| bad())? {
        if name.as_ref() == b":status" && status.is_none() && headers.is_empty() {
            status = Some(StatusCode::from_bytes(&value).map_err(|_| bad())?);
        } else {
            let name = header::HeaderName::from_lowercase(&name).map_err(|_| bad())?;
            let value = HeaderValue::from_bytes(&value).map_err(|_| bad())?;
            headers.try_append(name, value).map_err(|_| bad())?;
        }
    }
    Ok((status.ok_or_else(bad)?, headers))
}

pub(crate) const NO_ERROR: u32 = 0x100;
const STREAM_CREATION_ERROR: u32 = 0x103;
const CLOSED_CRITICAL_STREAM: u32 = 0x104;
const FRAME_UNEXPECTED: u32 = 0x105;
const FRAME_ERROR: u32 = 0x106;
const EXCESSIVE_LOAD: u32 = 0x107;
const MISSING_SETTINGS: u32 = 0x10a;
pub(crate) const INTERNAL_ERROR: u32 = 0x102;
const REQUEST_CANCELLED: u32 = 0x10c;
const REQUEST_INCOMPLETE: u32 = 0x10d;
const MESSAGE_ERROR: u32 = 0x10e;
const QPACK_DECOMPRESSION_FAILED: u32 = 0x200;

const DATA: u64 = 0x0;
const HEADERS: u64 = 0x1;
const SETTINGS: u64 = 0x4;
const GOAWAY: u64 = 0x7;

/// 控制流的类型，以及声明 1 MiB 字段上限和扩展 CONNECT 的 SETTINGS 帧。
const CONTROL: [u8; 10] = [0x00, 0x04, 0x07, 0x06, 0x80, 0x10, 0x00, 0x00, 0x08, 0x01];

pub(crate) struct Connection {
    quic: quinn::Connection,
    _control: SendStream,
    max_headers: usize,
    control: AtomicBool,
    encoder: AtomicBool,
    decoder: AtomicBool,
}

impl Connection {
    pub(crate) async fn start(quic: quinn::Connection) -> io::Result<Self> {
        Self::start_with_limit(quic, headers::LIMIT).await
    }

    pub(crate) async fn start_with_limit(
        quic: quinn::Connection,
        max_headers: usize,
    ) -> io::Result<Self> {
        let mut control = quic.open_uni().await?;
        let mut settings = CONTROL;
        settings[4..8].copy_from_slice(&(0x80000000 | max_headers as u32).to_be_bytes());
        control.write_all(&settings).await?;
        Ok(Self {
            quic,
            _control: control,
            max_headers,
            control: AtomicBool::new(false),
            encoder: AtomicBool::new(false),
            decoder: AtomicBool::new(false),
        })
    }

    /// 处理对端的单向流，不会返回。
    pub(crate) async fn unidirectional(&self) {
        let mut active = FuturesUnordered::new();
        // quic-go 不再读取的流既不停止也不确认，丢弃则会发出 STOP_SENDING。
        let mut kept = Vec::new();
        loop {
            tokio::select! {
                stream = self.quic.accept_uni() => match stream {
                    Ok(stream) => active.push(self.accept(Reader::new(stream))),
                    Err(_) => pending().await,
                },
                Some(reader) = active.next() => kept.push(reader),
            }
        }
    }

    async fn accept(&self, mut reader: Reader) -> Reader {
        let Ok(Some(kind)) = reader.varint().await else {
            return reader;
        };
        let (seen, name) = match kind {
            0 => (&self.control, "duplicate control stream"),
            2 => (&self.encoder, "duplicate QPACK encoder stream"),
            3 => (&self.decoder, "duplicate QPACK decoder stream"),
            1 => {
                close(&self.quic, STREAM_CREATION_ERROR, "");
                return reader;
            }
            _ => {
                reader.stop(STREAM_CREATION_ERROR);
                return reader;
            }
        };
        if seen.swap(true, Ordering::Relaxed) {
            close(&self.quic, STREAM_CREATION_ERROR, name);
        } else if kind == 0 {
            let code = match Frames::default().next(&mut reader, &self.quic).await {
                Ok((SETTINGS, _)) => return reader,
                Ok(_) => MISSING_SETTINGS,
                Err(Fault::End | Fault::Stream(_)) => CLOSED_CRITICAL_STREAM,
                Err(Fault::Invalid) => FRAME_ERROR,
            };
            close(&self.quic, code, "");
        }
        reader
    }

    /// 从一条双向流读出请求，无法处理时已按 quic-go 的方式答复。
    pub(crate) async fn request(
        &self,
        mut send: SendStream,
        mut reader: Reader,
    ) -> Option<Exchange> {
        let refuse = |mut send: SendStream, mut reader: Reader, code| {
            reader.stop(code);
            let _ = send.reset(VarInt::from_u32(code));
            None
        };
        let mut frames = Frames::default();
        let length = match frames.next(&mut reader, &self.quic).await {
            Ok((HEADERS, length)) => length,
            Ok(_) => {
                let reason = "expected first frame to be a HEADERS frame";
                close(&self.quic, FRAME_UNEXPECTED, reason);
                return None;
            }
            Err(_) => return refuse(send, reader, REQUEST_INCOMPLETE),
        };
        let head = if length > self.max_headers as u64 {
            Err(Refusal::TooLarge)
        } else {
            let mut block = vec![0; length as usize];
            if reader.read_exact(&mut block).await.is_err() {
                return refuse(send, reader, REQUEST_INCOMPLETE);
            }
            headers::request(&block, self.max_headers)
        };
        let head = match head {
            Ok(head) => head,
            Err(Refusal::Encoding) => return refuse(send, reader, QPACK_DECOMPRESSION_FAILED),
            Err(Refusal::Message) => return refuse(send, reader, MESSAGE_ERROR),
            Err(Refusal::TooLarge) => {
                reader.stop(EXCESSIVE_LOAD);
                let mut response = Response::new(());
                *response.status_mut() = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;
                let _ = send.write_all(&encode_head(response)).await;
                let _ = send.finish();
                return None;
            }
        };
        let violated = Arc::new(AtomicBool::new(false));
        Some(Exchange {
            body: Body {
                quic: self.quic.clone(),
                reader,
                frames,
                left: 0,
                length: head.length,
                trailer: Trailer::None,
                violated: Arc::clone(&violated),
                fault: None,
            },
            head,
            reply: Reply { send, violated },
        })
    }
}

fn close(quic: &quinn::Connection, code: u32, reason: &str) {
    quic.close(VarInt::from_u32(code), reason.as_bytes());
}

pub(crate) struct Exchange {
    pub(crate) head: Head,
    pub(crate) body: Body,
    pub(crate) reply: Reply,
}

impl Exchange {
    /// 发出没有正文的完整应答。
    pub(crate) async fn finish_empty(mut self, mut response: Response<()>) -> io::Result<()> {
        response
            .headers_mut()
            .entry(header::CONTENT_LENGTH)
            .or_insert(HeaderValue::from_static("0"));
        self.reply.head(response).await?;
        self.finish();
        Ok(())
    }

    /// 处理程序正常结束：不再需要余下的请求正文，并结束应答。
    pub(crate) fn finish(mut self) {
        self.body.stop(NO_ERROR);
        let _ = self.reply.send.finish();
    }
}

/// 应答一侧。丢弃时以正常结束收尾。
pub(crate) struct Reply {
    send: SendStream,
    violated: Arc<AtomicBool>,
}

impl Reply {
    pub(crate) async fn head(&mut self, response: Response<()>) -> io::Result<()> {
        self.write(&encode_head(response)).await
    }

    pub(crate) async fn data(&mut self, data: Bytes) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.write(&frame(DATA, data.len(), &[])).await?;
        self.check()?;
        Ok(self.send.write_chunk(data).await?)
    }

    pub(crate) async fn trailers(&mut self, trailers: &HeaderMap) -> io::Result<()> {
        let block = qpack::encode(pairs(trailers));
        self.write(&frame(HEADERS, block.len(), &block)).await
    }

    /// 处理程序中途失败。
    pub(crate) fn abort(&mut self) {
        let _ = self.send.reset(VarInt::from_u32(INTERNAL_ERROR));
    }

    pub(crate) fn finish(&mut self) {
        let _ = self.send.finish();
    }

    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.check()?;
        Ok(self.send.write_all(data).await?)
    }

    fn check(&mut self) -> io::Result<()> {
        if self.violated.load(Ordering::Relaxed) {
            let _ = self.send.reset(VarInt::from_u32(MESSAGE_ERROR));
            return Err(too_much_data());
        }
        Ok(())
    }
}

fn too_much_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "peer sent too much data")
}

fn encode_head(mut response: Response<()>) -> Vec<u8> {
    let status = response.status();
    let headers = response.headers_mut();
    if !headers.contains_key(header::DATE)
        && let Ok(date) = HeaderValue::from_str(&go_http1::date())
    {
        headers.insert(header::DATE, date);
    }
    let status = [(":status", status.as_str().as_bytes())];
    let block = qpack::encode(status.into_iter().chain(pairs(headers)));
    frame(HEADERS, block.len(), &block)
}

fn pairs(headers: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
}

fn frame(kind: u64, length: usize, body: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(9 + body.len());
    output.push(kind as u8);
    put_varint(&mut output, length as u64);
    output.extend_from_slice(body);
    output
}

fn varint(value: u64) -> ([u8; 8], usize) {
    let width = match value {
        0..=0x3f => 0u8,
        0x40..=0x3fff => 1,
        0x4000..=0x3fff_ffff => 2,
        _ => 3,
    };
    let mut bytes = value.to_be_bytes();
    let start = 8 - (1 << width);
    bytes[start] |= width << 6;
    (bytes, start)
}

pub(crate) fn put_varint(output: &mut Vec<u8>, value: u64) {
    let (bytes, start) = varint(value);
    output.extend_from_slice(&bytes[start..]);
}

/// 可以先看开头再决定用途的接收流。
pub(crate) struct Reader {
    stream: RecvStream,
    ahead: Bytes,
    ended: bool,
}

impl Reader {
    pub(crate) fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            ahead: Bytes::new(),
            ended: false,
        }
    }

    /// 读出一个变长整数，正好在开头结束时返回 `None`。
    async fn varint(&mut self) -> io::Result<Option<u64>> {
        let mut bytes = [0; 8];
        if self.read(&mut bytes[..1]).await? == 0 {
            return Ok(None);
        }
        let width = varint_width(bytes[0]);
        self.read_exact(&mut bytes[1..width]).await?;
        Ok(Some(decode_varint(&bytes[..width])))
    }

    /// 看出首个帧的类型而不消耗数据；流提前结束时返回 `None`，已到的内容仍可读取。
    pub(crate) async fn peek_varint(&mut self) -> Option<u64> {
        let mut bytes = Vec::with_capacity(8);
        let kind = loop {
            let wanted = bytes.first().map_or(1, |&first| varint_width(first));
            if bytes.len() == wanted {
                break Some(decode_varint(&bytes));
            }
            let mut left = (&mut *self).take((wanted - bytes.len()) as u64);
            match left.read_buf(&mut bytes).await {
                Ok(count) if count > 0 => {}
                _ => break None,
            }
        };
        self.ahead = bytes.into();
        kind
    }

    pub(crate) fn stop(&mut self, code: u32) {
        let _ = self.stream.stop(VarInt::from_u32(code));
    }
}

impl AsyncRead for Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.ahead.is_empty() {
            let count = self.ahead.len().min(buf.remaining());
            buf.put_slice(&self.ahead[..count]);
            self.ahead.advance(count);
            if self.ahead.is_empty() {
                self.ahead = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        if self.ended || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(AsyncRead::poll_read(Pin::new(&mut self.stream), cx, buf))?;
        self.ended = buf.filled().len() == before;
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
enum Fault {
    /// 流已结束，包括停在帧中间的情形。
    End,
    Stream(io::Error),
    Invalid,
}

/// 逐帧读取首部，略过未知的帧。
#[derive(Default)]
pub(crate) struct Frames {
    head: [u8; 16],
    have: usize,
    skip: u64,
}

impl Frames {
    fn poll_next(
        &mut self,
        reader: &mut Reader,
        quic: &quinn::Connection,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(u64, u64), Fault>> {
        loop {
            if self.skip > 0 {
                let mut scratch = [0; 1024];
                let size = usize::try_from(self.skip).map_or(1024, |skip| skip.min(1024));
                self.skip -= ready!(poll_some(reader, cx, &mut scratch[..size]))? as u64;
                continue;
            }
            let (kind, length) = ready!(self.poll_header(reader, cx))
                .map_err(Fault::Stream)?
                .ok_or(Fault::End)?;
            match kind {
                DATA | HEADERS | SETTINGS | GOAWAY => return Poll::Ready(Ok((kind, length))),
                // HTTP/2 中才有的帧。
                0x2 | 0x6 | 0x8 | 0x9 => {
                    close(quic, FRAME_UNEXPECTED, "");
                    return Poll::Ready(Err(Fault::Invalid));
                }
                _ => self.skip = length,
            }
        }
    }

    /// 只读取类型和长度，不预读下一帧或正文。两端各自处理不完整帧和未知帧。
    pub(crate) fn poll_header(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<(u64, u64)>>> {
        loop {
            let end = match self.parse() {
                Ok(frame) => {
                    self.have = 0;
                    return Poll::Ready(Ok(Some(frame)));
                }
                Err(end) => end,
            };
            let mut output = ReadBuf::new(&mut self.head[self.have..end]);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut output))?;
            let count = output.filled().len();
            if count == 0 {
                return Poll::Ready(Ok(None));
            }
            self.have += count;
        }
    }

    pub(crate) fn partial(&self) -> bool {
        self.have != 0
    }

    /// 首部不完整时返回至少应读到的位置。
    fn parse(&self) -> Result<(u64, u64), usize> {
        let head = &self.head[..self.have];
        let first = head.first().map_or(1, |&byte| varint_width(byte));
        let second = head.get(first).map_or(1, |&byte| varint_width(byte));
        let end = first + second;
        if self.have < end {
            return Err(end);
        }
        Ok((
            decode_varint(&head[..first]),
            decode_varint(&head[first..end]),
        ))
    }

    /// 读出下一帧的首部；SETTINGS 与 GOAWAY 的内容一并读出并校验。
    async fn next(
        &mut self,
        reader: &mut Reader,
        quic: &quinn::Connection,
    ) -> Result<(u64, u64), Fault> {
        let (kind, length) = poll_fn(|cx| self.poll_next(reader, quic, cx)).await?;
        match kind {
            SETTINGS => settings(reader, length).await?,
            GOAWAY => {
                let first = read_payload(reader, 1).await?[0];
                let width = varint_width(first);
                read_payload(reader, width - 1).await?;
                if width as u64 != length {
                    return Err(Fault::Invalid);
                }
            }
            _ => {}
        }
        Ok((kind, length))
    }
}

fn poll_some(
    reader: &mut Reader,
    cx: &mut Context<'_>,
    output: &mut [u8],
) -> Poll<Result<usize, Fault>> {
    let mut buffer = ReadBuf::new(output);
    ready!(Pin::new(reader).poll_read(cx, &mut buffer)).map_err(Fault::Stream)?;
    match buffer.filled().len() {
        0 => Poll::Ready(Err(Fault::End)),
        count => Poll::Ready(Ok(count)),
    }
}

async fn read_payload(reader: &mut Reader, length: usize) -> Result<Vec<u8>, Fault> {
    let mut payload = vec![0; length];
    match reader.read_exact(&mut payload).await {
        Ok(_) => Ok(payload),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(Fault::End),
        Err(error) => Err(Fault::Stream(error)),
    }
}

async fn settings(reader: &mut Reader, length: u64) -> Result<(), Fault> {
    if length > 8 * 1024 {
        return Err(Fault::Invalid);
    }
    check_settings(&read_payload(reader, length as usize).await?)
}

fn check_settings(mut payload: &[u8]) -> Result<(), Fault> {
    let mut seen = std::collections::HashSet::new();
    while !payload.is_empty() {
        let id = take_varint(&mut payload).ok_or(Fault::End)?;
        let value = take_varint(&mut payload).ok_or(Fault::End)?;
        // 扩展 CONNECT 与数据报都是开关。
        if !seen.insert(id) || matches!(id, 0x8 | 0x33) && value > 1 {
            return Err(Fault::Invalid);
        }
    }
    Ok(())
}

fn take_varint(input: &mut &[u8]) -> Option<u64> {
    let (value, rest) = input.split_at_checked(varint_width(*input.first()?))?;
    *input = rest;
    Some(decode_varint(value))
}

enum Trailer {
    None,
    Reading { block: Vec<u8>, left: usize },
    Done,
}

/// 请求正文，丢弃时取消余下的部分。
pub(crate) struct Body {
    quic: quinn::Connection,
    reader: Reader,
    frames: Frames,
    /// 当前 DATA 帧还没读出的长度。
    left: u64,
    /// 声明的长度中还没读出的部分。
    length: Option<u64>,
    trailer: Trailer,
    violated: Arc<AtomicBool>,
    /// 与已交付的数据同时遇到的错误，留给下一次读取。
    fault: Option<io::Error>,
}

impl Body {
    pub(crate) fn stop(&mut self, code: u32) {
        self.reader.stop(code);
    }

    /// 返回是否读到了数据，`false` 表示正文结束。
    fn poll_chunk(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<bool>> {
        loop {
            if self.violated.load(Ordering::Relaxed) {
                return Poll::Ready(Err(too_much_data()));
            }
            if self.length == Some(0) && self.left > 0 {
                self.reader.stop(MESSAGE_ERROR);
                self.violated.store(true, Ordering::Relaxed);
                continue;
            }
            if let Trailer::Reading { block, left } = &mut self.trailer {
                if *left > 0 {
                    let mut chunk = [0; 1024];
                    let size = (*left).min(chunk.len());
                    let count = match ready!(poll_some(&mut self.reader, cx, &mut chunk[..size])) {
                        Ok(count) => count,
                        Err(fault) => return Poll::Ready(finished(fault)),
                    };
                    block.extend_from_slice(&chunk[..count]);
                    *left -= count;
                    continue;
                }
                let valid = headers::trailers(block).is_ok();
                self.trailer = Trailer::Done;
                if !valid {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
            }
            if self.left == 0 {
                let next = ready!(self.frames.poll_next(&mut self.reader, &self.quic, cx));
                let open = matches!(self.trailer, Trailer::None);
                match next {
                    Ok((DATA, length)) if open => self.left = length,
                    Ok((HEADERS, length)) if open && length <= headers::LIMIT as u64 => {
                        self.trailer = Trailer::Reading {
                            block: Vec::new(),
                            left: length as usize,
                        };
                    }
                    Ok((DATA | HEADERS, _)) => {
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    Ok(_) => {
                        close(&self.quic, FRAME_UNEXPECTED, "");
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    Err(fault) => return Poll::Ready(finished(fault)),
                }
                continue;
            }
            let limit = self
                .length
                .map_or(self.left, |length| length.min(self.left));
            let before = buf.filled().len();
            let mut part = (&mut self.reader).take(limit);
            ready!(Pin::new(&mut part).poll_read(cx, buf))?;
            let count = buf.filled().len() - before;
            self.left -= count as u64;
            if let Some(length) = &mut self.length {
                *length -= count as u64;
            }
            return Poll::Ready(Ok(count > 0));
        }
    }
}

/// 正文停在帧中间也按正常结束处理，与 quic-go 相同。
fn finished(fault: Fault) -> io::Result<bool> {
    match fault {
        Fault::End => Ok(false),
        Fault::Stream(error) => Err(error),
        Fault::Invalid => Err(io::ErrorKind::InvalidData.into()),
    }
}

impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.fault.take() {
            return Poll::Ready(Err(error));
        }
        let empty = buf.filled().len();
        // 读满缓冲，免得下游按 DATA 帧逐个写出。
        while buf.remaining() > 0 {
            match self.poll_chunk(cx, buf) {
                Poll::Ready(Ok(true)) => {}
                Poll::Ready(Ok(false)) => break,
                Poll::Ready(Err(error)) if buf.filled().len() == empty => {
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Err(error)) => {
                    self.fault = Some(error);
                    break;
                }
                Poll::Pending if buf.filled().len() == empty => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.reader.stop(REQUEST_CANCELLED);
    }
}

/// 一条未经 HTTP/3 分帧的双向流。`greeting` 给出的内容由 `greet` 发出，没有调用时与首段数据同行。
pub(crate) struct Raw {
    send: SendStream,
    reader: Reader,
    greeting: Option<fn() -> Vec<u8>>,
    head: Bytes,
}

impl Raw {
    pub(crate) fn new(send: SendStream, reader: Reader, greeting: fn() -> Vec<u8>) -> Self {
        Self {
            send,
            reader,
            greeting: Some(greeting),
            head: Bytes::new(),
        }
    }

    /// 不等首段数据，立即发出开头的内容。
    pub(crate) async fn greet(&mut self) -> io::Result<()> {
        if let Some(greeting) = self.greeting.take() {
            self.head = greeting().into();
        }
        poll_fn(|cx| poll_head(&mut self.send, &mut self.head, cx)).await
    }
}

impl AsyncRead for Raw {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Raw {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(greeting) = self.greeting.take() {
            self.head = greeting().into();
        }
        let Self { send, head, .. } = &mut *self;
        ready!(poll_head(send, head, cx))?;
        AsyncWrite::poll_write(Pin::new(send), cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.finish();
        buffer::close_whole();
        Poll::Ready(Ok(()))
    }
}

fn poll_head(
    send: &mut SendStream,
    head: &mut Bytes,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while !head.is_empty() {
        let count = ready!(AsyncWrite::poll_write(Pin::new(&mut *send), cx, head))?;
        head.advance(count);
    }
    *head = Bytes::new();
    Poll::Ready(Ok(()))
}

/// 保存被流控截断的首部和当前 DATA 帧的剩余长度。正文直接从调用者的缓冲区写出。
#[derive(Default)]
pub(crate) struct DataWriter {
    header: [u8; 9],
    position: usize,
    left: usize,
}

impl DataWriter {
    pub(crate) fn poll_write(
        &mut self,
        send: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.left == 0 {
            let (bytes, start) = varint(data.len() as u64);
            self.header[start] = DATA as u8;
            self.header[start + 1..].copy_from_slice(&bytes[start..]);
            self.position = start;
            self.left = data.len();
        }
        while self.position < self.header.len() {
            let remaining = &self.header[self.position..];
            let count = ready!(Pin::new(&mut *send).poll_write(cx, remaining))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.position += count;
        }
        let size = data.len().min(self.left);
        let count = ready!(Pin::new(send).poll_write(cx, &data[..size]))?;
        self.left -= count;
        Poll::Ready(Ok(count))
    }
}

/// 以请求正文和应答正文承载的双向流，每次写出一个 DATA 帧。
pub(crate) struct Tunnel {
    body: Body,
    reply: Reply,
    writer: DataWriter,
}

impl Tunnel {
    pub(crate) fn new(exchange: Exchange) -> Self {
        Self {
            body: exchange.body,
            reply: exchange.reply,
            writer: DataWriter::default(),
        }
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.body).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let tunnel = self.get_mut();
        tunnel.reply.check()?;
        tunnel.writer.poll_write(&mut tunnel.reply.send, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.body.stop(REQUEST_CANCELLED);
        self.reply.finish();
        buffer::close_whole();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_headers_and_settings_parse_like_quic_go() {
        let mut frames = Frames::default();
        assert_eq!(frames.parse(), Err(2));
        frames.head[..3].copy_from_slice(&[0x40, 0x21, 0x02]);
        frames.have = 1;
        assert_eq!(frames.parse(), Err(3));
        frames.have = 3;
        assert_eq!(frames.parse(), Ok((0x21, 2)));
        assert_eq!(frame(DATA, 70, &[]), [0, 0x40, 70]);
        assert_eq!(frame(DATA, 1 << 20, &[]), [0, 0x80, 0x10, 0, 0]);
        for (payload, valid) in [
            (&[][..], true),
            (&[6, 1], true),
            (&[6], false),
            (&[6, 1, 6, 1], false),
            (&[0x33, 2], false),
            (&[2, 1], true),
        ] {
            assert_eq!(check_settings(payload).is_ok(), valid, "{payload:?}");
        }
    }

    #[tokio::test]
    async fn raw_streams_can_greet_before_any_data() {
        use quinn::{ClientConfig, Endpoint, ServerConfig};
        use tokio::io::AsyncWriteExt;
        use tokio_rustls::rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};

        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = pair.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let config = ServerConfig::with_single_cert(vec![certificate.clone()], key.into()).unwrap();
        let address = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(config, address).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut client = Endpoint::client(address).unwrap();
        let config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        client.set_default_client_config(config);

        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (near, far) = tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let (near, far) = (near.unwrap(), far.unwrap());
        let (mut request, mut reply) = near.open_bi().await.unwrap();
        request.write_all(b"request").await.unwrap();
        let (send, receive) = far.accept_bi().await.unwrap();
        let mut stream = Raw::new(send, Reader::new(receive), || b"accepted".to_vec());

        let mut buffer = [0; 8];
        stream.greet().await.unwrap();
        // 对端在应答到达前不会发送数据，此时必须已经能读到。
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reply.read_exact(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer, b"accepted");
        stream.greet().await.unwrap();
        stream.write_all(b"payload.").await.unwrap();
        reply.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"payload.");
    }
}
