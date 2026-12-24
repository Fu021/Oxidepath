//! WebSocket 帧层，行为对照 mihomo 使用的 gobwas/ws。
//!
//! 收到的内容不等整帧到齐就交付，只检查读取所必需的部分。读入时直接使用调用方的缓冲并原地去掉帧首部，
//! 写出时的缓冲写完即归还，空闲连接不占用收发缓冲。

use std::{
    io, mem,
    pin::Pin,
    task::{Context, Poll, Waker, ready},
};

use axum::body::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};

use super::buffer;

const MAX_WRITE: usize = 64 * 1024;
/// 转发缓冲为帧首部留出的最大长度。
const HEADROOM: usize = 14;
/// 调用方的缓冲小于这个长度时先读入临时缓冲，避免逐字节读取底层连接。
const SMALL_READ: usize = 1024;
const MAX_CONTROL: usize = 125;
/// 关闭帧的原因只用来检查编码，超出这个长度的帧视为错误。
const MAX_CLOSE: u64 = 64 * 1024;

const CONTINUATION: u8 = 0;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

const FIN: u8 = 0x80;
const MASKED: u8 = 0x80;
const NORMAL_CLOSURE: [u8; 2] = 1000u16.to_be_bytes();

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Client,
    Server,
}

/// 当前帧内容的去向。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Content {
    Data,
    Discarded,
    Control(u8),
}

#[derive(Clone, Copy)]
struct Frame {
    content: Content,
    remaining: u64,
    mask: Option<[u8; 4]>,
}

struct Decoder {
    role: Role,
    /// 按 RFC 6455 检查首部。mihomo 只有 Sudoku 的 WebSocket 隧道如此。
    strict: bool,
    /// 收到过 FIN 为 0 的帧，消息尚未结束。
    fragmented: bool,
    /// 当前消息以延续帧或操作码 4 开头，整条丢弃。
    discarding: bool,
    header: [u8; HEADROOM],
    header_len: u8,
    frame: Option<Frame>,
    /// 控制帧的内容。
    control: Vec<u8>,
}

/// 收到控制帧后要做的事。
enum Event {
    None,
    Reply(u8, Vec<u8>),
    /// 回应后结束连接。`false` 表示按 gobwas 的写法，客户端的回应打乱内容却不标记掩码。
    Close(Vec<u8>, bool),
}

impl Decoder {
    fn header_size(&self) -> usize {
        let [_, second, ..] = self.header;
        if self.header_len < 2 {
            return 2;
        }
        2 + match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        } + if second & MASKED == 0 { 0 } else { 4 }
    }

    fn begin(&mut self) -> io::Result<()> {
        let size = usize::from(mem::take(&mut self.header_len));
        let [first, second, ..] = self.header;
        let masked = second & MASKED != 0;
        let extended = &self.header[2..size - if masked { 4 } else { 0 }];
        let remaining = match extended {
            [] => u64::from(second & 0x7f),
            bytes => bytes
                .iter()
                .fold(0, |length, &byte| length << 8 | u64::from(byte)),
        };
        if remaining >> 63 != 0 {
            return Err(invalid("the most significant bit must be 0"));
        }
        let mask = masked.then(|| *self.header[..size].last_chunk::<4>().unwrap());
        let (fin, opcode) = (first & FIN != 0, first & 0x0f);
        let is_control = opcode & 8 != 0;
        if self.strict {
            self.check(first, masked, remaining)?;
        }
        let content = if is_control {
            // 分片之间的控制帧不影响消息的状态。
            if !self.fragmented {
                self.fragmented = !fin;
                self.discarding = false;
            } else if self.strict {
                self.frame = Some(Frame {
                    content: Content::Discarded,
                    remaining,
                    mask,
                });
                return Ok(());
            }
            match opcode {
                PING if remaining > MAX_CONTROL as u64 => {
                    return Err(invalid("control frame payload overflow"));
                }
                CLOSE if remaining > MAX_CLOSE => {
                    return Err(invalid("oversized close frame"));
                }
                CLOSE | PING => Content::Control(opcode),
                PONG => Content::Discarded,
                _ => return Err(invalid("not a control frame")),
            }
        } else {
            if !self.fragmented {
                self.discarding = opcode & 3 == 0;
            }
            self.fragmented = !fin;
            if self.discarding {
                Content::Discarded
            } else {
                Content::Data
            }
        };
        self.frame = Some(Frame {
            content,
            remaining,
            mask,
        });
        Ok(())
    }

    /// `ws.CheckHeader`。
    fn check(&self, first: u8, masked: bool, length: u64) -> io::Result<()> {
        let opcode = first & 0x0f;
        let message = if matches!(opcode, 3..=7 | 11..=15) {
            "use of reserved op code"
        } else if opcode & 8 != 0 && length > MAX_CONTROL as u64 {
            "control frame payload limit exceeded"
        } else if opcode & 8 != 0 && first & FIN == 0 {
            "control frame is not final"
        } else if first & 0x70 != 0 {
            "non-zero rsv bits with no extension negotiated"
        } else if self.role == Role::Server && !masked {
            "frames from client to server must be masked"
        } else if self.role == Role::Client && masked {
            "frames from server to client must be not masked"
        } else if self.fragmented && opcode & 8 == 0 && opcode != CONTINUATION {
            "unexpected non-continuation data frame"
        } else if !self.fragmented && opcode == CONTINUATION {
            "unexpected continuation data frame"
        } else {
            return Ok(());
        };
        Err(invalid(message))
    }

    /// 处理 `chunk`，把其中的数据移到开头。返回数据的长度和已处理的长度，后者只在有事件时小于全长。
    fn decode(&mut self, chunk: &mut [u8]) -> (usize, usize, io::Result<Event>) {
        let (mut data, mut at) = (0, 0);
        loop {
            let Some(frame) = &mut self.frame else {
                let size = self.header_size();
                let len = usize::from(self.header_len);
                let count = (size - len).min(chunk.len() - at);
                self.header[len..len + count].copy_from_slice(&chunk[at..at + count]);
                self.header_len += count as u8;
                at += count;
                if usize::from(self.header_len) < size {
                    return (data, at, Ok(Event::None));
                }
                // 读满两字节后才知道首部的全长。
                if usize::from(self.header_len) == self.header_size()
                    && let Err(error) = self.begin()
                {
                    return (data, at, Err(error));
                }
                continue;
            };
            let count = usize::try_from(frame.remaining)
                .unwrap_or(usize::MAX)
                .min(chunk.len() - at);
            if let Some(key) = &mut frame.mask
                && frame.content != Content::Discarded
            {
                mask(&mut chunk[at..at + count], key);
            }
            match frame.content {
                Content::Data => {
                    if data != at {
                        chunk.copy_within(at..at + count, data);
                    }
                    data += count;
                }
                Content::Discarded => {}
                Content::Control(_) => self.control.extend_from_slice(&chunk[at..at + count]),
            }
            at += count;
            frame.remaining -= count as u64;
            if frame.remaining > 0 {
                return (data, at, Ok(Event::None));
            }
            let content = frame.content;
            self.frame = None;
            if let Content::Control(opcode) = content {
                let payload = mem::take(&mut self.control);
                let event = if opcode == PING {
                    Event::Reply(PONG, payload)
                } else {
                    answer_close(payload)
                };
                return (data, at, Ok(event));
            }
        }
    }

    fn at_boundary(&self) -> bool {
        self.header_len == 0 && self.frame.is_none() && !self.fragmented
    }
}

/// `wsutil.ControlHandler.HandleClose`：只回应状态码，状态码无效时回应 1002 和原因。
fn answer_close(mut payload: Vec<u8>) -> Event {
    if payload.is_empty() {
        return Event::Close(payload, true);
    }
    let code = payload
        .first_chunk()
        .map_or(0, |code| u16::from_be_bytes(*code));
    let reason = match code {
        0..=999 => "status code is not in use",
        1005 | 1006 | 1015 => "status code is only application level",
        1004 => "status code has no meaning yet",
        1012..=2999 => "status code is not defined in spec",
        _ if std::str::from_utf8(&payload[2..]).is_err() => "invalid utf8 sequence in close reason",
        _ => {
            payload.truncate(2);
            return Event::Close(payload, true);
        }
    };
    let mut answer = 1002u16.to_be_bytes().to_vec();
    answer.extend_from_slice(reason.as_bytes());
    Event::Close(answer, false)
}

/// 用 `key` 处理 `data`，并把 `key` 转到下一字节的位置。
fn mask(data: &mut [u8], key: &mut [u8; 4]) {
    let word = u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    let (words, rest) = data.as_chunks_mut::<8>();
    for chunk in words {
        *chunk = (u64::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (byte, key) in rest.iter_mut().zip(key.iter().cycle()) {
        *byte ^= key;
    }
    key.rotate_left(rest.len() % 4);
}

fn random_key() -> io::Result<[u8; 4]> {
    let mut key = [0; 4];
    aws_lc_rs::rand::fill(&mut key).map_err(io::Error::other)?;
    Ok(key)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// 待写出的帧。
#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    written: usize,
    /// 写到这个位置之前，后面的内容不与它一次写出。
    split: usize,
}

impl Output {
    fn push(
        &mut self,
        role: Role,
        opcode: u8,
        payload: &[u8],
        split: bool,
        marked: bool,
    ) -> io::Result<()> {
        if self.bytes.capacity() == 0 {
            self.bytes = buffer::take(payload.len() + HEADROOM);
        }
        let masked = role == Role::Client && marked;
        let flag = if masked { MASKED } else { 0 };
        self.bytes.push(FIN | opcode);
        match payload.len() {
            length @ 0..=125 => self.bytes.push(flag | length as u8),
            length @ 126..=0xffff => {
                self.bytes.push(flag | 126);
                self.bytes.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => {
                self.bytes.push(flag | 127);
                self.bytes.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        // gobwas 回应空的控制帧时掩码为零。
        let mut key = if role == Role::Server || payload.is_empty() {
            [0; 4]
        } else {
            random_key()?
        };
        if masked {
            self.bytes.extend_from_slice(&key);
        }
        let start = self.bytes.len();
        if split {
            self.split = start;
        }
        self.bytes.extend_from_slice(payload);
        if role == Role::Client {
            mask(&mut self.bytes[start..], &mut key);
        }
        Ok(())
    }

    fn poll_drain(
        &mut self,
        context: &mut Context<'_>,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<io::Result<()>> {
        while self.written < self.bytes.len() {
            let end = if self.written < self.split {
                self.split
            } else {
                self.bytes.len()
            };
            let count =
                ready!(Pin::new(&mut *stream).poll_write(context, &self.bytes[self.written..end]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        buffer::put(&mut self.bytes);
        (self.written, self.split) = (0, 0);
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct Websocket<Stream> {
    stream: Stream,
    decoder: Decoder,
    /// 已从连接读出、尚未处理的字节。
    unread: Bytes,
    output: Output,
    /// 控制帧的回应写完后才继续读取。
    answering: bool,
    split: bool,
    /// 读取方向遇到的错误，先交付它之前的数据。
    failure: Option<io::Error>,
    /// 写方向已结束，不再写关闭帧。
    finished: bool,
    farewell: fn(&mut Self),
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> Websocket<Stream> {
    pub fn new(stream: Stream, role: Role) -> Self {
        Self::with_prefix(stream, role, Bytes::new())
    }

    /// 接管握手时使用的读缓冲，其中剩余的字节属于随后的帧。
    pub fn from_buffered(stream: BufReader<Stream>, role: Role) -> Self {
        let unread = Bytes::copy_from_slice(stream.buffer());
        Self::with_prefix(stream.into_inner(), role, unread)
    }

    pub fn with_prefix(stream: Stream, role: Role, prefix: Bytes) -> Self {
        Self {
            stream,
            decoder: Decoder {
                role,
                strict: false,
                fragmented: false,
                discarding: false,
                header: [0; HEADROOM],
                header_len: 0,
                frame: None,
                control: Vec::new(),
            },
            unread: prefix,
            output: Output::default(),
            answering: false,
            split: false,
            failure: None,
            finished: false,
            farewell: Self::say_farewell,
        }
    }

    /// 按 RFC 6455 检查收到的帧首部。
    pub fn strict(mut self) -> Self {
        self.decoder.strict = true;
        self
    }

    /// 下一帧的首部与内容分两次写出。
    ///
    /// mihomo 的客户端写协议请求头和预读数据时先写帧首部再写内容，转发数据时才合成一次。
    /// 经 TLS 传输时，这决定了记录的条数和长度。
    pub fn split_next_frame(&mut self) {
        self.split = true;
    }

    fn poll_drain(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.output.poll_drain(context, &mut self.stream)
    }

    /// mihomo 关闭连接前写一个 1000 关闭帧，写方向已经结束时则写不出去。
    /// 这里只在能立即写出时照做。
    fn say_farewell(&mut self) {
        if self.finished || !self.output.bytes.is_empty() {
            return;
        }
        let context = &mut Context::from_waker(Waker::noop());
        let role = self.decoder.role;
        let written = self.output.push(role, CLOSE, &NORMAL_CLOSURE, true, true);
        if written.is_ok()
            && matches!(self.poll_drain(context), Poll::Ready(Ok(())))
            && matches!(
                Pin::new(&mut self.stream).poll_flush(context),
                Poll::Ready(Ok(()))
            )
        {
            let _ = Pin::new(&mut self.stream).poll_shutdown(context);
        }
    }

    /// 处理 `chunk` 并返回其中数据的长度，未处理的部分留待下次。
    fn receive(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        let (data, used, event) = self.decoder.decode(chunk);
        let role = self.decoder.role;
        match event {
            Ok(Event::None) => {}
            Ok(Event::Reply(opcode, payload)) => {
                self.output.push(role, opcode, &payload, false, true)?;
                self.answering = true;
                self.unread = Bytes::copy_from_slice(&chunk[used..]);
            }
            Ok(Event::Close(payload, marked)) => {
                self.output.push(role, CLOSE, &payload, false, marked)?;
                self.answering = true;
                self.failure = Some(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "WebSocket closed by peer",
                ));
            }
            Err(error) => self.failure = Some(error),
        }
        Ok(data)
    }
}

impl<Stream> Drop for Websocket<Stream> {
    fn drop(&mut self) {
        (self.farewell)(self);
        buffer::put(&mut self.output.bytes);
    }
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> AsyncRead for Websocket<Stream> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.answering {
                ready!(this.poll_drain(context))?;
                ready!(Pin::new(&mut this.stream).poll_flush(context))?;
                this.answering = false;
            }
            if let Some(error) = this.failure.take() {
                return Poll::Ready(Err(error));
            }
            let start = output.filled().len();
            if this.unread.is_empty() {
                let count = if output.remaining() < SMALL_READ {
                    let mut chunk = [mem::MaybeUninit::uninit(); SMALL_READ];
                    let mut chunk = ReadBuf::uninit(&mut chunk);
                    ready!(Pin::new(&mut this.stream).poll_read(context, &mut chunk))?;
                    this.unread = Bytes::copy_from_slice(chunk.filled());
                    chunk.filled().len()
                } else {
                    ready!(Pin::new(&mut this.stream).poll_read(context, output))?;
                    output.filled().len() - start
                };
                if count == 0 {
                    // 只有在帧之间结束才是正常的半关闭。
                    return Poll::Ready(if this.decoder.at_boundary() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
            }
            if !this.unread.is_empty() {
                let count = this.unread.len().min(output.remaining());
                output.put_slice(&this.unread.split_to(count));
                if this.unread.is_empty() {
                    this.unread = Bytes::new();
                }
            }
            let rest = mem::take(&mut this.unread);
            let data = this.receive(&mut output.filled_mut()[start..])?;
            if !rest.is_empty() {
                this.unread = if this.unread.is_empty() {
                    rest
                } else {
                    [&this.unread[..], &rest].concat().into()
                };
            }
            output.set_filled(start + data);
            if data > 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<Stream: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Websocket<Stream> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let count = input.len().min(MAX_WRITE);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        buffer::reserve(HEADROOM);
        ready!(this.poll_drain(context))?;
        let split = mem::take(&mut this.split);
        let role = this.decoder.role;
        this.output
            .push(role, BINARY, &input[..count], split, true)?;
        // 帧已收下，没写完的部分在下次写入或刷新时继续。
        if let Poll::Ready(result) = this.poll_drain(context) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(context))?;
        Pin::new(&mut this.stream).poll_flush(context)
    }

    /// 与 mihomo 相同，单独结束写方向时不发关闭帧，只结束底层连接的写方向。
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(context))?;
        this.finished = true;
        Pin::new(&mut this.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// 经窄管道分段收发，读缓冲取不同长度。
    #[tokio::test]
    async fn frames_survive_any_segmentation() {
        let payload = (0..200_000)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        for (pipe, read) in [(1, 7), (13, 1), (1000, 1023), (70_000, 32 * 1024)] {
            let sent = &payload[..if pipe < 100 { 3000 } else { payload.len() }];
            let (client, server) = duplex(pipe);
            let mut client = Websocket::new(client, Role::Client);
            let mut server = Websocket::new(server, Role::Server).strict();
            let ((), received) = tokio::join!(
                async {
                    for (index, chunk) in sent.chunks(700).enumerate() {
                        if index % 3 == 0 {
                            client.split_next_frame();
                        }
                        client.write_all(chunk).await.unwrap();
                    }
                    client.shutdown().await.unwrap();
                },
                async {
                    let (mut received, mut chunk) = (Vec::new(), vec![0; read]);
                    loop {
                        match server.read(&mut chunk).await.unwrap() {
                            0 => return received,
                            count => received.extend_from_slice(&chunk[..count]),
                        }
                    }
                },
            );
            assert!(received == sent, "pipe {pipe}, read {read}");
        }
    }

    #[tokio::test]
    async fn answers_control_frames_between_data() {
        for read in [1, 4096] {
            let (mut peer, socket) = duplex(4096);
            let mut socket = Websocket::new(socket, Role::Server);
            // 数据、Ping、残缺帧的开头。
            peer.write_all(b"\x82\x02ab\x89\x02hi\x82\x7e\x01\0cd")
                .await
                .unwrap();
            let (mut received, mut chunk) = (Vec::new(), vec![0; read]);
            while received.len() < 4 {
                let count = socket.read(&mut chunk).await.unwrap();
                received.extend_from_slice(&chunk[..count]);
            }
            assert_eq!(received, b"abcd");
            drop(socket);
            let mut answer = Vec::new();
            peer.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"\x8a\x02hi\x88\x02\x03\xe8");
        }
    }

    #[tokio::test]
    async fn holds_no_buffers_while_idle() {
        let (client, server) = duplex(100_000);
        let mut client = Websocket::new(client, Role::Client);
        let mut server = Websocket::new(server, Role::Server);
        client.write_all(&[1; 50_000]).await.unwrap();
        server.read_exact(&mut [0; 50_000]).await.unwrap();
        assert_eq!(client.output.bytes.capacity(), 0);
        assert!(server.unread.is_empty());
        assert_eq!(server.decoder.control.capacity(), 0);
    }
}
