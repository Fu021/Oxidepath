//! HTTP/3 plain CONNECT with static-table QPACK for Naive, TrustTunnel and MASQUE.
//! The h3 client normally sends :scheme and :path, which a plain CONNECT
//! request must omit.
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    task::JoinHandle,
};

pub(super) use crate::tunnel::http3::put_varint as encode_varint;
use crate::tunnel::{
    buffer,
    http3::{DataWriter, Frames},
};

const STREAM_CONTROL: u8 = 0x00;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const STATIC_METHOD_CONNECT: u64 = 15;
const STATIC_AUTHORITY: u64 = 0;
const MAX_HEADERS: u64 = 64 * 1024;
const MAX_DATA: usize = 16 * 1024;

/// Opens the client control stream and drains the server's unidirectional streams.
pub(super) async fn start(
    connection: &quinn::Connection,
) -> io::Result<(quinn::SendStream, JoinHandle<()>)> {
    let mut control = connection.open_uni().await.map_err(io::Error::other)?;
    control
        .write_all(&[STREAM_CONTROL, FRAME_SETTINGS, 0])
        .await
        .map_err(io::Error::other)?;
    let incoming = connection.clone();
    let driver = tokio::spawn(async move {
        while let Ok(mut stream) = incoming.accept_uni().await {
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                while let Ok(Some(_)) = stream.read(&mut buffer).await {}
            });
        }
    });
    Ok((control, driver))
}

pub(super) async fn connect(
    connection: &quinn::Connection,
    authority: &str,
    headers: &[(&str, &[u8])],
) -> io::Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
    let mut block = vec![0, 0];
    encode_integer(&mut block, 6, 0xc0, STATIC_METHOD_CONNECT);
    encode_integer(&mut block, 4, 0x50, STATIC_AUTHORITY);
    encode_string(&mut block, 7, 0, authority.as_bytes());
    for (name, value) in headers {
        encode_integer(&mut block, 3, 0x20, name.len() as u64);
        block.extend_from_slice(name.as_bytes());
        encode_string(&mut block, 7, 0, value);
    }
    write_frame(&mut send, FRAME_HEADERS, &block, &[]).await?;
    Ok((send, receive))
}

pub(super) async fn connect_ip(
    connection: &quinn::Connection,
    uri: &url::Url,
) -> io::Result<(quinn::SendStream, quinn::RecvStream)> {
    let host = uri
        .host()
        .ok_or_else(|| invalid("CONNECT-IP URI has no host"))?;
    let authority = match uri.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let mut path = uri.path().to_owned();
    if let Some(query) = uri.query() {
        path.push('?');
        path.push_str(query);
    }
    let (mut send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
    let mut block = vec![0, 0];
    encode_integer(&mut block, 6, 0xc0, STATIC_METHOD_CONNECT);
    encode_integer(&mut block, 4, 0x50, STATIC_AUTHORITY);
    encode_string(&mut block, 7, 0, authority.as_bytes());
    encode_integer(&mut block, 4, 0x50, 22); // :scheme
    encode_string(&mut block, 7, 0, uri.scheme().as_bytes());
    encode_integer(&mut block, 4, 0x50, 1); // :path
    encode_string(&mut block, 7, 0, path.as_bytes());
    for (name, value) in [(":protocol", "cf-connect-ip"), ("capsule-protocol", "?1")] {
        encode_integer(&mut block, 3, 0x20, name.len() as u64);
        block.extend_from_slice(name.as_bytes());
        encode_string(&mut block, 7, 0, value.as_bytes());
    }
    write_frame(&mut send, FRAME_HEADERS, &block, &[]).await?;
    Ok((send, receive))
}

pub(super) async fn write_frame(
    stream: &mut quinn::SendStream,
    kind: u64,
    body: &[u8],
    prefix: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(prefix.len() + body.len() + 16);
    frame.extend_from_slice(prefix);
    encode_varint(&mut frame, kind);
    encode_varint(&mut frame, body.len() as u64);
    frame.extend_from_slice(body);
    stream.write_all(&frame).await.map_err(io::Error::other)
}

/// Sends a bodiless request and returns the response status, as mihomo's health check does.
pub(super) async fn status(
    connection: &quinn::Connection,
    authority: &str,
    headers: &[(&str, &[u8])],
) -> io::Result<u16> {
    let (mut send, mut receive) = connect(connection, authority, headers).await?;
    send.finish().map_err(io::Error::other)?;
    let status = read_response(&mut receive).await?;
    let _ = receive.stop(0u32.into());
    Ok(status)
}

pub(super) async fn read_response(receive: &mut quinn::RecvStream) -> io::Result<u16> {
    let block = read_response_block(receive).await?;
    decode_status(&block).ok_or_else(|| invalid("missing HTTP/3 status"))
}

pub(super) async fn read_response_block(receive: &mut quinn::RecvStream) -> io::Result<Vec<u8>> {
    while let Some(kind) = read_varint(receive).await? {
        let length = read_varint(receive)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        if length > MAX_HEADERS {
            return Err(invalid("oversized HTTP/3 frame"));
        }
        let mut block = vec![0; length as usize];
        receive
            .read_exact(&mut block)
            .await
            .map_err(io::Error::other)?;
        if kind == FRAME_HEADERS {
            return Ok(block);
        }
    }
    Err(io::ErrorKind::UnexpectedEof.into())
}

/// CONNECT 的响应可能晚于请求正文。TrustTunnel 允许先写入，此时首次读取
/// 再解析状态码。已经完成认证的 Naive 和 MASQUE 可直接从 DATA 帧开始读。
struct ResponseBody<R> {
    reader: R,
    frames: Frames,
    kind: u64,
    left: u64,
    established: bool,
    headers: Vec<u8>,
}

impl<R> ResponseBody<R> {
    fn new(reader: R, established: bool) -> Self {
        Self {
            reader,
            frames: Frames::default(),
            kind: FRAME_DATA,
            left: 0,
            established,
            headers: Vec::new(),
        }
    }

    fn check_response(&mut self) -> io::Result<()> {
        let code = decode_status(&self.headers).unwrap_or_default();
        if code != 200 {
            return Err(io::Error::other(format!("HTTP/3 CONNECT returned {code}")));
        }
        self.established = true;
        self.headers = Vec::new();
        Ok(())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ResponseBody<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let body = self.get_mut();
        while output.remaining() > 0 {
            if body.left == 0 {
                let header = ready!(body.frames.poll_header(&mut body.reader, cx))?;
                let Some((kind, length)) = header else {
                    if !body.established || body.frames.partial() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    break;
                };
                if !body.established && kind == FRAME_HEADERS && length > MAX_HEADERS {
                    return Poll::Ready(Err(invalid("oversized HTTP/3 response headers")));
                }
                body.kind = kind;
                body.left = length;
                if length == 0 {
                    if !body.established && kind == FRAME_HEADERS {
                        body.check_response()?;
                    }
                    continue;
                }
            }
            if body.kind == FRAME_DATA && body.established {
                let before = output.filled().len();
                let mut payload = (&mut body.reader).take(body.left);
                ready!(Pin::new(&mut payload).poll_read(cx, output))?;
                let count = output.filled().len() - before;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                body.left -= count as u64;
                break;
            }
            // 对扩展帧只做跳过，不按对端声明的长度分配内存。
            let mut scratch = [0; 1024];
            let size = body.left.min(scratch.len() as u64) as usize;
            let mut part = ReadBuf::new(&mut scratch[..size]);
            ready!(Pin::new(&mut body.reader).poll_read(cx, &mut part))?;
            if part.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            body.left -= part.filled().len() as u64;
            if !body.established && body.kind == FRAME_HEADERS {
                body.headers.extend_from_slice(part.filled());
                if body.left == 0 {
                    body.check_response()?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) struct Tunnel {
    receive: ResponseBody<quinn::RecvStream>,
    send: quinn::SendStream,
    writer: DataWriter,
    finished: bool,
    half_close: bool,
    _session: Option<Arc<dyn Send + Sync>>,
}

impl Tunnel {
    pub(super) fn new(
        send: quinn::SendStream,
        receive: quinn::RecvStream,
        established: bool,
        session: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        Self {
            receive: ResponseBody::new(receive, established),
            send,
            writer: DataWriter::default(),
            finished: false,
            half_close: false,
            _session: session,
        }
    }

    /// Naive 允许在请求结束后继续读取应答，其他 CONNECT 使用者关闭整条流。
    pub(super) fn with_half_close(mut self) -> Self {
        self.half_close = true;
        self
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.receive).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let length = buffer.len().min(MAX_DATA);
        this.writer
            .poll_write(&mut this.send, cx, &buffer[..length])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            self.send.finish().map_err(io::Error::other)?;
            self.finished = true;
        }
        if !self.half_close {
            buffer::close_whole();
        }
        Poll::Ready(Ok(()))
    }
}

fn decode_status(block: &[u8]) -> Option<u16> {
    let mut position = 0;
    decode_integer(block, &mut position, 8)?;
    decode_integer(block, &mut position, 7)?;
    while position < block.len() {
        let first = block[position];
        if first & 0x80 != 0 {
            let is_static = first & 0x40 != 0;
            let index = decode_integer(block, &mut position, 6)?;
            if is_static && let Some(status) = static_status(index) {
                return Some(status);
            }
        } else if first & 0x40 != 0 {
            let is_static = first & 0x10 != 0;
            let index = decode_integer(block, &mut position, 4)?;
            let value = decode_string(block, &mut position)?;
            if is_static && static_status(index).is_some() {
                return value?.parse().ok();
            }
        } else if first & 0x20 != 0 {
            let huffman = first & 0x08 != 0;
            let length = decode_integer(block, &mut position, 3)? as usize;
            let name = block.get(position..position + length)?;
            position += length;
            let value = decode_string(block, &mut position)?;
            if !huffman && name == b":status" {
                return value?.parse().ok();
            }
        } else {
            return None;
        }
    }
    None
}

fn static_status(index: u64) -> Option<u16> {
    Some(match index {
        24 => 103,
        25 => 200,
        26 => 304,
        27 => 404,
        28 => 503,
        63 => 100,
        64 => 204,
        65 => 206,
        66 => 302,
        67 => 400,
        68 => 403,
        69 => 421,
        70 => 425,
        71 => 500,
        _ => return None,
    })
}

/// Returns `Some(None)` for Huffman-coded values, which only appear for headers we ignore.
fn decode_string<'a>(block: &'a [u8], position: &mut usize) -> Option<Option<&'a str>> {
    let huffman = block.get(*position)? & 0x80 != 0;
    let length = decode_integer(block, position, 7)? as usize;
    let value = block.get(*position..*position + length)?;
    *position += length;
    Some(
        (!huffman)
            .then(|| std::str::from_utf8(value).ok())
            .flatten(),
    )
}

fn decode_integer(block: &[u8], position: &mut usize, prefix: u8) -> Option<u64> {
    let mask = ((1u16 << prefix) - 1) as u8;
    let mut value = u64::from(block.get(*position)? & mask);
    *position += 1;
    if value < u64::from(mask) {
        return Some(value);
    }
    let mut shift = 0;
    loop {
        let byte = *block.get(*position)?;
        *position += 1;
        value = value.checked_add(u64::from(byte & 0x7f).checked_shl(shift)?)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

fn encode_integer(output: &mut Vec<u8>, prefix: u8, flags: u8, value: u64) {
    let mask = ((1u16 << prefix) - 1) as u8;
    if value < u64::from(mask) {
        output.push(flags | value as u8);
        return;
    }
    output.push(flags | mask);
    let mut remaining = value - u64::from(mask);
    while remaining >= 0x80 {
        output.push((remaining as u8 & 0x7f) | 0x80);
        remaining >>= 7;
    }
    output.push(remaining as u8);
}

fn encode_string(output: &mut Vec<u8>, prefix: u8, flags: u8, value: &[u8]) {
    encode_integer(output, prefix, flags, value.len() as u64);
    output.extend_from_slice(value);
}

pub(super) async fn read_varint(receive: &mut quinn::RecvStream) -> io::Result<Option<u64>> {
    let mut first = [0];
    if receive.read(&mut first).await.map_err(io::Error::other)? != Some(1) {
        return Ok(None);
    }
    let length = 1usize << (first[0] >> 6);
    let mut bytes = [0; 8];
    bytes[8 - length] = first[0] & 0x3f;
    receive
        .read_exact(&mut bytes[9 - length..])
        .await
        .map_err(io::Error::other)?;
    Ok(Some(u64::from_be_bytes(bytes)))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn data_frames_survive_one_byte_writes_and_split_headers() {
        use std::future::poll_fn;
        use tokio::io::AsyncWriteExt;

        let (mut send, recv) = tokio::io::duplex(1);
        let upload = tokio::spawn(async move {
            // 尚未确认的 DATA、扩展帧、200 应答和空 DATA。
            send.write_all(&[0, 1, 0x42, 0x40, 0x50, 1, 7, 1, 3, 0, 0, 0xd9, 0, 0])
                .await
                .unwrap();
            let mut writer = DataWriter::default();
            for mut payload in [&[9; 128][..], b"end"] {
                while !payload.is_empty() {
                    let n = poll_fn(|cx| writer.poll_write(&mut send, cx, payload))
                        .await
                        .unwrap();
                    payload = &payload[n..];
                }
            }
        });
        let mut response = ResponseBody::new(recv, false);
        let mut data = Vec::new();
        response.read_to_end(&mut data).await.unwrap();
        upload.await.unwrap();
        assert_eq!(data, [&[9; 128][..], b"end"].concat());
    }

    #[tokio::test]
    async fn connect_rejects_incomplete_frames_and_bad_status() {
        for (established, wire, expected) in [
            (false, &[][..], io::ErrorKind::UnexpectedEof),
            (true, &[0], io::ErrorKind::UnexpectedEof),
            (true, &[0, 2, 1], io::ErrorKind::UnexpectedEof),
            (true, &[0x21, 1], io::ErrorKind::UnexpectedEof),
            (false, &[1, 0], io::ErrorKind::Other),
            (false, &[1, 3, 0, 0, 0xdb], io::ErrorKind::Other),
            (false, &[1, 0x80, 1, 0, 1], io::ErrorKind::InvalidData),
        ] {
            let mut body = ResponseBody::new(wire, established);
            let error = body.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert_eq!(error.kind(), expected, "{wire:?}");
        }
    }

    #[test]
    fn decodes_static_and_literal_status() {
        assert_eq!(decode_status(&[0, 0, 0xc0 | 25]), Some(200));
        let mut literal = vec![0, 0];
        encode_integer(&mut literal, 4, 0x50, 24);
        encode_string(&mut literal, 7, 0, b"407");
        assert_eq!(decode_status(&literal), Some(407));
    }

    #[test]
    fn round_trips_prefixed_integers() {
        for value in [0, 14, 15, 16, 127, 300, 70_000] {
            let mut encoded = Vec::new();
            encode_integer(&mut encoded, 4, 0x50, value);
            let mut position = 0;
            assert_eq!(decode_integer(&encoded, &mut position, 4), Some(value));
            assert_eq!(position, encoded.len());
        }
    }
}
