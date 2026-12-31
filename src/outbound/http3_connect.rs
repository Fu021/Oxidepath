//! HTTP/3 plain CONNECT with static-table QPACK for TrustTunnel and MASQUE.
//! The h3 client normally sends :scheme and :path, which a plain CONNECT
//! request must omit.
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf,
        WriteHalf, duplex,
    },
    task::JoinHandle,
};
use tokio_util::task::AbortOnDropHandle;

use crate::tunnel::buffer;

const STREAM_CONTROL: u8 = 0x00;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const STATIC_METHOD_CONNECT: u64 = 15;
const STATIC_AUTHORITY: u64 = 0;
const MAX_HEADERS: u64 = 64 * 1024;
const BRIDGE_BUFFER: usize = 64 * 1024;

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

async fn upload(mut send: quinn::SendStream, mut input: ReadHalf<DuplexStream>) -> io::Result<()> {
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let length = input.read(&mut buffer).await?;
        if length == 0 {
            break;
        }
        let mut header = Vec::with_capacity(16);
        encode_varint(&mut header, FRAME_DATA);
        encode_varint(&mut header, length as u64);
        send.write_all(&header).await.map_err(io::Error::other)?;
        send.write_all(&buffer[..length])
            .await
            .map_err(io::Error::other)?;
    }
    send.finish().map_err(io::Error::other)
}

async fn download(
    mut receive: quinn::RecvStream,
    mut output: WriteHalf<DuplexStream>,
    mut established: bool,
) -> io::Result<()> {
    while let Some(kind) = read_varint(&mut receive).await? {
        let length = read_varint(&mut receive)
            .await?
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        match kind {
            FRAME_HEADERS if !established => {
                if length > MAX_HEADERS {
                    return Err(invalid("oversized HTTP/3 response headers"));
                }
                let mut block = vec![0; length as usize];
                receive
                    .read_exact(&mut block)
                    .await
                    .map_err(io::Error::other)?;
                let code = decode_status(&block).unwrap_or_default();
                if code != 200 {
                    return Err(io::Error::other(format!("HTTP/3 CONNECT returned {code}")));
                }
                established = true;
            }
            FRAME_DATA if established => {
                let mut remaining = length;
                let mut buffer = vec![0; 16 * 1024];
                while remaining > 0 {
                    let size = remaining.min(buffer.len() as u64) as usize;
                    receive
                        .read_exact(&mut buffer[..size])
                        .await
                        .map_err(io::Error::other)?;
                    output.write_all(&buffer[..size]).await?;
                    remaining -= size as u64;
                }
            }
            _ => {
                let mut remaining = length;
                let mut buffer = [0; 1024];
                while remaining > 0 {
                    let size = remaining.min(buffer.len() as u64) as usize;
                    receive
                        .read_exact(&mut buffer[..size])
                        .await
                        .map_err(io::Error::other)?;
                    remaining -= size as u64;
                }
            }
        }
    }
    if !established {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    output.shutdown().await
}

pub(super) struct Tunnel {
    inner: DuplexStream,
    /// 上传任务先发出全部数据并结束请求，之后才能丢弃隧道。
    upload: Option<AbortOnDropHandle<io::Result<()>>>,
    download: Option<AbortOnDropHandle<io::Result<()>>>,
    _session: Option<Arc<dyn Send + Sync>>,
}

impl Tunnel {
    pub(super) fn new(
        send: quinn::SendStream,
        receive: quinn::RecvStream,
        established: bool,
        session: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        let (inner, bridge) = duplex(BRIDGE_BUFFER);
        let (input, output) = tokio::io::split(bridge);
        let upload = tokio::spawn(upload(send, input));
        let download = tokio::spawn(download(receive, output, established));
        Self {
            inner,
            upload: Some(AbortOnDropHandle::new(upload)),
            download: Some(AbortOnDropHandle::new(download)),
            _session: session,
        }
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self {
            inner,
            upload,
            download,
            ..
        } = &mut *self;
        for task in [upload, download] {
            if let Some(handle) = task
                && let Poll::Ready(result) = Pin::new(handle).poll(cx)
            {
                *task = None;
                result.map_err(io::Error::other)??;
            }
        }
        Pin::new(inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        if let Some(upload) = &mut self.upload {
            let result = ready!(Pin::new(upload).poll(cx));
            self.upload = None;
            result.map_err(io::Error::other)??;
        }
        buffer::close_whole();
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

pub(super) fn encode_varint(output: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x3f => output.push(value as u8),
        0x40..=0x3fff => output.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => {
            output.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
        }
        _ => output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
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
