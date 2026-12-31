//! Naive CONNECT 帧。双向各自读写八帧，之后直接转发。解码在调用者提供的缓冲区内完成。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use hyper::body::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::BoxedProxyStream;

use rand::Rng;

pub(crate) fn padding_header() -> String {
    const SYMBOLS: &[u8] = b"!#$()+<>?@[]^`{}";
    let mut random = rand::rng();
    let mut bytes = vec![b'~'; random.random_range(30..=62)];
    for byte in &mut bytes[..16] {
        *byte = SYMBOLS[random.random_range(0..SYMBOLS.len())];
    }
    String::from_utf8(bytes).expect("ASCII padding")
}

const FRAMES: u8 = 8;

#[derive(Default)]
struct Decoder {
    header: [u8; 3],
    used: usize,
    payload: usize,
    skip: usize,
    frames: u8,
}

impl Decoder {
    fn pending(&self) -> bool {
        self.used + self.payload + self.skip != 0
    }

    fn decode(&mut self, bytes: &mut [u8]) -> usize {
        let (mut src, mut dst) = (0, 0);
        while src < bytes.len() {
            let remaining = bytes.len() - src;
            if self.payload > 0 {
                let n = self.payload.min(remaining);
                bytes.copy_within(src..src + n, dst);
                src += n;
                dst += n;
                self.payload -= n;
            } else if self.skip > 0 {
                let n = self.skip.min(remaining);
                src += n;
                self.skip -= n;
            } else if self.frames == FRAMES {
                bytes.copy_within(src.., dst);
                return dst + remaining;
            } else {
                let n = (3 - self.used).min(remaining);
                self.header[self.used..self.used + n].copy_from_slice(&bytes[src..src + n]);
                src += n;
                self.used += n;
                if self.used == 3 {
                    let [hi, lo, padding] = self.header;
                    self.payload = u16::from_be_bytes([hi, lo]) as usize;
                    self.skip = padding as usize;
                    self.used = 0;
                    self.frames += 1;
                }
            }
        }
        dst
    }
}

struct Padded {
    io: BoxedProxyStream,
    reader: Decoder,
    writes: u8,
    padding: u8,
    pending: Bytes,
}

pub(crate) fn wrap(io: BoxedProxyStream, padded: bool) -> BoxedProxyStream {
    if !padded {
        return io;
    }
    Box::new(Padded {
        io,
        reader: Decoder::default(),
        writes: 0,
        padding: rand::random(),
        pending: Bytes::new(),
    })
}

impl AsyncRead for Padded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();
        loop {
            if self.reader.frames == FRAMES && !self.reader.pending() {
                return Pin::new(&mut self.io).poll_read(cx, buf);
            }
            ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
            if buf.filled().len() == start {
                return Poll::Ready(if self.reader.pending() {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(())
                });
            }
            let n = self.reader.decode(&mut buf.filled_mut()[start..]);
            buf.set_filled(start + n);
            if n > 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl Padded {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(n);
        }
        self.pending = Bytes::new();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Padded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        if self.writes == FRAMES || data.is_empty() {
            return Pin::new(&mut self.io).poll_write(cx, data);
        }
        // 底层可能已写出帧长，Pending 后重试同一帧时保持填充长度不变。
        let padding = self.padding;
        let n = data.len().min(65536 - 3 - padding as usize);
        let mut frame = Vec::with_capacity(3 + n + padding as usize);
        frame.extend_from_slice(&(n as u16).to_be_bytes());
        frame.push(padding);
        frame.extend_from_slice(&data[..n]);
        frame.resize(3 + n + padding as usize, 0);
        let written = ready!(Pin::new(&mut self.io).poll_write(cx, &frame))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if written < frame.len() {
            self.pending = Bytes::from(frame).slice(written..);
        }
        self.writes += 1;
        self.padding = rand::random();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[test]
    fn fragmented_headers_empty_frames_and_raw_tail() {
        let mut wire = vec![0, 0, 1, 0xff];
        for n in 1..8 {
            wire.extend([0, 1, 2, n, 0, 0]);
        }
        wire.extend(b"raw");
        for size in 1..=wire.len() {
            let mut decoder = Decoder::default();
            let mut data = Vec::new();
            for chunk in wire.clone().chunks_mut(size) {
                let n = decoder.decode(chunk);
                data.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(data, b"\x01\x02\x03\x04\x05\x06\x07raw");
            assert!(!decoder.pending());
        }
    }

    #[tokio::test]
    async fn backpressure_and_truncation() {
        let (a, b) = duplex(19);
        let mut tx = wrap(Box::new(a), true);
        let mut rx = wrap(Box::new(b), true);
        let payload = vec![42; 600_000];
        let mut actual = Vec::new();
        let (sent, received) = tokio::join!(
            async {
                tx.write_all(&payload).await?;
                tx.shutdown().await
            },
            rx.read_to_end(&mut actual)
        );
        sent.unwrap();
        assert_eq!(received.unwrap(), payload.len());
        assert_eq!(actual, payload);
        for partial in [&[0u8][..], &[0, 2, 0, 1], &[0, 0, 2, 1]] {
            let (mut a, b) = duplex(32);
            a.write_all(partial).await.unwrap();
            a.shutdown().await.unwrap();
            let error = wrap(Box::new(b), true)
                .read_to_end(&mut actual)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}
