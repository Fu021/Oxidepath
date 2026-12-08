use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::tunnel::BoxedProxyStream;

const FIRST_PADDED_FRAMES: u8 = 16;

pub(super) async fn client(mut stream: BoxedProxyStream, protocol: u8) -> io::Result<Padding> {
    let length = random_length();
    let mut header = vec![1, protocol, 1];
    header.extend_from_slice(&length.to_be_bytes());
    header.resize(header.len() + usize::from(length), 0);
    stream.write_all(&header).await?;
    Ok(Padding::new(stream))
}

fn random_length() -> u16 {
    rand::rng().random_range(256..768)
}

pub(super) struct Padding {
    stream: BoxedProxyStream,
    header: [u8; 4],
    header_read: usize,
    read_frames: u8,
    payload_left: usize,
    padding_left: usize,
    write_frames: u8,
    pending: Vec<u8>,
    written: usize,
}

impl Padding {
    pub(super) fn new(stream: BoxedProxyStream) -> Self {
        Self {
            stream,
            header: [0; 4],
            header_read: 0,
            read_frames: FIRST_PADDED_FRAMES,
            payload_left: 0,
            padding_left: 0,
            write_frames: FIRST_PADDED_FRAMES,
            pending: Vec::new(),
            written: 0,
        }
    }

    fn poll_pending(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let count = ready!(
                Pin::new(&mut self.stream).poll_write(context, &self.pending[self.written..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Padding {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if stream.payload_left > 0 {
                let count = stream.payload_left.min(output.remaining());
                let mut limited = ReadBuf::new(output.initialize_unfilled_to(count));
                ready!(Pin::new(&mut stream.stream).poll_read(context, &mut limited))?;
                let count = limited.filled().len();
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                stream.payload_left -= count;
                output.advance(count);
                return Poll::Ready(Ok(()));
            }
            while stream.padding_left > 0 {
                let mut padding = [0; 512];
                let limit = stream.padding_left.min(padding.len());
                let mut discard = ReadBuf::new(&mut padding[..limit]);
                ready!(Pin::new(&mut stream.stream).poll_read(context, &mut discard))?;
                let count = discard.filled().len();
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                stream.padding_left -= count;
            }
            if stream.read_frames == 0 {
                return Pin::new(&mut stream.stream).poll_read(context, output);
            }
            while stream.header_read < stream.header.len() {
                let mut header = ReadBuf::new(&mut stream.header[stream.header_read..]);
                ready!(Pin::new(&mut stream.stream).poll_read(context, &mut header))?;
                let count = header.filled().len();
                if count == 0 {
                    return if stream.header_read == 0 {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                stream.header_read += count;
            }
            let [a, b, c, d] = stream.header;
            stream.payload_left = usize::from(u16::from_be_bytes([a, b]));
            stream.padding_left = usize::from(u16::from_be_bytes([c, d]));
            stream.read_frames -= 1;
            stream.header_read = 0;
        }
    }
}

impl AsyncWrite for Padding {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_pending(context))?;
        if input.is_empty() || stream.write_frames == 0 {
            return Pin::new(&mut stream.stream).poll_write(context, input);
        }
        let count = input.len().min(usize::from(u16::MAX));
        let length = random_length();
        stream
            .pending
            .extend_from_slice(&(count as u16).to_be_bytes());
        stream.pending.extend_from_slice(&length.to_be_bytes());
        stream.pending.extend_from_slice(&input[..count]);
        stream
            .pending
            .resize(stream.pending.len() + usize::from(length), 0);
        stream.write_frames -= 1;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_pending(context))?;
        Pin::new(&mut stream.stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_pending(context))?;
        Pin::new(&mut stream.stream).poll_shutdown(context)
    }
}
