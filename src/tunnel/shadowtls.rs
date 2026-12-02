use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::hmac;
use futures_util::{Sink, Stream as FuturesStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_util::{
    bytes::{Buf, BufMut, Bytes, BytesMut},
    codec::{Decoder, Encoder, Framed},
};

const RECORD_HEADER: usize = 5;
const APPLICATION_DATA: u8 = 23;
const MAX_PAYLOAD: usize = 16_384;
const PROOF_LEN: usize = 8;

pub(crate) struct V2Handshake {
    socket: TcpStream,
    transcript: hmac::Context,
}

impl V2Handshake {
    pub fn new(socket: TcpStream, key: &hmac::Key) -> Self {
        Self {
            socket,
            transcript: hmac::Context::with_key(key),
        }
    }

    pub fn into_stream(self) -> V2Stream {
        let proof = self.transcript.sign().as_ref()[..PROOF_LEN]
            .try_into()
            .unwrap();
        V2Stream {
            framed: Framed::new(self.socket, Records { proof: Some(proof) }),
            received: Bytes::new(),
        }
    }
}

impl AsyncRead for V2Handshake {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let handshake = self.get_mut();
        let start = output.filled().len();
        ready!(Pin::new(&mut handshake.socket).poll_read(context, output))?;
        handshake.transcript.update(&output.filled()[start..]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for V2Handshake {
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

pub(crate) struct V2Stream {
    framed: Framed<TcpStream, Records>,
    received: Bytes,
}

impl AsyncRead for V2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.received.is_empty() {
            let Some(record) = ready!(Pin::new(&mut self.framed).poll_next(context)) else {
                return Poll::Ready(Ok(()));
            };
            self.received = record?;
        }
        let length = output.remaining().min(self.received.len());
        output.put_slice(&self.received.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for V2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let overhead = self
            .framed
            .codec()
            .proof
            .as_ref()
            .map_or(0, |proof| proof.len());
        let length = input.len().min(MAX_PAYLOAD - overhead);
        let mut framed = Pin::new(&mut self.framed);
        ready!(framed.as_mut().poll_ready(context))?;
        framed.start_send(&input[..length])?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.framed).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.framed).poll_close(context)
    }
}

struct Records {
    proof: Option<[u8; PROOF_LEN]>,
}

impl Decoder for Records {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if buffer.len() < RECORD_HEADER {
            return Ok(None);
        }
        if buffer[0] != APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ShadowTLS v2 record type",
            ));
        }
        let length = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
        if buffer.len() < RECORD_HEADER + length {
            return Ok(None);
        }
        buffer.advance(RECORD_HEADER);
        Ok(Some(buffer.split_to(length).freeze()))
    }
}

impl Encoder<&[u8]> for Records {
    type Error = io::Error;

    fn encode(&mut self, input: &[u8], buffer: &mut BytesMut) -> io::Result<()> {
        let proof = self.proof.take();
        let prefix = proof.as_ref().map_or(&[][..], |value| &value[..]);
        let length = prefix.len() + input.len();
        buffer.reserve(RECORD_HEADER + length);
        buffer.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        buffer.put_u16(length as u16);
        buffer.extend_from_slice(prefix);
        buffer.extend_from_slice(input);
        Ok(())
    }
}
