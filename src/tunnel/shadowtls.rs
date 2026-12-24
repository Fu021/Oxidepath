pub(crate) mod server;
pub(crate) mod v3;

use std::{
    io::{self, Cursor},
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::hmac;
use futures_util::{Sink, Stream as FuturesStream};
use rustls_shaped::{ClientConnection, ProtocolVersion};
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
const ALERT: u8 = 21;
const ALERT_LEN: usize = 31;

pub(crate) struct V2Handshake<Io = TcpStream> {
    framed: Framed<Io, HandshakeRecords>,
    received: Bytes,
    transcript: hmac::Context,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> V2Handshake<Io> {
    pub fn new(socket: Io, key: &hmac::Key) -> Self {
        Self {
            framed: Framed::new(socket, HandshakeRecords),
            received: Bytes::new(),
            transcript: hmac::Context::with_key(key),
        }
    }

    pub fn into_stream(self, tls: ClientConnection) -> io::Result<V2Stream<Io>> {
        self.finish(
            (tls.protocol_version() == Some(ProtocolVersion::TLSv1_3)).then(|| Box::new(tls)),
        )
    }

    fn finish(self, outer_tls: Option<Box<ClientConnection>>) -> io::Result<V2Stream<Io>> {
        if !self.received.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS v2 handshake ended within a TLS record",
            ));
        }
        let proof = self.transcript.sign().as_ref()[..PROOF_LEN]
            .try_into()
            .unwrap();
        Ok(RecordStream {
            framed: self.framed.map_codec(|_| Records {
                proof: Some(proof),
                outer_tls,
            }),
            received: Bytes::new(),
        })
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for V2Handshake<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let handshake = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if handshake.received.is_empty() {
            let Some(record) = ready!(Pin::new(&mut handshake.framed).poll_next(context)) else {
                return Poll::Ready(Ok(()));
            };
            handshake.received = record?;
        }
        let length = output.remaining().min(handshake.received.len());
        let data = handshake.received.split_to(length);
        handshake.transcript.update(&data);
        output.put_slice(&data);
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for V2Handshake<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().framed.get_mut()).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().framed.get_mut()).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().framed.get_mut()).poll_shutdown(context)
    }
}

struct HandshakeRecords;

impl Decoder for HandshakeRecords {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        Ok(take_record(buffer))
    }
}

pub(crate) type V2Stream<Io = TcpStream> = RecordStream<Records, Io>;

pub(crate) struct RecordStream<Codec, Io = TcpStream> {
    framed: Framed<Io, Codec>,
    received: Bytes,
}

pub(crate) trait RecordCodec:
    Decoder<Item = Bytes, Error = io::Error> + for<'a> Encoder<&'a [u8], Error = io::Error> + Unpin
{
    fn max_payload(&self) -> usize;

    /// 读取因 `end` 结束时写给对端的告警。
    fn alert(&self, _end: Option<&io::Error>) -> Option<[u8; ALERT_LEN]> {
        None
    }
}

impl<Codec: RecordCodec, Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for RecordStream<Codec, Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.received.is_empty() {
            let error = match ready!(Pin::new(&mut self.framed).poll_next(context)) {
                Some(Ok(record)) => {
                    self.received = record;
                    continue;
                }
                Some(Err(error)) => Some(error),
                None => None,
            };
            if let Some(alert) = self.framed.codec().alert(error.as_ref()) {
                self.framed.write_buffer_mut().extend_from_slice(&alert);
                let _ = Pin::new(&mut self.framed).poll_flush(context);
            }
            return Poll::Ready(error.map_or(Ok(()), Err));
        }
        let length = output.remaining().min(self.received.len());
        output.put_slice(&self.received.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl<Codec: RecordCodec, Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite
    for RecordStream<Codec, Io>
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = input.len().min(self.framed.codec().max_payload());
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

pub(crate) struct Records {
    proof: Option<[u8; PROOF_LEN]>,
    outer_tls: Option<Box<ClientConnection>>,
}

impl RecordCodec for Records {
    fn max_payload(&self) -> usize {
        MAX_PAYLOAD - self.proof.as_ref().map_or(0, |proof| proof.len())
    }
}

impl Decoder for Records {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        while let Some(mut record) = take_record(buffer) {
            if record[0] != APPLICATION_DATA {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected ShadowTLS v2 record type",
                ));
            }
            if let Some(tls) = self.outer_tls.as_mut()
                && consume_outer_record(tls, &record)
            {
                continue;
            }
            self.outer_tls = None;
            record.advance(RECORD_HEADER);
            return Ok(Some(record));
        }
        Ok(None)
    }

    /// 结束在记录中途时，已经到达的内容照常交付。
    fn decode_eof(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if let Some(record) = self.decode(buffer)? {
            return Ok(Some(record));
        }
        if buffer.is_empty() {
            return Ok(None);
        }
        if buffer.len() < RECORD_HEADER || buffer[0] != APPLICATION_DATA || self.outer_tls.is_some()
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let payload = buffer.split().split_off(RECORD_HEADER).freeze();
        Ok((!payload.is_empty()).then_some(payload))
    }
}

fn consume_outer_record(tls: &mut ClientConnection, record: &[u8]) -> bool {
    let mut input = Cursor::new(record);
    while input.position() < record.len() as u64 {
        let consumed = matches!(tls.read_tls(&mut input), Ok(count) if count > 0)
            && tls.process_new_packets().is_ok_and(|state| {
                state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed()
            });
        if !consumed {
            return false;
        }
    }
    true
}

fn take_record(buffer: &mut BytesMut) -> Option<Bytes> {
    let header = buffer.get(..RECORD_HEADER)?;
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    (buffer.len() >= RECORD_HEADER + length)
        .then(|| buffer.split_to(RECORD_HEADER + length).freeze())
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
