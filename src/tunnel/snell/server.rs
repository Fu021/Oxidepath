use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures_util::{Sink, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::{bytes::Bytes, either::Either};

use super::{BoxedProxyStream, PACKET_LIMIT, Stream, Target, Version, invalid};

const TUNNEL: u8 = 0;
const PONG: u8 = 1;
const REMOTE_EOF: &[u8] = b"\x02\x65\x0aRemote EOF";

pub(crate) enum Command {
    Ping,
    Tcp {
        target: Target,
        user: String,
        reuse: bool,
    },
    Udp {
        user: String,
    },
}

pub(crate) struct Session(Stream);

impl Session {
    pub(crate) fn new(socket: BoxedProxyStream, psk: Bytes, version: &Version) -> Self {
        let transport = Stream::open_transport(Either::Right(socket), psk, version);
        let mut stream = Stream::new(transport, Ipv4Addr::UNSPECIFIED.into(), None);
        stream.response_pending = false;
        Self(stream)
    }

    pub(crate) async fn command(&mut self) -> io::Result<Command> {
        let stream = &mut self.0;
        stream.ended = false;
        if stream.read_u8().await? != 1 {
            return Err(invalid("invalid Snell request version"));
        }
        let command = stream.read_u8().await?;
        if command == 0 {
            return Ok(Command::Ping);
        }
        let user = read_string(stream).await?;
        match command {
            1 | 5 => {
                let host = read_string(stream).await?;
                if host.is_empty() {
                    return Err(invalid("empty Snell target host"));
                }
                let port = stream.read_u16().await?;
                Ok(Command::Tcp {
                    target: Target { host, port },
                    user,
                    reuse: command == 5,
                })
            }
            6 => Ok(Command::Udp { user }),
            _ => Err(invalid("invalid Snell request command")),
        }
    }

    pub(crate) async fn pong(&mut self) -> io::Result<()> {
        self.0.send_frame(&[PONG]).await
    }

    pub(crate) fn tcp(&mut self, reuse: bool) -> Tcp<'_> {
        Tcp {
            stream: &mut self.0,
            reuse,
            replied: false,
            closed: false,
        }
    }

    pub(crate) async fn udp(
        mut self,
    ) -> io::Result<(
        impl futures_util::Stream<Item = io::Result<Bytes>> + Unpin + Send,
        impl Sink<Bytes, Error = io::Error> + Unpin + Send,
    )> {
        self.0.send_frame(&[TUNNEL]).await?;
        let (writer, reader) = self.0.framed.take().unwrap().split::<Bytes>();
        Ok((reader, writer))
    }
}

async fn read_string(stream: &mut Stream) -> io::Result<String> {
    let length = usize::from(stream.read_u8().await?);
    let mut data = vec![0; length];
    stream.read_exact(&mut data).await?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

pub(crate) struct Tcp<'a> {
    stream: &'a mut Stream,
    reuse: bool,
    replied: bool,
    closed: bool,
}

impl AsyncRead for Tcp<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().stream).poll_read(context, output)
    }
}

impl AsyncWrite for Tcp<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = ready!(this.stream.poll_write_record(
            context,
            (!this.replied).then_some(TUNNEL),
            input
        ))?;
        this.replied = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let transport = this.stream.transport();
        if !this.closed {
            let end = match (this.replied, this.reuse) {
                (true, true) => Some(&[][..]),
                (true, false) => None,
                (false, _) => Some(REMOTE_EOF),
            };
            if let Some(end) = end {
                ready!(Sink::<&[u8]>::poll_ready(
                    Pin::new(&mut *transport),
                    context
                ))?;
                Sink::<&[u8]>::start_send(Pin::new(&mut *transport), end)?;
            }
            this.closed = true;
        }
        ready!(Sink::<&[u8]>::poll_flush(
            Pin::new(&mut *transport),
            context
        ))?;
        if this.reuse {
            Poll::Ready(Ok(()))
        } else {
            Pin::new(transport.get_mut()).poll_shutdown(context)
        }
    }
}

pub(crate) fn udp_request(frame: &[u8]) -> io::Result<(Target, &[u8])> {
    udp_parts(frame).ok_or_else(|| invalid("invalid Snell UDP request"))
}

fn udp_parts(frame: &[u8]) -> Option<(Target, &[u8])> {
    if frame.len() > PACKET_LIMIT || frame.first() != Some(&1) {
        return None;
    }
    let (host, offset) = match usize::from(*frame.get(1)?) {
        0 => match frame.get(2)? {
            4 => (
                Ipv4Addr::from(<[u8; 4]>::try_from(frame.get(3..7)?).ok()?).to_string(),
                7,
            ),
            6 => (
                IpAddr::from(<[u8; 16]>::try_from(frame.get(3..19)?).ok()?)
                    .to_canonical()
                    .to_string(),
                19,
            ),
            _ => return None,
        },
        length if frame.len() > 4 + length => (
            String::from_utf8_lossy(frame.get(2..2 + length)?).into_owned(),
            2 + length,
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(frame.get(offset..offset + 2)?.try_into().ok()?);
    Some((Target { host, port }, &frame[offset + 2..]))
}

pub(crate) fn udp_reply(
    buffer: &mut Vec<u8>,
    source: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    buffer.clear();
    match source.ip().to_canonical() {
        IpAddr::V4(ip) => {
            buffer.push(4);
            buffer.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            buffer.push(6);
            buffer.extend_from_slice(&ip.octets());
        }
    }
    buffer.extend_from_slice(&source.port().to_be_bytes());
    if payload.len() + buffer.len() > PACKET_LIMIT {
        return Err(invalid("Snell UDP response too large"));
    }
    buffer.extend_from_slice(payload);
    Ok(())
}
