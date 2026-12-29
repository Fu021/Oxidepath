pub(crate) mod obfs;
mod profile;
mod record;
pub(crate) mod server;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use futures_util::{FutureExt, Sink, SinkExt, Stream as FuturesStream, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};
use tokio_util::{
    bytes::{Buf, Bytes},
    codec::Framed,
    either::Either,
};

use super::{BoxedProxyStream, Target};
use record::{Codec, Mode, PACKET_LIMIT};

pub(crate) enum Version {
    V1,
    V2,
    V3,
    V4,
    V6,
    V6Unshaped,
    V6Raw,
}

pub(crate) type SecuredSocket<Io> = Either<
    obfs::Socket<Io>,
    Either<crate::outbound::shadowtls::Stream<Io>, super::WrappedStream<Io>>,
>;
pub(crate) type Socket = Either<SecuredSocket<TcpStream>, BoxedProxyStream>;

pub(crate) struct Stream {
    framed: Option<Transport>,
    remote: IpAddr,
    remaining: Bytes,
    ended: bool,
    response_pending: bool,
    pool: Option<Arc<Pool>>,
    sent_end: bool,
    flushed_end: bool,
}

type Transport = Box<Framed<Socket, Codec>>;

#[derive(Default)]
pub(crate) struct Pool(Mutex<Vec<(Instant, IpAddr, Transport)>>);

impl Pool {
    fn put(&self, remote: IpAddr, transport: Transport) {
        let now = Instant::now();
        let mut entries = self.0.lock().unwrap();
        entries.retain(|(finished, _, _)| now.duration_since(*finished) < Duration::from_secs(15));
        if entries.len() < 10 {
            entries.push((now, remote, transport));
        }
    }

    fn take(&self) -> Option<(IpAddr, Transport)> {
        loop {
            let (_, remote, mut transport) = {
                let now = Instant::now();
                let mut entries = self.0.lock().unwrap();
                entries.retain(|(finished, _, _)| {
                    now.duration_since(*finished) < Duration::from_secs(15)
                });
                entries.pop()?
            };
            if idle(&mut transport) {
                return Some((remote, transport));
            }
        }
    }
}

// 只有双方都发过结束帧的连接才能入池。新请求尚未写入，此时即使只剩一字节
// 也属于旧会话。只试读一次，EOF、错误或残留数据都换连接，不重放任何请求。
fn idle<Io: AsyncRead + Unpin>(transport: &mut Framed<Io, Codec>) -> bool {
    transport.read_buffer().is_empty()
        && transport.get_mut().read(&mut [0]).now_or_never().is_none()
}

pub(crate) struct Association {
    stream: Stream,
}

/// The client ID length and bytes of a request header. mihomo v1.19.35 sends the v6 `userkey`
/// here; the outbound limits it to 255 bytes.
fn push_client_id(header: &mut Vec<u8>, user_key: &[u8]) {
    header.push(user_key.len() as u8);
    header.extend_from_slice(user_key);
}

impl Version {
    /// mihomo's `snell.ValidateV6PSK`; callers add the inbound or server prefix.
    pub(crate) fn v6_psk(psk: &str) -> Result<(), String> {
        if (12..=255).contains(&psk.len()) {
            Ok(())
        } else {
            Err("snell v6 psk length must be between 12 and 255 bytes".into())
        }
    }

    /// mihomo's `snell.ParseV6Mode`.
    pub(crate) fn v6_mode(mode: &str) -> Result<Self, String> {
        match mode {
            "unshaped" => Ok(Self::V6Unshaped),
            "unsafe-raw" => Ok(Self::V6Raw),
            "" | "default" => Ok(Self::V6),
            _ => Err(format!("snell v6 unknown mode: {mode}")),
        }
    }

    fn mode(&self) -> Mode {
        match self {
            Self::V1 => Mode::LegacyChaCha20,
            Self::V2 | Self::V3 => Mode::LegacyAes128,
            Self::V4 => Mode::V4,
            Self::V6 => Mode::V6,
            Self::V6Unshaped => Mode::V6Unshaped,
            Self::V6Raw => Mode::V6Raw,
        }
    }
}

impl Stream {
    pub async fn connect(
        dial: impl Future<Output = io::Result<(Socket, IpAddr)>>,
        psk: Bytes,
        version: &Version,
        user_key: &[u8],
        target: &Target,
        pool: Option<Arc<Pool>>,
    ) -> io::Result<(Self, IpAddr)> {
        let host = target.host.as_bytes();
        let length = u8::try_from(host.len())
            .ok()
            .filter(|length| *length != 0)
            .ok_or_else(|| invalid("invalid Snell target host"))?;
        let mut header = Vec::with_capacity(user_key.len() + host.len() + 6);
        header.extend_from_slice(&[1, if pool.is_some() { 5 } else { 1 }]);
        push_client_id(&mut header, user_key);
        header.push(length);
        header.extend_from_slice(host);
        header.extend_from_slice(&target.port.to_be_bytes());
        let (remote, transport) = match pool.as_ref().and_then(|pool| pool.take()) {
            Some(entry) => entry,
            None => {
                let (socket, remote) = dial.await?;
                (remote, Self::open_transport(socket, psk, version))
            }
        };
        let mut stream = Self::new(transport, remote, pool);
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok((stream, remote))
    }

    pub async fn associate(
        socket: Socket,
        psk: Bytes,
        version: &Version,
        user_key: &[u8],
    ) -> io::Result<Association> {
        let transport = Self::open_transport(socket, psk, version);
        let mut stream = Self::new(transport, IpAddr::V4(Ipv4Addr::UNSPECIFIED), None);
        let mut header = vec![1, 6];
        push_client_id(&mut header, user_key);
        stream.write_all(&header).await?;
        stream.flush().await?;
        stream.read_reply().await?;
        Ok(Association { stream })
    }

    fn open_transport(socket: Socket, psk: Bytes, version: &Version) -> Transport {
        Box::new(Framed::new(socket, Codec::new(version.mode(), psk)))
    }

    fn new(framed: Transport, remote: IpAddr, pool: Option<Arc<Pool>>) -> Self {
        Self {
            framed: Some(framed),
            remote,
            remaining: Bytes::new(),
            ended: false,
            response_pending: true,
            pool,
            sent_end: false,
            flushed_end: false,
        }
    }

    fn transport(&mut self) -> &mut Framed<Socket, Codec> {
        self.framed.as_mut().unwrap()
    }

    async fn read_reply(&mut self) -> io::Result<()> {
        while self.response_pending {
            let frame = self
                .transport()
                .next()
                .await
                .transpose()?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            self.remaining = frame;
            self.check_response()?;
        }
        Ok(())
    }

    fn check_response(&mut self) -> io::Result<()> {
        if !self.response_pending || self.remaining.is_empty() {
            return Ok(());
        }
        self.response_pending = false;
        let command = self.remaining[0];
        self.remaining.advance(1);
        match command {
            0 => Ok(()),
            2 => Err(io::Error::other("Snell server rejected the request")),
            _ => Err(invalid("invalid Snell response command")),
        }
    }

    async fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.transport().send(frame).await
    }

    async fn receive_frame(&mut self) -> io::Result<Bytes> {
        if !self.remaining.is_empty() {
            return Ok(std::mem::take(&mut self.remaining));
        }
        self.transport()
            .next()
            .await
            .transpose()?
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }

    fn poll_write_record(
        &mut self,
        context: &mut Context<'_>,
        prefix: Option<u8>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let transport = self.transport();
        ready!(Sink::<&[u8]>::poll_ready(
            Pin::new(&mut *transport),
            context
        ))?;
        let limit = transport.codec_mut().stream_limit(Instant::now());
        let length = input.len().min(limit - usize::from(prefix.is_some()));
        if let Some(command) = prefix {
            let mut frame = Vec::with_capacity(1 + length);
            frame.push(command);
            frame.extend_from_slice(&input[..length]);
            Sink::<&[u8]>::start_send(Pin::new(transport), &frame)?;
        } else {
            Sink::<&[u8]>::start_send(Pin::new(transport), &input[..length])?;
        }
        Poll::Ready(Ok(length))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.ended
            && self.flushed_end
            && let Some(pool) = &self.pool
            && let Some(transport) = self.framed.take()
        {
            pool.put(self.remote, transport);
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 || stream.ended {
            return Poll::Ready(Ok(()));
        }
        while stream.remaining.is_empty() {
            match ready!(Pin::new(stream.transport()).poll_next(context)) {
                None => return Poll::Ready(Ok(())),
                Some(Err(error)) => return Poll::Ready(Err(error)),
                Some(Ok(frame)) if frame.is_empty() => {
                    stream.ended = true;
                    return Poll::Ready(Ok(()));
                }
                Some(Ok(frame)) => stream.remaining = frame,
            }
            stream.check_response()?;
        }
        let count = stream.remaining.len().min(output.remaining());
        output.put_slice(&stream.remaining[..count]);
        stream.remaining.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if stream.sent_end {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        stream.poll_write_record(context, None, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Sink::<&[u8]>::poll_flush(Pin::new(self.get_mut().transport()), context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let reusable = stream.pool.is_some();
        if reusable && !stream.sent_end {
            let transport = stream.transport();
            ready!(Sink::<&[u8]>::poll_ready(
                Pin::new(&mut *transport),
                context
            ))?;
            Sink::<&[u8]>::start_send(Pin::new(transport), &[])?;
            stream.sent_end = true;
        }
        ready!(Sink::<&[u8]>::poll_flush(
            Pin::new(stream.transport()),
            context
        ))?;
        if reusable {
            stream.flushed_end = true;
        } else {
            // Only pooled sessions can half-close with an empty Snell frame.
            // A non-pooled connection closes both directions after the flush.
            ready!(Pin::new(stream.transport().get_mut()).poll_shutdown(context))?;
            stream.sent_end = true;
            stream.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 21);
        frame.extend_from_slice(&[1, 0]);
        match address.ip() {
            IpAddr::V4(ip) => {
                frame.push(4);
                frame.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                frame.push(6);
                frame.extend_from_slice(&ip.octets());
            }
        }
        frame.extend_from_slice(&address.port().to_be_bytes());
        frame.extend_from_slice(payload);
        if frame.len() > PACKET_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Snell UDP packet too large",
            ));
        }
        self.stream.send_frame(&frame).await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        let frame = self.stream.receive_frame().await?;
        let (address, offset) = match frame.first() {
            Some(4) if frame.len() >= 7 => (
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&frame[1..5]).unwrap())),
                5,
            ),
            Some(6) if frame.len() >= 19 => (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&frame[1..17]).unwrap()))
                    .to_canonical(),
                17,
            ),
            _ => return Err(invalid("invalid Snell UDP response")),
        };
        let port = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        Ok((SocketAddr::new(address, port), frame[offset + 2..].to_vec()))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reuse_checks_only_idle_connections() -> io::Result<()> {
        let (socket, mut peer) = tokio::io::duplex(64);
        let mut transport = Framed::new(socket, Codec::new(Mode::V6Raw, Bytes::new()));
        assert!(idle(&mut transport));
        // 新请求的应答分两次到达。首字节不足以构成帧，后续读取应保留它。
        peer.write_all(&[4]).await?;
        assert!(transport.next().now_or_never().is_none());
        peer.write_all(&[0, 0, 0, 0, 0, 1, b'x']).await?;
        assert_eq!(transport.next().await.unwrap()?.as_ref(), b"x");
        assert!(idle(&mut transport));
        peer.shutdown().await?;
        assert!(!idle(&mut transport));

        let (socket, mut peer) = tokio::io::duplex(64);
        let mut transport = Framed::new(socket, Codec::new(Mode::V6Raw, Bytes::new()));
        transport.read_buffer_mut().extend_from_slice(&[4]);
        assert!(!idle(&mut transport));
        transport.read_buffer_mut().clear();
        peer.write_all(&[4]).await?;
        assert!(!idle(&mut transport));
        Ok(())
    }
}
