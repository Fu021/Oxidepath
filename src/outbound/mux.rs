pub(crate) mod brutal;
mod options;
pub(crate) mod padding;
pub(crate) mod smux;
mod yamux;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use axum::http::{Method, Request};
use futures_util::future::BoxFuture;
use hyper::body::Bytes;
use options::Options;
pub(crate) use options::{ListenerOptions, listener_options};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Mutex,
    task::JoinHandle,
};
use tokio_util::io::InspectReader;

use super::{Entry, Policy, Selection, encode_socks_address, group::invalid, v2ray_h2};
use crate::{
    config::Config,
    dns::Resolver,
    egress,
    tunnel::{
        BoxedProxyStream, Target, dial_policy, go_http2, inner,
        opening::{Opening, Quiet},
    },
};

pub(crate) const DESTINATION: &str = "sp.mux.sing-box.arpa";
pub(crate) const PORT: u16 = 444;
const UDP_WITH_ADDRESS: u16 = 3;

#[derive(Clone, Copy)]
enum Protocol {
    Smux,
    Yamux,
    H2,
}

pub(crate) struct Mux {
    pub inner: Arc<Entry>,
    pub only_tcp: bool,
    options: Options,
    protocol: Protocol,
    sessions: Mutex<Vec<Arc<Session>>>,
}

struct Session {
    transport: Transport,
    active: AtomicUsize,
    failed: AtomicBool,
    remote: IpAddr,
}

enum Transport {
    H2(H2Client),
    Smux(Box<Mutex<tokio_smux::Session>>),
    Yamux(yamux::Client),
}

struct H2Client {
    sender: h2::client::SendRequest<Bytes>,
    reader: JoinHandle<()>,
    network: usize,
    replies: Arc<Replies>,
}

// HTTP/2 CONNECT 在收到应答前就可以写入应用数据。只观察共用的外层连接，
// 不等额外一个往返，也不在超时后重发已交给它的数据。
#[derive(Default)]
struct Replies {
    received: AtomicBool,
    pending: std::sync::Mutex<Option<Instant>>,
}

impl Replies {
    const LIMIT: Duration = Duration::from_secs(5);

    fn sent(&self, now: Instant) {
        let mut pending = self.pending.lock().unwrap();
        // 后续开流不能推迟第一个未获应答的请求的期限。
        if self.received.swap(false, Ordering::Relaxed) || pending.is_none() {
            *pending = Some(now);
        }
    }

    fn stalled(&self, now: Instant) -> bool {
        let pending = self.pending.lock().unwrap();
        !self.received.load(Ordering::Relaxed)
            && pending.is_some_and(|start| now.saturating_duration_since(start) >= Self::LIMIT)
    }
}

impl Transport {
    async fn open(&self) -> io::Result<BoxedProxyStream> {
        match self {
            Self::H2(client) => client.open().await,
            Self::Smux(session) => {
                let stream = session
                    .lock()
                    .await
                    .open_stream()
                    .await
                    .map_err(io::Error::other)?;
                Ok(Box::new(smux::bridge(stream)))
            }
            Self::Yamux(session) => session.open().await,
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            // 仅停止复用，原有流的 Lease 仍持有连接，直到这些流自己结束。
            Self::H2(client) => {
                client.reader.is_finished()
                    || client.network != egress::network_generation()
                    || client.replies.stalled(Instant::now())
            }
            Self::Smux(_) => false,
            Self::Yamux(session) => session.is_closed(),
        }
    }
}

impl H2Client {
    async fn connect(stream: BoxedProxyStream, network: usize) -> io::Result<Self> {
        let replies = Arc::new(Replies::default());
        let seen = Arc::clone(&replies);
        let stream = InspectReader::new(stream, move |data: &[u8]| {
            if !data.is_empty() {
                seen.received.store(true, Ordering::Relaxed);
            }
        });
        let (sender, connection) = go_http2::connect_with_frame(stream, go_http2::MUX_FRAME)
            .await
            .map_err(io::Error::other)?;
        let upkeep = go_http2::Upkeep {
            ping: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        let reader = tokio::spawn(go_http2::drive(connection, upkeep));
        Ok(Self {
            sender,
            reader,
            network,
            replies,
        })
    }

    async fn open(&self) -> io::Result<BoxedProxyStream> {
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("localhost")
            .body(())
            .map_err(io::Error::other)?;
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(io::Error::other)?;
        self.replies.sent(Instant::now());
        let (response, send) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        Ok(Box::new(v2ray_h2::Stream::connect(response, send)))
    }
}

impl Protocol {
    fn wire(self) -> u8 {
        match self {
            Self::Smux => 0,
            Self::Yamux => 1,
            Self::H2 => 2,
        }
    }
}

impl Drop for H2Client {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Lease(Arc<Session>);

impl Lease {
    fn new(session: &Arc<Session>) -> Self {
        session.active.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(session))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Mux {
    pub(super) fn wrap(
        entry: Entry,
        values: &serde_json::Map<String, serde_json::Value>,
    ) -> io::Result<Entry> {
        let options = Options::parse(values)?;
        if !options.enabled {
            return Ok(entry);
        }
        let protocol = match options.protocol.as_str() {
            "" | "h2mux" => Protocol::H2,
            "smux" => Protocol::Smux,
            "yamux" => Protocol::Yamux,
            _ => {
                return Err(invalid(format!(
                    "unknown mux protocol {:?}",
                    options.protocol
                )));
            }
        };
        Ok(Entry::Mux(Box::new(Self {
            inner: Arc::new(entry),
            only_tcp: options.only_tcp,
            options,
            protocol,
            sessions: Mutex::new(Vec::new()),
        })))
    }

    pub fn connect<'a>(
        &'a self,
        target: &'a Target,
        config: &'a Arc<Config>,
        resolver: Option<&'a Arc<Resolver>>,
    ) -> BoxFuture<'a, io::Result<(BoxedProxyStream, IpAddr)>> {
        Box::pin(async move {
            let stream = self.open(target, 0, config, resolver).await?;
            let remote = stream.lease.0.remote;
            Ok((Box::new(stream) as BoxedProxyStream, remote))
        })
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let stream = self
            .open(&target, UDP_WITH_ADDRESS, config, resolver)
            .await?;
        Ok(Association {
            stream,
            first: true,
            received: Vec::new(),
        })
    }

    async fn open(
        &self,
        target: &Target,
        flags: u16,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Stream> {
        let mut error = io::ErrorKind::BrokenPipe.into();
        for _ in 0..2 {
            match self.open_once(target, flags, config, resolver).await {
                Ok(stream) => return Ok(stream),
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }

    async fn open_once(
        &self,
        target: &Target,
        flags: u16,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Stream> {
        let lease = self.offer(config, resolver).await?;
        let stream = match lease.0.transport.open().await {
            Ok(stream) => stream,
            Err(error) => {
                lease.0.failed.store(true, Ordering::Relaxed);
                return Err(error);
            }
        };
        let mut header = flags.to_be_bytes().to_vec();
        encode_socks_address(target, &mut header)?;
        Ok(Stream {
            stream: Opening::new(stream, header),
            lease,
            response_pending: true,
        })
    }

    async fn offer(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Lease> {
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|session| {
            !session.failed.load(Ordering::Relaxed) && !session.transport.is_closed()
        });
        let preferred = sessions
            .iter()
            .map(|session| (session.active.load(Ordering::Relaxed), session))
            .min_by_key(|(active, _)| *active);
        if let Some((active, session)) = preferred
            && self.reuse(active, sessions.len())
        {
            return Ok(Lease::new(session));
        }

        let session = Arc::new(self.open_session(config, resolver).await?);
        let lease = Lease::new(&session);
        sessions.push(session);
        Ok(lease)
    }

    fn reuse(&self, active: usize, connections: usize) -> bool {
        let options = &self.options;
        self.options.brutal.is_some()
            || active == 0
            || if options.max_connections > 0 {
                connections as i64 >= options.max_connections
                    || (active as i64) < options.min_streams
            } else {
                (active as i64) < options.max_streams
            }
    }

    async fn open_session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Session> {
        let target = Target {
            host: DESTINATION.to_owned(),
            port: PORT,
        };
        let policy = Policy::Proxy(Arc::clone(&self.inner));
        let network = egress::network_generation();
        let dial = dial_policy(&policy, &target, config, resolver);
        let ((stream, remote), socket) = if self.options.brutal.is_some() {
            Box::pin(brutal::capture(dial)).await?
        } else {
            (dial.await?, None)
        };
        let mut stream: BoxedProxyStream = Box::new(stream);
        if self.options.statistic {
            let selection = Selection {
                policy,
                groups: Vec::new(),
                provider: String::new(),
                udp: false,
            };
            stream = inner::track_tcp(config, selection, &target, remote, stream);
        }
        let stream: BoxedProxyStream = if self.options.padding {
            Box::new(padding::client(stream, self.protocol.wire()).await?)
        } else {
            let opening = Opening::new(stream, vec![0, self.protocol.wire()]);
            // 复用库会先刷新再写首帧，前导字节要等首帧同行。
            Box::new(Quiet::new(opening))
        };
        let transport = match self.protocol {
            Protocol::H2 => Transport::H2(H2Client::connect(stream, network).await?),
            Protocol::Smux => {
                let config = tokio_smux::SmuxConfig {
                    keep_alive_disable: true,
                    ..Default::default()
                };
                let session = tokio_smux::Session::client(smux::Transport(stream), config)
                    .map_err(io::Error::other)?;
                Transport::Smux(Box::new(Mutex::new(session)))
            }
            Protocol::Yamux => Transport::Yamux(yamux::Client::new(stream)),
        };
        if let Some(brutal) = self.options.brutal {
            brutal.exchange(transport.open().await?, socket).await?;
        }
        Ok(Session {
            transport,
            active: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            remote,
        })
    }
}

struct Stream {
    stream: Opening<BoxedProxyStream>,
    lease: Lease,
    response_pending: bool,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.response_pending {
            let mut status = [0];
            let mut input = ReadBuf::new(&mut status);
            ready!(Pin::new(&mut self.stream).poll_read(context, &mut input))?;
            match input.filled() {
                [0] => self.response_pending = false,
                [] => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                _ => return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into())),
            }
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

pub(crate) struct Association {
    stream: Stream,
    first: bool,
    received: Vec<u8>,
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, packet: &[u8]) -> io::Result<()> {
        let first = std::mem::take(&mut self.first);
        if first && packet.is_empty() {
            return Ok(());
        }
        let length = u16::try_from(packet.len()).map_err(invalid)?;
        let mut frame = Vec::with_capacity(packet.len() + 21);
        encode_socks_address(
            &Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
            &mut frame,
        )?;
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(packet);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some((address, body, end)) = datagram(&self.received)? {
                let packet = self.received[body..end].to_vec();
                self.received.drain(..end);
                return Ok((address, packet));
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn datagram(data: &[u8]) -> io::Result<Option<(SocketAddr, usize, usize)>> {
    let (family, bytes) = match data.first() {
        None => return Ok(None),
        Some(1) => (4, 4),
        Some(4) => (6, 16),
        _ => return Err(invalid("invalid sing-mux UDP source")),
    };
    let port_at = 1 + bytes;
    let body = port_at + 4;
    let Some(header) = data.get(..body) else {
        return Ok(None);
    };
    let ip = if family == 4 {
        IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&header[1..port_at]).unwrap(),
        ))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&header[1..port_at]).unwrap(),
        ))
    };
    let port = u16::from_be_bytes([header[port_at], header[port_at + 1]]);
    let length = u16::from_be_bytes([header[port_at + 2], header[port_at + 3]]);
    let end = body + usize::from(length);
    Ok((data.len() >= end).then_some((SocketAddr::new(ip.to_canonical(), port), body, end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unanswered_opens_share_one_deadline_until_the_peer_replies() {
        let replies = Replies::default();
        let start = Instant::now();
        let deadline = start + Replies::LIMIT;
        assert!(!replies.stalled(deadline));
        replies.sent(start);
        replies.sent(deadline - Duration::from_millis(1));
        assert!(!replies.stalled(deadline - Duration::from_millis(1)));
        assert!(replies.stalled(deadline));
        replies.received.store(true, Ordering::Relaxed);
        assert!(!replies.stalled(deadline + Replies::LIMIT));
        replies.sent(deadline);
        assert!(!replies.stalled(deadline));
        assert!(replies.stalled(deadline + Replies::LIMIT));
    }

    #[tokio::test]
    async fn cancelled_h2_stream_does_not_hide_a_stalled_connection() {
        let (io, _silent_peer) = tokio::io::duplex(65536);
        let client = H2Client::connect(Box::new(io), egress::network_generation())
            .await
            .unwrap();
        drop(client.open());
        assert!(!client.replies.stalled(Instant::now() + Replies::LIMIT));
        let stream = client.open().await.unwrap();
        drop(stream);
        assert!(client.replies.stalled(Instant::now() + Replies::LIMIT));
    }

    #[tokio::test]
    async fn network_change_retires_h2_without_aborting_existing_streams() {
        let (io, _peer) = tokio::io::duplex(65536);
        let previous = egress::network_generation().wrapping_sub(1);
        let client = H2Client::connect(Box::new(io), previous).await.unwrap();
        let session = Arc::new(Session {
            transport: Transport::H2(client),
            active: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            remote: Ipv4Addr::LOCALHOST.into(),
        });
        let lease = Lease::new(&session);
        let mut stream = session.transport.open().await.unwrap();
        assert!(session.transport.is_closed());
        drop(session);
        stream.write_all(b"continues").await.unwrap();
        let Transport::H2(client) = &lease.0.transport else {
            unreachable!();
        };
        assert!(!client.reader.is_finished());
    }
}
