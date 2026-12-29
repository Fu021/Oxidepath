#[cfg(any(target_os = "linux", target_os = "android"))]
mod faketcp;
mod hop;
mod obfs;

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

use hyper::body::Bytes;
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, RecvStream, Runtime, SendStream,
    TokioRuntime, VarInt,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::AbortHandle,
    time::timeout,
};

use crate::outbound::Dialing;
use crate::tunnel::{Target, bbr, hysteria2::brutal, quic, udp_fragments::Fragment};
pub(crate) use hop::PortHopping;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_WINDOW: u32 = 15 * 1024 * 1024;
const CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;
pub(crate) const FAKE_TCP: &str = "faketcp";
const MAX_UDP: usize = 65507;
const DATAGRAM_QUEUE: usize = 64;

type Receivers = Mutex<HashMap<u32, mpsc::Sender<Fragment>>>;

pub(crate) struct Client(AsyncMutex<Option<Arc<Session>>>);

impl Client {
    pub fn new() -> Self {
        Self(AsyncMutex::new(None))
    }

    pub async fn session(
        &self,
        connect: impl Future<Output = io::Result<Session>>,
    ) -> io::Result<Arc<Session>> {
        let mut active = self.0.lock().await;
        if let Some(session) = active
            .as_ref()
            .filter(|session| session.connection.close_reason().is_none())
        {
            return Ok(session.clone());
        }
        let session = Arc::new(timeout(HANDSHAKE_TIMEOUT, connect).await??);
        *active = Some(session.clone());
        Ok(session)
    }
}

pub(crate) struct Options {
    pub obfs: String,
    pub protocol: String,
    pub upload: u64,
    pub download: u64,
    pub stream_window: i64,
    pub connection_window: i64,
    pub disable_mtu: bool,
    pub fast_open: bool,
    pub dialing: Dialing,
}

pub(crate) struct Dialer {
    protocol: String,
    obfuscation: Option<obfs::Obfuscation>,
    upload: u64,
    download: u64,
    stream_window: VarInt,
    connection_window: VarInt,
    default_windows: bool,
    disable_mtu: bool,
    fast_open: bool,
    dialing: Dialing,
}

impl Dialer {
    pub(crate) fn new(options: Options) -> Self {
        fn window(value: i64, default: u32) -> VarInt {
            match value {
                0 => default.into(),
                value => VarInt::from_u64(value as u64).unwrap_or(VarInt::MAX),
            }
        }
        let default_windows = options.connection_window == 0;
        let stream_window = if default_windows {
            (STREAM_WINDOW / 10).into()
        } else {
            window(options.stream_window, STREAM_WINDOW)
        };
        let obfuscation =
            obfs::Obfuscation::new(options.obfs.as_bytes(), options.protocol == "wechat-video");
        Self {
            protocol: options.protocol,
            obfuscation,
            upload: options.upload,
            download: options.download,
            stream_window,
            connection_window: if default_windows {
                (CONNECTION_WINDOW / 10).into()
            } else {
                window(options.connection_window, CONNECTION_WINDOW)
            },
            default_windows,
            disable_mtu: options.disable_mtu,
            fast_open: options.fast_open,
            dialing: options.dialing,
        }
    }

    pub(crate) fn dialing(&self) -> &Dialing {
        &self.dialing
    }

    pub(crate) fn protocol(&self) -> &str {
        &self.protocol
    }

    pub(crate) async fn connect(
        &self,
        address: SocketAddr,
        mut config: ClientConfig,
        server_name: &str,
        auth: &[u8],
        relay: Option<Arc<dyn AsyncUdpSocket>>,
    ) -> io::Result<Session> {
        let supported = matches!(self.protocol.as_str(), "udp" | "wechat-video")
            || self.protocol == FAKE_TCP && cfg!(any(target_os = "linux", target_os = "android"));
        if !supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported Hysteria transport {:?}", self.protocol),
            ));
        }
        let bandwidth = Arc::new(brutal::Bandwidth::new(0, bbr::Profile::Standard));
        let mut transport = quic::datagram_transport();
        transport
            .stream_receive_window(self.stream_window)
            .receive_window(self.connection_window)
            .receive_window_limits(
                if self.default_windows {
                    STREAM_WINDOW.into()
                } else {
                    self.stream_window
                },
                if self.default_windows {
                    CONNECTION_WINDOW.into()
                } else {
                    self.connection_window
                },
                std::time::Instant::now,
            )
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .congestion_controller_factory(bandwidth.clone());
        if self.disable_mtu {
            transport.mtu_discovery_config(None);
        }
        config.transport_config(Arc::new(transport));
        let endpoint = match &relay {
            Some(_) => quinn::EndpointConfig::default(),
            None => quic::endpoint_config(self.dialing.socket_options()),
        };
        let mut socket = match relay {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            _ if self.protocol == FAKE_TCP => {
                faketcp::open(address, self.dialing.socket_options()).await?
            }
            Some(socket) => socket,
            None => {
                let socket = quic::udp_socket_with(address, self.dialing.socket_options())?;
                socket.set_nonblocking(true)?;
                TokioRuntime.wrap_udp_socket(socket)?
            }
        };
        if let Some(obfuscation) = &self.obfuscation {
            socket = obfuscation.wrap(socket);
        }
        let endpoint =
            quic::wrapped_endpoint(endpoint, brutal::Socket::wrap(socket, bandwidth.clone()))?;
        let (endpoint, connection) =
            quic::connect_endpoint(endpoint, &config, address, server_name).await?;
        let peer_download = match self.authenticate(&connection, auth).await {
            Ok(Ok(rate)) => rate,
            Ok(Err(message)) => {
                connection.close(2u32.into(), b"auth error");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Hysteria authentication failed: {message}"),
                ));
            }
            Err(error) => {
                connection.close(1u32.into(), b"protocol error");
                return Err(error);
            }
        };
        bandwidth.finish_authentication(peer_download);
        let receivers = Arc::<Receivers>::default();
        let driver = {
            let connection = connection.clone();
            let receivers = receivers.clone();
            tokio::spawn(async move {
                dispatch(&connection, &receivers).await;
                receivers.lock().unwrap().clear();
                connection.close(0u32.into(), b"");
            })
            .abort_handle()
        };
        Ok(Session {
            _endpoint: endpoint,
            connection,
            driver,
            receivers,
            fast_open: self.fast_open,
        })
    }

    /// 返回对端声明的接收速率，或拒绝认证时给出的说明。
    async fn authenticate(
        &self,
        connection: &Connection,
        auth: &[u8],
    ) -> io::Result<Result<u64, String>> {
        let (mut send, mut receive) = connection.open_bi().await.map_err(io::Error::other)?;
        let mut hello = vec![3];
        hello.extend_from_slice(&self.upload.to_be_bytes());
        hello.extend_from_slice(&self.download.to_be_bytes());
        encode_bytes(&mut hello, auth)?;
        send.write_all(&hello).await?;
        let accepted = receive.read_u8().await? == 1;
        let _peer_upload = receive.read_u64().await?;
        let peer_download = receive.read_u64().await?;
        let message = read_bytes(&mut receive).await?;
        Ok(if accepted {
            Ok(peer_download)
        } else {
            Err(String::from_utf8_lossy(&message).into_owned())
        })
    }
}

pub(crate) struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    driver: AbortHandle,
    receivers: Arc<Receivers>,
    fast_open: bool,
}

impl Session {
    pub(crate) fn remote_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub(crate) async fn connect(self: &Arc<Self>, target: &Target) -> io::Result<quic::Stream> {
        let (send, receive) = self.request(Some(target)).await?;
        let session = self.clone() as Arc<dyn Send + Sync>;
        let reader = if self.fast_open {
            Response::Pending(Box::pin(async move {
                let mut receive = receive;
                read_response(&mut receive).await?;
                Ok(receive)
            }))
        } else {
            let mut receive = receive;
            read_response(&mut receive).await?;
            Response::Ready(receive)
        };
        Ok(quic::Stream::new(send, reader, session))
    }

    pub(crate) async fn associate(self: &Arc<Self>) -> io::Result<Association> {
        let (send, mut receive) = self.request(None).await?;
        let id = read_response(&mut receive).await?;
        let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
        self.receivers.lock().unwrap().insert(id, sender);
        Ok(Association {
            session: self.clone(),
            id,
            receiver,
            fragments: Defragger::default(),
            _send: send,
            receive,
            packet: 0,
        })
    }

    async fn request(&self, target: Option<&Target>) -> io::Result<(SendStream, RecvStream)> {
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        let mut request = vec![u8::from(target.is_none())];
        let (host, port) = target.map_or(("", 0), |target| (target.host.as_str(), target.port));
        encode_bytes(&mut request, host.as_bytes())?;
        request.extend_from_slice(&port.to_be_bytes());
        send.write_all(&request).await?;
        Ok((send, receive))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(0u32.into(), b"");
    }
}

type ResponseFuture = Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>;

enum Response {
    Pending(ResponseFuture),
    Ready(RecvStream),
    Failed,
}

impl AsyncRead for Response {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let state = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Self::Pending(response) = state {
            match ready!(response.as_mut().poll(cx)) {
                Ok(receive) => *state = Self::Ready(receive),
                Err(error) => {
                    *state = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match state {
            Self::Ready(receive) => Pin::new(receive).poll_read(cx, buffer),
            Self::Failed => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            Self::Pending(_) => unreachable!(),
        }
    }
}

async fn read_response(receive: &mut RecvStream) -> io::Result<u32> {
    let ok = receive.read_u8().await? == 1;
    let id = receive.read_u32().await?;
    let details = read_bytes(receive).await?;
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            String::from_utf8_lossy(&details).into_owned(),
        ));
    }
    Ok(id)
}

pub(crate) struct Association {
    session: Arc<Session>,
    id: u32,
    receiver: mpsc::Receiver<Fragment>,
    fragments: Defragger,
    _send: SendStream,
    receive: RecvStream,
    packet: u16,
}

impl Association {
    pub(crate) async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut prefix = self.id.to_be_bytes().to_vec();
        encode_bytes(&mut prefix, address.ip().to_string().as_bytes())?;
        prefix.extend_from_slice(&address.port().to_be_bytes());
        let capacity = self
            .session
            .connection
            .max_datagram_size()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .checked_sub(prefix.len() + 6)
            .filter(|capacity| *capacity > 0)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let count = u8::try_from(payload.len().div_ceil(capacity).max(1))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        self.packet = self.packet.wrapping_add(1).max(1);
        prefix.extend_from_slice(&self.packet.to_be_bytes());
        for index in 0..count {
            let start = usize::from(index) * capacity;
            let end = (start + capacity).min(payload.len());
            let mut frame = prefix.clone();
            frame.extend_from_slice(&[index, count]);
            encode_bytes(&mut frame, &payload[start..end])?;
            self.session
                .connection
                .send_datagram_wait(frame.into())
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    pub(crate) async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        let mut control = [0u8; 1];
        loop {
            let fragment = tokio::select! {
                fragment = self.receiver.recv() => fragment.ok_or(io::ErrorKind::BrokenPipe)?,
                result = self.receive.read(&mut control) => {
                    result?;
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            };
            if let Some(datagram) = self.fragments.feed(fragment) {
                return Ok(datagram);
            }
        }
    }
}

/// mihomo's Hysteria v1 `defragger`: one message at a time. A fragment with another message
/// ID, or since v1.19.35 another fragment count, starts over; the reassembled datagram keeps
/// the address of its last fragment.
#[derive(Default)]
struct Defragger {
    packet: u16,
    parts: Vec<Option<Bytes>>,
    received: usize,
}

impl Defragger {
    fn feed(&mut self, fragment: Fragment) -> Option<(SocketAddr, Vec<u8>)> {
        let source = fragment.source?;
        if fragment.count <= 1 {
            return Some((source, fragment.payload.to_vec()));
        }
        if fragment.index >= fragment.count {
            return None;
        }
        if fragment.packet != self.packet || fragment.count != self.parts.len() {
            self.packet = fragment.packet;
            self.parts = vec![None; fragment.count];
            self.received = 1;
            self.parts[fragment.index] = Some(fragment.payload);
        } else if self.parts[fragment.index].is_none() {
            self.parts[fragment.index] = Some(fragment.payload);
            self.received += 1;
            if self.received == self.parts.len() {
                let payload = self
                    .parts
                    .iter()
                    .flatten()
                    .fold(Vec::new(), |mut payload, part| {
                        payload.extend_from_slice(part);
                        payload
                    });
                return Some((source, payload));
            }
        }
        None
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.session.receivers.lock().unwrap().remove(&self.id);
    }
}

async fn dispatch(connection: &Connection, receivers: &Receivers) {
    while let Ok(packet) = connection.read_datagram().await {
        if let Some((id, fragment)) = decode_datagram(packet)
            && let Some(sender) = receivers.lock().unwrap().get(&id)
        {
            let _ = sender.try_send(fragment);
        }
    }
}

fn decode_datagram(frame: Bytes) -> Option<(u32, Fragment)> {
    let id = u32::from_be_bytes(frame.get(..4)?.try_into().ok()?);
    let host_length = usize::from(u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?));
    let header = 6 + host_length;
    let host: IpAddr = std::str::from_utf8(frame.get(6..header)?)
        .ok()?
        .parse()
        .ok()?;
    let port = u16::from_be_bytes(frame.get(header..header + 2)?.try_into().ok()?);
    let packet = u16::from_be_bytes(frame.get(header + 2..header + 4)?.try_into().ok()?);
    let index = usize::from(*frame.get(header + 4)?);
    let count = usize::from(*frame.get(header + 5)?);
    let length = usize::from(u16::from_be_bytes(
        frame.get(header + 6..header + 8)?.try_into().ok()?,
    ));
    let end = header + 8;
    if frame.len() != end + length {
        return None;
    }
    Some((
        id,
        Fragment {
            packet,
            index,
            count,
            source: Some(SocketAddr::new(host.to_canonical(), port)),
            payload: frame.slice(end..),
        },
    ))
}

fn encode_bytes(output: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let length = u16::try_from(value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

async fn read_bytes(receive: &mut RecvStream) -> io::Result<Vec<u8>> {
    let length = usize::from(receive.read_u16().await?);
    let mut output = vec![0; length];
    AsyncReadExt::read_exact(receive, &mut output).await?;
    Ok(output)
}
