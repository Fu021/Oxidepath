pub(super) mod brutal;
pub(super) mod hop;
mod obfs;
pub(crate) mod realm;
pub(crate) mod server;

use std::{
    collections::HashMap,
    future::{Future, pending},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hyper::{Request, body::Bytes, header::HeaderValue};
use quinn::{AsyncUdpSocket, Connection, Endpoint, RecvStream, Runtime, TokioRuntime, VarInt};
use rand::{Rng, distr::Alphanumeric};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc, watch},
    task::AbortHandle,
    time::{Instant, timeout_at},
};

use super::{
    Target, go_error,
    opening::Opening,
    quic,
    udp_fragments::{Fragment, Reassembly},
};
use crate::{outbound::Dialing, tunnel::bbr};
pub(crate) use hop::PortHopping;
pub(crate) use obfs::Obfuscation;

const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;
const MAX_DATAGRAM: usize = 4096;
const DEFAULT_UDP_MTU: usize = 1197;
const RECEIVE_QUEUE: usize = 64;
const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const DEFAULT_CONNECTION_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;

type Receivers = Mutex<HashMap<u32, mpsc::Sender<Bytes>>>;

pub(crate) struct Client {
    state: AsyncMutex<SessionState>,
    handshake_timeout: Option<Duration>,
}

#[derive(Default)]
enum SessionState {
    #[default]
    Idle,
    Connected(Arc<Session>),
    Handshaking(Handshake),
}

type HandshakeResult = Result<Arc<Session>, Arc<io::Error>>;

struct Handshake {
    result: watch::Receiver<Option<HandshakeResult>>,
    task: AbortHandle,
}

#[derive(Debug)]
struct HandshakeTimeout;

impl std::fmt::Display for HandshakeTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("context deadline exceeded")
    }
}

impl std::error::Error for HandshakeTimeout {}

pub(crate) struct Dialer {
    udp_mtu: usize,
    obfuscation: Option<Obfuscation>,
    upload: u64,
    download: u64,
    congestion_window: i64,
    bbr_profile: bbr::Profile,
    windows: ReceiveWindows,
    dialing: Dialing,
}

pub(crate) struct ReceiveWindows {
    stream: VarInt,
    connection: VarInt,
    max_stream: VarInt,
    max_connection: VarInt,
}

impl ReceiveWindows {
    pub fn new(stream: u64, connection: u64, max_stream: u64, max_connection: u64) -> Self {
        fn window(value: u64, default: u32) -> VarInt {
            if value == 0 {
                default.into()
            } else {
                VarInt::from_u64(value).unwrap_or(VarInt::MAX)
            }
        }

        Self {
            stream: window(stream, DEFAULT_STREAM_RECEIVE_WINDOW),
            connection: window(connection, DEFAULT_CONNECTION_RECEIVE_WINDOW),
            max_stream: window(max_stream, DEFAULT_STREAM_RECEIVE_WINDOW),
            max_connection: window(max_connection, DEFAULT_CONNECTION_RECEIVE_WINDOW),
        }
    }
}

pub(crate) struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    driver: AbortHandle,
    receivers: Arc<Receivers>,
    next_id: AtomicU32,
    udp: bool,
    udp_mtu: usize,
}

enum ReceiveStream {
    Response(Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>),
    Data(RecvStream),
    Failed,
}

pub(crate) struct Association {
    session: Arc<Session>,
    id: u32,
    next_packet: u16,
    receiver: mpsc::Receiver<Bytes>,
    fragments: Reassembly,
}

impl Client {
    pub fn new(handshake_timeout: Option<Duration>) -> Self {
        Self {
            state: AsyncMutex::default(),
            handshake_timeout,
        }
    }

    pub async fn session<Dial>(&self, dial: impl FnOnce() -> Dial) -> io::Result<Arc<Session>>
    where
        Dial: Future<Output = io::Result<Session>> + Send + 'static,
    {
        let mut state = self.state.lock().await;
        match &*state {
            SessionState::Connected(session) if session.connection.close_reason().is_none() => {
                return Ok(Arc::clone(session));
            }
            SessionState::Handshaking(handshake) => {
                let (completed, running) = {
                    let result = handshake.result.borrow();
                    (result.clone(), handshake.result.has_changed().is_ok())
                };
                if let Some(Ok(session)) = completed {
                    if session.connection.close_reason().is_none() {
                        *state = SessionState::Connected(Arc::clone(&session));
                        return Ok(session);
                    }
                } else if completed.is_none() && running {
                    let result = handshake.result.clone();
                    drop(state);
                    return wait_for_handshake(result).await;
                }
            }
            _ => {}
        }

        let Some(handshake_timeout) = self.handshake_timeout else {
            let session = Arc::new(dial().await?);
            *state = SessionState::Connected(Arc::clone(&session));
            return Ok(session);
        };
        let (complete, result) = watch::channel(None);
        let deadline = Instant::now() + handshake_timeout;
        let dial = super::inherit_dialer_path(dial());
        let task = tokio::spawn(async move {
            let result = match timeout_at(deadline, dial).await {
                Ok(result) => result.map_err(|error| go_error::socket_error(error, None)),
                Err(_) => Err(handshake_timeout_error()),
            };
            let _ = complete.send(Some(result.map(Arc::new).map_err(Arc::new)));
        });
        *state = SessionState::Handshaking(Handshake {
            result: result.clone(),
            task: task.abort_handle(),
        });
        drop(state);
        wait_for_handshake(result).await
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn wait_for_handshake(
    mut result: watch::Receiver<Option<HandshakeResult>>,
) -> io::Result<Arc<Session>> {
    let completed = result
        .wait_for(Option::is_some)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
    match completed.as_ref().unwrap() {
        Ok(session) => Ok(Arc::clone(session)),
        Err(error) if is_handshake_timeout(error) => Err(handshake_timeout_error()),
        Err(error) => Err(io::Error::new(error.kind(), Arc::clone(error))),
    }
}

fn handshake_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, HandshakeTimeout)
}

fn is_handshake_timeout(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<HandshakeTimeout>())
}

pub(crate) async fn retry_handshake<Value, Attempt>(
    attempt: impl Fn() -> Attempt,
) -> io::Result<Value>
where
    Attempt: Future<Output = io::Result<Value>>,
{
    super::retry_dial(attempt, is_handshake_timeout, None).await
}

impl Dialer {
    pub fn new(
        udp_mtu: usize,
        obfuscation: Option<Obfuscation>,
        upload: u64,
        download: u64,
        congestion_window: i64,
        bbr_profile: bbr::Profile,
        windows: ReceiveWindows,
    ) -> Self {
        Self {
            udp_mtu: if udp_mtu == 0 {
                DEFAULT_UDP_MTU
            } else {
                udp_mtu
            },
            obfuscation,
            upload,
            download,
            congestion_window,
            bbr_profile,
            windows,
            dialing: Dialing::default(),
        }
    }

    pub fn with_dialing(self, dialing: Dialing) -> Self {
        Self { dialing, ..self }
    }

    pub fn dialing(&self) -> &Dialing {
        &self.dialing
    }

    pub async fn connect<Open>(
        &self,
        addresses: impl Iterator<Item = (SocketAddr, Option<PortHopping>)>,
        config: &quinn::ClientConfig,
        server_name: &str,
        password: &HeaderValue,
        socket: impl Fn(SocketAddr) -> Open + Send + Sync,
    ) -> io::Result<Session>
    where
        Open: Future<Output = io::Result<Option<Arc<dyn AsyncUdpSocket>>>> + Send,
    {
        let mut failure = io::ErrorKind::AddrNotAvailable.into();
        for (address, hopping) in addresses {
            let result = async {
                let relay = socket(address).await?;
                self.authenticate(config, address, server_name, password, hopping, relay)
                    .await
            };
            match result.await {
                Ok(session) => return Ok(session),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn authenticate(
        &self,
        config: &quinn::ClientConfig,
        address: SocketAddr,
        server_name: &str,
        password: &HeaderValue,
        hopping: Option<PortHopping>,
        relay: Option<Arc<dyn AsyncUdpSocket>>,
    ) -> io::Result<Session> {
        let bandwidth = Arc::new(brutal::Bandwidth::new(
            self.congestion_window,
            self.bbr_profile,
        ));
        let mut config = config.clone();
        let mut transport = quic::datagram_transport();
        transport
            .stream_receive_window(self.windows.stream)
            .receive_window(self.windows.connection)
            .receive_window_limits(
                self.windows.max_stream,
                self.windows.max_connection,
                std::time::Instant::now,
            )
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .congestion_controller_factory(bandwidth.clone());
        config.transport_config(Arc::new(transport));
        let pacing = (self.upload != 0).then(|| Arc::clone(&bandwidth));
        let (endpoint, hopping_socket) = self.endpoint(address, hopping, pacing, relay)?;
        let (endpoint, connection) =
            quic::connect_endpoint(endpoint, &config, address, server_name).await?;
        let hop_loop = async move {
            match hopping_socket {
                Some(socket) => socket.hop().await,
                None => pending::<()>().await,
            }
        };
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(io::Error::other)?;
        let request = Request::post("https://hysteria/auth")
            .header("hysteria-auth", password)
            .header("hysteria-cc-rx", self.download)
            .header("hysteria-padding", padding(256..2048))
            .body(())
            .map_err(io::Error::other)?;
        let authorize = async {
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(io::Error::other)?;
            stream.finish().await.map_err(io::Error::other)?;
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            if response.status().as_u16() != 233 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "authentication failed, status code: {}",
                        response.status().as_u16()
                    ),
                ));
            }
            let udp = response.headers().get("hysteria-udp").is_some_and(|value| {
                matches!(
                    value.as_bytes(),
                    b"true" | b"True" | b"TRUE" | b"t" | b"T" | b"1"
                )
            });
            Ok((
                udp,
                negotiated_upload(self.upload, response.headers().get("hysteria-cc-rx")),
            ))
        };
        let authorized = tokio::select! {
            result = authorize => result,
            error = driver.wait_idle() => Err(io::Error::other(error)),
        };
        // 先于 `h3` 关闭，免得它附上自己的原因文字。
        let (udp, upload) =
            authorized.inspect_err(|_| connection.close(quinn::VarInt::from_u32(0), b""))?;
        bandwidth.finish_authentication(upload);
        let receivers = Arc::<Receivers>::default();
        let driver = {
            let connection = connection.clone();
            let receivers = Arc::clone(&receivers);
            tokio::spawn(async move {
                let _sender = sender;
                tokio::select! {
                    _ = driver.wait_idle() => {},
                    _ = dispatch(&connection, &receivers), if udp => {},
                    _ = hop_loop => {},
                }
                connection.close(quinn::VarInt::from_u32(0), b"");
                receivers.lock().unwrap().clear();
            })
            .abort_handle()
        };
        Ok(Session {
            _endpoint: endpoint,
            connection,
            driver,
            receivers,
            next_id: AtomicU32::new(0),
            udp,
            udp_mtu: self.udp_mtu,
        })
    }

    fn endpoint(
        &self,
        address: SocketAddr,
        hopping: Option<PortHopping>,
        bandwidth: Option<Arc<brutal::Bandwidth>>,
        relay: Option<Arc<dyn AsyncUdpSocket>>,
    ) -> io::Result<(Endpoint, Option<Arc<hop::Socket>>)> {
        if hopping.is_none() && self.obfuscation.is_none() && bandwidth.is_none() && relay.is_none()
        {
            return Ok((
                quic::client_endpoint_with(address, self.dialing.socket_options())?,
                None,
            ));
        }
        let config = match &relay {
            Some(_) => quinn::EndpointConfig::default(),
            None => quic::endpoint_config(self.dialing.socket_options()),
        };
        let mut socket = if let Some(socket) = relay {
            if hopping.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Hysteria2 port hopping through a dialer proxy",
                ));
            }
            socket
        } else {
            let socket = quic::udp_socket_with(address, self.dialing.socket_options())?;
            socket.set_nonblocking(true)?;
            TokioRuntime.wrap_udp_socket(socket)?
        };
        let hopping = hopping
            .map(|hopping| Arc::new(hop::Socket::new(Arc::clone(&socket), address, hopping)));
        if let Some(hopping) = &hopping {
            socket = Arc::clone(hopping) as Arc<dyn AsyncUdpSocket>;
        }
        if let Some(obfuscation) = &self.obfuscation {
            socket = obfuscation.wrap(socket, Some(address));
        }
        if let Some(bandwidth) = bandwidth {
            socket = brutal::Socket::wrap(socket, bandwidth);
        }
        let endpoint = quic::wrapped_endpoint(config, socket)?;
        Ok((endpoint, hopping))
    }
}

fn negotiated_upload(upload: u64, receiver: Option<&HeaderValue>) -> u64 {
    if receiver.is_some_and(|value| value.as_bytes() == b"auto") {
        return 0;
    }
    let limit = receiver
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            if value.bytes().all(|byte| byte.is_ascii_digit()) && !value.is_empty() {
                Some(value.parse::<u64>().unwrap_or(u64::MAX))
            } else {
                None
            }
        })
        .filter(|&limit| limit != 0);
    limit.map_or(upload, |limit| limit.min(upload))
}

impl Session {
    pub fn remote_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    /// 请求与首段数据合并发出，见 [`Opening`]。
    pub async fn connect(
        self: &Arc<Self>,
        target: &Target,
    ) -> io::Result<quic::Stream<Opening<quinn::SendStream>>> {
        let address = if target.host.contains(':') {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        };
        if address.len() > MAX_ADDRESS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut request = vec![0x44, 0x01];
        write_string(&mut request, address.as_bytes());
        write_string(&mut request, padding(64..512).as_bytes());
        let (send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        Ok(quic::Stream::new(
            Opening::new(send, request),
            ReceiveStream::Response(Box::pin(read_response(receive))),
            Arc::clone(self) as Arc<dyn Send + Sync>,
        ))
    }

    pub fn associate(self: &Arc<Self>) -> io::Result<Association> {
        let mut receivers = self.receivers.lock().unwrap();
        if !self.udp || self.connection.max_datagram_size().is_none() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if receivers.contains_key(&id) {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let (sender, receiver) = mpsc::channel(RECEIVE_QUEUE);
        receivers.insert(id, sender);
        Ok(Association {
            session: Arc::clone(self),
            id,
            next_packet: 0,
            receiver,
            fragments: Reassembly::new(MAX_DATAGRAM),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

impl AsyncRead for ReceiveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Self::Response(response) = &mut *self {
            match std::task::ready!(response.as_mut().poll(context)) {
                Ok(stream) => *self = Self::Data(stream),
                Err(error) => {
                    *self = Self::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match &mut *self {
            Self::Data(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Failed => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            Self::Response(_) => unreachable!(),
        }
    }
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.next_packet = self.next_packet.wrapping_add(1);
        send_datagram(
            &self.session.connection,
            self.id,
            self.next_packet,
            self.session.udp_mtu,
            &address.to_string(),
            payload,
        )
        .await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        while let Some(frame) = self.receiver.recv().await {
            let Some(fragment) = parse_datagram(frame, |address| {
                let address = address.parse::<SocketAddr>().ok()?;
                Some(SocketAddr::new(address.ip().to_canonical(), address.port()))
            }) else {
                continue;
            };
            if let Some(packet) = self.fragments.receive(fragment) {
                return Ok(packet);
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.session.receivers.lock().unwrap().remove(&self.id);
    }
}

async fn dispatch(connection: &Connection, receivers: &Receivers) {
    while let Ok(packet) = connection.read_datagram().await {
        let Some(id) = packet
            .get(..4)
            .map(|bytes| u32::from_be_bytes(bytes.try_into().unwrap()))
        else {
            continue;
        };
        if let Some(sender) = receivers.lock().unwrap().get(&id) {
            let _ = sender.try_send(packet);
        }
    }
}

async fn send_datagram(
    connection: &Connection,
    session: u32,
    id: u16,
    mtu: usize,
    address: &str,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_DATAGRAM || address.len() > MAX_ADDRESS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(&session.to_be_bytes());
    header.extend_from_slice(&id.to_be_bytes());
    header.extend_from_slice(&[0, 1]);
    write_string(&mut header, address.as_bytes());
    let maximum = connection
        .max_datagram_size()
        .ok_or(io::ErrorKind::BrokenPipe)?;
    let capacity = maximum
        .min(mtu)
        .checked_sub(header.len())
        .filter(|size| *size != 0)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let count = payload.len().div_ceil(capacity).max(1);
    header[7] = u8::try_from(count).map_err(|_| io::ErrorKind::InvalidInput)?;
    for index in 0..count {
        header[6] = index as u8;
        let start = index * capacity;
        let part = &payload[start..(start + capacity).min(payload.len())];
        let mut packet = Vec::with_capacity(header.len() + part.len());
        packet.extend_from_slice(&header);
        packet.extend_from_slice(part);
        connection
            .send_datagram_wait(packet.into())
            .await
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn parse_datagram<Address>(
    frame: Bytes,
    parse_address: impl FnOnce(&str) -> Option<Address>,
) -> Option<Fragment<Address>> {
    let id = u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?);
    let index = usize::from(*frame.get(6)?);
    let count = usize::from(*frame.get(7)?);
    let start = 8 + varint_width(*frame.get(8)?);
    let length = usize::try_from(decode_varint(frame.get(8..start)?)).ok()?;
    if length > MAX_ADDRESS {
        return None;
    }
    let end = start + length;
    let address = parse_address(std::str::from_utf8(frame.get(start..end)?).ok()?)?;
    Some(Fragment {
        packet: id,
        index,
        count,
        source: Some(address),
        payload: frame.slice(end..),
    })
}

fn padding(range: std::ops::Range<usize>) -> String {
    let mut rng = rand::rng();
    let length = rng.random_range(range);
    rng.sample_iter(Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

fn write_string(output: &mut Vec<u8>, value: &[u8]) {
    let length = value.len() as u16;
    if length < 64 {
        output.push(length as u8);
    } else {
        output.extend_from_slice(&(length | 0x4000).to_be_bytes());
    }
    output.extend_from_slice(value);
}

async fn read_response(mut receive: RecvStream) -> io::Result<RecvStream> {
    let status = receive.read_u8().await?;
    let message = read_string(&mut receive, MAX_MESSAGE).await?;
    read_string(&mut receive, MAX_PADDING).await?;
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "Hysteria2 target rejected: {}",
                String::from_utf8_lossy(&message)
            ),
        ));
    }
    Ok(receive)
}

async fn read_varint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let mut prefix = [0; 8];
    prefix[0] = stream.read_u8().await?;
    let length = varint_width(prefix[0]);
    AsyncReadExt::read_exact(stream, &mut prefix[1..length]).await?;
    Ok(decode_varint(&prefix[..length]))
}

async fn read_string(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let size = read_varint(stream).await?;
    if size > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = vec![0; size as usize];
    AsyncReadExt::read_exact(stream, &mut value).await?;
    Ok(value)
}

pub(crate) fn varint_width(first: u8) -> usize {
    1 << (first >> 6)
}

pub(crate) fn decode_varint(bytes: &[u8]) -> u64 {
    bytes[1..]
        .iter()
        .fold(u64::from(bytes[0] & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_handshake_keeps_the_callers_dialer_path() {
        use crate::tunnel::{check_dialer_cycle, with_dialer_path};
        for timeout in [None, Some(Duration::from_secs(2))] {
            let client = Client::new(timeout);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let dial = client.session(|| async move {
                tx.send((
                    check_dialer_cycle("earlier").is_err(),
                    check_dialer_cycle("other").is_ok(),
                ))
                .unwrap();
                Err(io::ErrorKind::ConnectionRefused.into())
            });
            assert!(with_dialer_path("earlier", dial).await.is_err());
            assert_eq!(rx.await.unwrap(), (true, true));
            assert!(check_dialer_cycle("earlier").is_ok());
        }
    }
}
