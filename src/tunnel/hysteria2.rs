mod hop;
mod obfs;

use std::{
    collections::HashMap,
    future::{Future, pending},
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hyper::{Request, body::Bytes, header::HeaderValue};
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, EndpointConfig, RecvStream, Runtime, TokioRuntime,
    TransportConfig, crypto::rustls::QuicClientConfig,
};
use rand::{Rng, distr::Alphanumeric};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::AbortHandle,
};

use super::{
    Target, quic,
    udp_fragments::{Fragment, Reassembly},
};
pub(crate) use hop::PortHopping;
pub(crate) use obfs::Obfuscation;

const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;
const MAX_DATAGRAM: usize = 4096;
const DEFAULT_UDP_MTU: usize = 1197;
const RECEIVE_QUEUE: usize = 64;

type Receivers = Mutex<HashMap<u32, mpsc::Sender<Bytes>>>;

pub(crate) struct Client {
    config: quinn::ClientConfig,
    session: AsyncMutex<Option<Arc<Session>>>,
    udp_mtu: usize,
    obfuscation: Option<Obfuscation>,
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
    pub fn new(tls: QuicClientConfig, udp_mtu: usize, obfuscation: Option<Obfuscation>) -> Self {
        let mut config = quinn::ClientConfig::new(Arc::new(tls));
        let mut transport = TransportConfig::default();
        transport
            .stream_receive_window((8 * 1024 * 1024u32).into())
            .receive_window((20 * 1024 * 1024u32).into())
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        config.transport_config(Arc::new(transport));
        Self {
            config,
            session: AsyncMutex::new(None),
            udp_mtu: if udp_mtu == 0 {
                DEFAULT_UDP_MTU
            } else {
                udp_mtu
            },
            obfuscation,
        }
    }

    pub async fn session(
        &self,
        addresses: impl Future<
            Output = io::Result<impl Iterator<Item = (SocketAddr, Option<PortHopping>)>>,
        >,
        server_name: &str,
        password: &HeaderValue,
    ) -> io::Result<Arc<Session>> {
        let mut current = self.session.lock().await;
        if let Some(session) = current.as_ref()
            && session.connection.close_reason().is_none()
        {
            return Ok(Arc::clone(session));
        }
        let mut failure = io::ErrorKind::AddrNotAvailable.into();
        for (address, hopping) in addresses.await? {
            match self
                .authenticate(address, server_name, password, hopping)
                .await
            {
                Ok(session) => return Ok(Arc::clone(current.insert(Arc::new(session)))),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn authenticate(
        &self,
        address: SocketAddr,
        server_name: &str,
        password: &HeaderValue,
        hopping: Option<PortHopping>,
    ) -> io::Result<Session> {
        let (endpoint, hopping_socket) = self.endpoint(address, hopping)?;
        let (endpoint, connection) =
            quic::connect_endpoint(endpoint, &self.config, address, server_name).await?;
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
            .header("hysteria-cc-rx", "0")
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
                        "Hysteria2 authentication failed with HTTP {}",
                        response.status()
                    ),
                ));
            }
            Ok(response.headers().get("hysteria-udp").is_some_and(|value| {
                matches!(
                    value.as_bytes(),
                    b"true" | b"True" | b"TRUE" | b"t" | b"T" | b"1"
                )
            }))
        };
        let udp = tokio::select! {
            result = authorize => result?,
            error = driver.wait_idle() => return Err(io::Error::other(error)),
        };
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
    ) -> io::Result<(Endpoint, Option<Arc<hop::Socket>>)> {
        if hopping.is_none() && self.obfuscation.is_none() {
            return Ok((Endpoint::client(quic::bind_address(address))?, None));
        }
        let socket = UdpSocket::bind(quic::bind_address(address))?;
        socket.set_nonblocking(true)?;
        let runtime = Arc::new(TokioRuntime);
        let mut socket = runtime.wrap_udp_socket(socket)?;
        let hopping = hopping
            .map(|hopping| Arc::new(hop::Socket::new(Arc::clone(&socket), address, hopping)));
        if let Some(hopping) = &hopping {
            socket = Arc::clone(hopping) as Arc<dyn AsyncUdpSocket>;
        }
        if let Some(obfuscation) = &self.obfuscation {
            socket = obfuscation.wrap(socket, address);
        }
        let endpoint =
            Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)?;
        Ok((endpoint, hopping))
    }
}

impl Session {
    pub fn remote_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub async fn connect(self: &Arc<Self>, target: &Target) -> io::Result<quic::Stream> {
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
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        send.write_all(&request).await.map_err(io::Error::from)?;
        Ok(quic::Stream::new(
            send,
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
        if payload.len() > MAX_DATAGRAM {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(&self.id.to_be_bytes());
        self.next_packet = self.next_packet.wrapping_add(1);
        header.extend_from_slice(&self.next_packet.to_be_bytes());
        header.extend_from_slice(&[0, 1]);
        write_string(&mut header, address.to_string().as_bytes());
        let connection = &self.session.connection;
        let maximum = connection
            .max_datagram_size()
            .ok_or(io::ErrorKind::BrokenPipe)?;
        let capacity = maximum
            .min(self.session.udp_mtu)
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

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        while let Some(frame) = self.receiver.recv().await {
            let Some(fragment) = parse_datagram(frame) else {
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

fn parse_datagram(frame: Bytes) -> Option<Fragment> {
    let id = u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?);
    let index = usize::from(*frame.get(6)?);
    let count = usize::from(*frame.get(7)?);
    let start = 8 + varint_width(*frame.get(8)?);
    let length = usize::try_from(decode_varint(frame.get(8..start)?)).ok()?;
    if length > MAX_ADDRESS {
        return None;
    }
    let end = start + length;
    let address: SocketAddr = std::str::from_utf8(frame.get(start..end)?)
        .ok()?
        .parse()
        .ok()?;
    Some(Fragment {
        packet: id,
        index,
        count,
        source: Some(SocketAddr::new(address.ip().to_canonical(), address.port())),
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

async fn read_string(stream: &mut RecvStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 8];
    prefix[0] = stream.read_u8().await?;
    let length = varint_width(prefix[0]);
    AsyncReadExt::read_exact(stream, &mut prefix[1..length]).await?;
    let size = decode_varint(&prefix[..length]);
    if size > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = vec![0; size as usize];
    AsyncReadExt::read_exact(stream, &mut value).await?;
    Ok(value)
}

fn varint_width(first: u8) -> usize {
    1 << (first >> 6)
}

fn decode_varint(bytes: &[u8]) -> u64 {
    bytes[1..]
        .iter()
        .fold(u64::from(bytes[0] & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        })
}
