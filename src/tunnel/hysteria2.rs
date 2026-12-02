use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use hyper::{Request, body::Bytes, header::HeaderValue};
use lru::LruCache;
use quinn::{
    Connection, Endpoint, RecvStream, SendStream, TransportConfig, crypto::rustls::QuicClientConfig,
};
use rand::{Rng, distr::Alphanumeric};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, mpsc},
    task::AbortHandle,
};

use super::Target;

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

pub(crate) struct TcpStream {
    send: SendStream,
    receive: ReceiveStream,
    _session: Arc<Session>,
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
    fragments: LruCache<u16, Fragments>,
}

struct Fragments {
    source: SocketAddr,
    parts: Vec<Option<Bytes>>,
    remaining: usize,
    size: usize,
}

impl Client {
    pub fn new(tls: QuicClientConfig, udp_mtu: usize) -> Self {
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
        }
    }

    pub async fn session(
        &self,
        addresses: impl Future<Output = io::Result<impl Iterator<Item = SocketAddr>>>,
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
        for address in addresses.await? {
            match self.authenticate(address, server_name, password).await {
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
    ) -> io::Result<Session> {
        let bind = if address.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let mut endpoint = Endpoint::client(bind)?;
        endpoint.set_default_client_config(self.config.clone());
        let connection = endpoint
            .connect(address, server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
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
                if udp {
                    tokio::select! {
                        _ = driver.wait_idle() => {},
                        _ = dispatch(&connection, &receivers) => {},
                    }
                } else {
                    driver.wait_idle().await;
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
}

impl Session {
    pub fn remote_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub async fn connect(self: &Arc<Self>, target: &Target) -> io::Result<TcpStream> {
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
        Ok(TcpStream {
            send,
            receive: ReceiveStream::Response(Box::pin(read_response(receive))),
            _session: Arc::clone(self),
        })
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
            fragments: LruCache::new(NonZeroUsize::new(16).unwrap()),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let ReceiveStream::Response(response) = &mut self.receive {
            match std::task::ready!(response.as_mut().poll(context)) {
                Ok(stream) => self.receive = ReceiveStream::Data(stream),
                Err(error) => {
                    self.receive = ReceiveStream::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match &mut self.receive {
            ReceiveStream::Data(stream) => Pin::new(stream).poll_read(context, buffer),
            ReceiveStream::Failed => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            ReceiveStream::Response(_) => unreachable!(),
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(context)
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
            let Some((id, index, count, source, offset)) = parse_datagram(&frame) else {
                continue;
            };
            let payload = frame.slice(offset..);
            if payload.len() > MAX_DATAGRAM {
                continue;
            }
            if count == 1 {
                return Ok((source, payload.to_vec()));
            }
            let fragments = self.fragments.get_or_insert_mut(id, || Fragments {
                source,
                parts: vec![None; count],
                remaining: count,
                size: 0,
            });
            if fragments.source != source || fragments.parts.len() != count {
                continue;
            }
            if fragments.parts[index].is_some() {
                continue;
            }
            fragments.size += payload.len();
            if fragments.size > MAX_DATAGRAM {
                self.fragments.pop(&id);
                continue;
            }
            fragments.parts[index] = Some(payload);
            fragments.remaining -= 1;
            if fragments.remaining == 0 {
                let fragments = self.fragments.pop(&id).unwrap();
                let mut payload = Vec::with_capacity(fragments.size);
                for part in fragments.parts.into_iter().flatten() {
                    payload.extend_from_slice(&part);
                }
                return Ok((source, payload));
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

fn parse_datagram(frame: &[u8]) -> Option<(u16, usize, usize, SocketAddr, usize)> {
    let id = u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?);
    let index = usize::from(*frame.get(6)?);
    let count = usize::from(*frame.get(7)?);
    if index >= count {
        return None;
    }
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
    Some((
        id,
        index,
        count,
        SocketAddr::new(address.ip().to_canonical(), address.port()),
        end,
    ))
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
