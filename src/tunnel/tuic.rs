pub(crate) mod server;

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use hyper::body::Bytes;
use quinn::{Connection, Endpoint, RecvStream, congestion};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc},
    time::timeout,
};

use super::{
    Target, bbr, quic,
    udp_fragments::{Fragment, Reassembly},
    vless::{decode_packet_address, encode_packet_address},
};

/// 固定版关闭会话时使用的应用错误码。
const PROTOCOL_ERROR: u32 = 0xffff_fff0;
const VERSION_V4: u8 = 4;
const VERSION_V5: u8 = 5;
const AUTHENTICATE: u8 = 0;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const RESPONSE: u8 = 0xff;
const NO_ADDRESS: u8 = 255;
const PACKET_HEADER_V4: usize = 8;
const PACKET_HEADER_V5: usize = 10;
const MAX_IP_ADDRESS: usize = 19;
const MAX_UDP_PAYLOAD: usize = u16::MAX as usize;
/// What mihomo sets aside in a datagram for the packet header and an address.
pub(crate) const PACKET_OVERHEAD: usize = 27;
/// The largest datagram frame that mihomo announces or sends.
pub(crate) const MAX_DATAGRAM: usize = 1400;
const MAX_NATIVE_FRAGMENT: usize = MAX_DATAGRAM - PACKET_OVERHEAD;
const RECEIVE_QUEUE: usize = 64;
const MAX_PACKET_STREAMS: usize = 32;

const IDLE_POOL_TTL: Duration = Duration::from_secs(30 * 60);
const STREAM_RELEASE_DELAY: Duration = Duration::from_secs(5);

/// 出站、命名监听器及顶层 tuic-server 共用同一组选项，入口各自填入缺省值。
pub(crate) fn congestion_controller(
    name: &str,
    cwnd: i64,
    profile: &str,
) -> Arc<dyn congestion::ControllerFactory + Send + Sync> {
    // 固定版的 CUBIC 和 NewReno 都以 32 个初始 MTU 起步，不读取 cwnd。
    const LOSS_BASED_INITIAL_WINDOW: u64 = 32 * 1280;
    match name {
        // 旧版 bbr_meta_v1 仍使用现有 BBR 实现，与固定版的首轮窗口不同。
        "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => {
            Arc::new(bbr::Config::new(cwnd, bbr::Profile::named(profile)))
        }
        "new_reno" | "new-reno" => {
            let mut controller = congestion::NewRenoConfig::default();
            controller.initial_window(LOSS_BASED_INITIAL_WINDOW);
            Arc::new(controller)
        }
        _ => {
            let mut controller = congestion::CubicConfig::default();
            controller.initial_window(LOSS_BASED_INITIAL_WINDOW);
            Arc::new(controller)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    V4,
    V5,
}

impl Protocol {
    fn version(self) -> u8 {
        match self {
            Self::V4 => VERSION_V4,
            Self::V5 => VERSION_V5,
        }
    }
}

pub(crate) enum Auth {
    V4([u8; 32]),
    V5 { uuid: [u8; 16], password: String },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayMode {
    Native,
    Stream,
}

pub(crate) struct Client {
    tcp_sessions: AsyncMutex<Vec<Arc<Session>>>,
    udp_sessions: AsyncMutex<Vec<Arc<Session>>>,
    auth: Auth,
    mode: RelayMode,
    max_fragment: usize,
    request_timeout: Duration,
    max_open_streams: usize,
    reduce_rtt: bool,
}

pub(crate) struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    associations: Arc<Mutex<Associations>>,
    dissociate: mpsc::Sender<u16>,
    protocol: Protocol,
    mode: RelayMode,
    max_fragment: usize,
    request_timeout: Duration,
    open_streams: AtomicUsize,
    last_visited: Mutex<Instant>,
}

struct StreamGuard {
    session: Arc<Session>,
    delay: bool,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        release_stream(&self.session, self.delay);
    }
}

fn release_stream(session: &Arc<Session>, delay: bool) {
    if delay
        && !session.is_closed()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let session = Arc::clone(session);
        handle.spawn(async move {
            tokio::time::sleep(STREAM_RELEASE_DELAY).await;
            session.open_streams.fetch_sub(1, Ordering::Relaxed);
        });
        return;
    }
    session.open_streams.fetch_sub(1, Ordering::Relaxed);
}

#[derive(Default)]
struct Associations {
    next_id: u16,
    receivers: HashMap<u16, mpsc::Sender<Fragment>>,
}

pub(crate) struct Association {
    session: Arc<Session>,
    id: u16,
    next_packet: u16,
    receiver: mpsc::Receiver<Fragment>,
    fragments: Reassembly,
}

impl Client {
    pub fn new(
        auth: Auth,
        mode: RelayMode,
        max_fragment: usize,
        request_timeout: Duration,
        max_open_streams: usize,
        reduce_rtt: bool,
    ) -> Self {
        Self {
            tcp_sessions: AsyncMutex::new(Vec::new()),
            udp_sessions: AsyncMutex::new(Vec::new()),
            auth,
            mode,
            max_fragment: if max_fragment == 0 {
                MAX_NATIVE_FRAGMENT
            } else {
                max_fragment.min(MAX_NATIVE_FRAGMENT)
            },
            request_timeout,
            max_open_streams: max_open_streams.max(2),
            reduce_rtt,
        }
    }

    pub async fn session<Open>(
        &self,
        udp: bool,
        addresses: impl Future<Output = io::Result<impl Iterator<Item = SocketAddr>>>,
        server_name: &str,
        endpoint: impl Fn(SocketAddr) -> Open + Send + Sync,
    ) -> io::Result<Arc<Session>>
    where
        // Each new connection gets its client configuration with the endpoint, so ECH
        // configurations are fetched per dial like mihomo.
        Open: Future<Output = io::Result<(Endpoint, quinn::ClientConfig)>> + Send,
    {
        let pool = if udp {
            &self.udp_sessions
        } else {
            &self.tcp_sessions
        };
        let mut sessions = pool.lock().await;
        sessions.retain(|session| session.connection.close_reason().is_none());
        let now = Instant::now();
        let best = sessions
            .iter()
            .min_by_key(|session| session.open_streams.load(Ordering::Relaxed))
            .cloned();
        if let Some(best_session) = &best {
            sessions.retain(|session| {
                Arc::ptr_eq(session, best_session)
                    || session.open_streams.load(Ordering::Relaxed) > 0
                    || now.saturating_duration_since(*session.last_visited.lock().unwrap())
                        <= IDLE_POOL_TTL
            });
            // Match mihomo: openStreams + 1 < max_open_streams fits on this session.
            if best_session.open_streams.load(Ordering::Relaxed) + 1 < self.max_open_streams {
                *best_session.last_visited.lock().unwrap() = now;
                return Ok(Arc::clone(best_session));
            }
        }
        let mut failure = io::ErrorKind::AddrNotAvailable.into();
        for address in addresses.await? {
            let result = async {
                let (endpoint, config) = endpoint(address).await?;
                self.authenticate(endpoint, &config, address, server_name)
                    .await
            };
            match result.await {
                Ok(session) => {
                    let session = Arc::new(session);
                    sessions.push(Arc::clone(&session));
                    return Ok(session);
                }
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn authenticate(
        &self,
        endpoint: Endpoint,
        config: &quinn::ClientConfig,
        address: SocketAddr,
        server_name: &str,
    ) -> io::Result<Session> {
        let (connection, zero_rtt) = if self.reduce_rtt {
            let connecting = endpoint
                .connect_with(config.clone(), address, server_name)
                .map_err(io::Error::other)?;
            match connecting.into_0rtt() {
                Ok((conn, accepted)) => (conn, Some(accepted)),
                Err(connecting) => (connecting.await.map_err(io::Error::other)?, None),
            }
        } else {
            let (_, conn) =
                quic::connect_endpoint(endpoint.clone(), config, address, server_name).await?;
            (conn, None)
        };
        let protocol = match &self.auth {
            Auth::V4(token) => {
                let mut frame = [0; 34];
                frame[..2].copy_from_slice(&[VERSION_V4, AUTHENTICATE]);
                frame[2..].copy_from_slice(token);
                if let Some(accepted) = zero_rtt {
                    let early_ok = send_stream(&connection, &frame).await.is_ok();
                    if !accepted.await || !early_ok {
                        send_stream(&connection, &frame).await?;
                    }
                } else {
                    send_stream(&connection, &frame).await?;
                }
                Protocol::V4
            }
            Auth::V5 { uuid, password } => {
                if let Some(accepted) = zero_rtt {
                    let _ = accepted.await;
                }
                let mut token = [0; 32];
                connection
                    .export_keying_material(&mut token, uuid, password.as_bytes())
                    .map_err(|_| io::Error::other("failed to derive the TUIC session token"))?;
                let mut frame = [0; 50];
                frame[..2].copy_from_slice(&[VERSION_V5, AUTHENTICATE]);
                frame[2..18].copy_from_slice(uuid);
                frame[18..].copy_from_slice(&token);
                send_stream(&connection, &frame).await?;
                Protocol::V5
            }
        };
        let associations = Arc::<Mutex<Associations>>::default();
        let (dissociate, requests) = mpsc::channel(RECEIVE_QUEUE);
        let mode = self.mode;
        {
            let connection = connection.clone();
            let associations = Arc::clone(&associations);
            tokio::spawn(async move {
                tokio::select! {
                    _ = receive_packets(&connection, &associations, protocol, mode) => {},
                    _ = close_associations(&connection, protocol, requests) => {},
                    _ = connection.closed() => {},
                }
                associations.lock().unwrap().receivers.clear();
            });
        }
        Ok(Session {
            _endpoint: endpoint,
            connection,
            associations,
            dissociate,
            protocol,
            mode,
            max_fragment: self.max_fragment,
            request_timeout: self.request_timeout,
            open_streams: AtomicUsize::new(0),
            last_visited: Mutex::new(Instant::now()),
        })
    }
}

impl Session {
    pub fn remote_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub async fn connect(self: &Arc<Self>, target: &Target) -> io::Result<quic::Stream> {
        self.open_streams.fetch_add(1, Ordering::Relaxed);
        let mut guard = StreamGuard {
            session: Arc::clone(self),
            delay: false,
        };
        let mut request = vec![self.protocol.version(), CONNECT];
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            encode_packet_address(
                SocketAddr::new(ip.to_canonical(), target.port),
                &mut request,
            );
        } else {
            let length = u8::try_from(target.host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or(io::ErrorKind::InvalidInput)?;
            request.extend_from_slice(&[0, length]);
            request.extend_from_slice(target.host.as_bytes());
            request.extend_from_slice(&target.port.to_be_bytes());
        }
        let (mut send, mut receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        send.write_all(&request).await.map_err(io::Error::from)?;
        if self.protocol == Protocol::V4 {
            let mut response = [0; 3];
            timeout(self.request_timeout, receive.read_exact(&mut response))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUIC v4 response timed out"))?
                .map_err(io::Error::other)?;
            if response != [VERSION_V4, RESPONSE, 0] {
                let _ = send.reset(0u32.into());
                return Err(io::Error::other("TUIC v4 connect rejected"));
            }
        }
        guard.delay = true;
        Ok(quic::Stream::new(
            send,
            receive,
            Arc::new(guard) as Arc<dyn Send + Sync>,
        ))
    }

    pub fn associate(self: &Arc<Self>) -> io::Result<Association> {
        let mut associations = self.associations.lock().unwrap();
        if self.connection.close_reason().is_some() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.mode == RelayMode::Native && self.connection.max_datagram_size().is_none() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let id = (0..=u16::MAX)
            .map(|offset| associations.next_id.wrapping_add(offset))
            .find(|id| !associations.receivers.contains_key(id))
            .ok_or(io::ErrorKind::ResourceBusy)?;
        associations.next_id = id.wrapping_add(1);
        let (sender, receiver) = mpsc::channel(RECEIVE_QUEUE);
        associations.receivers.insert(id, sender);
        self.open_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Association {
            session: Arc::clone(self),
            id,
            next_packet: 0,
            receiver,
            fragments: Reassembly::new(MAX_UDP_PAYLOAD),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection
            .close(PROTOCOL_ERROR.into(), b"tuic: client closed");
    }
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut destination = Vec::with_capacity(MAX_IP_ADDRESS);
        encode_packet_address(address, &mut destination);
        if self.session.protocol == Protocol::V4 {
            let frame = encode_v4_packet(u32::from(self.id), &destination, payload);
            if self.session.mode == RelayMode::Stream {
                return send_stream(&self.session.connection, &frame).await;
            }
            let connection = &self.session.connection;
            let datagram_limit = connection
                .max_datagram_size()
                .ok_or(io::ErrorKind::BrokenPipe)?;
            if frame.len() > datagram_limit {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            return connection
                .send_datagram_wait(frame.into())
                .await
                .map_err(io::Error::other);
        }
        let packet = self.next_packet;
        self.next_packet = packet.wrapping_add(1);
        if self.session.mode == RelayMode::Stream {
            let frame = encode_v5_packet(self.id, packet, 1, 0, &destination, payload);
            return send_stream(&self.session.connection, &frame).await;
        }
        send_native_v5(
            &self.session.connection,
            self.id,
            packet,
            &destination,
            payload,
            self.session.max_fragment,
        )
        .await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        while let Some(fragment) = self.receiver.recv().await {
            if let Some(packet) = self.fragments.receive(fragment) {
                return Ok(packet);
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        release_stream(&self.session, true);
        self.session
            .associations
            .lock()
            .unwrap()
            .receivers
            .remove(&self.id);
        let _ = self.session.dissociate.try_send(self.id);
    }
}

async fn send_native_v5(
    connection: &Connection,
    id: u16,
    packet: u16,
    destination: &[u8],
    payload: &[u8],
    max_fragment: usize,
) -> io::Result<()> {
    let datagram_limit = connection
        .max_datagram_size()
        .ok_or(io::ErrorKind::BrokenPipe)?;
    let room = datagram_limit
        .checked_sub(PACKET_HEADER_V5 + destination.len())
        .filter(|size| *size != 0)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut part_size = payload.len().clamp(1, max_fragment);
    if part_size > room {
        part_size = room.min(datagram_limit.saturating_sub(PACKET_OVERHEAD).max(1));
    }
    let count = u8::try_from(payload.len().div_ceil(part_size).max(1))
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    for index in 0..count {
        let start = usize::from(index) * part_size;
        let part = &payload[start..(start + part_size).min(payload.len())];
        let target = if index == 0 {
            destination
        } else {
            &[NO_ADDRESS]
        };
        let frame = encode_v5_packet(id, packet, count, index, target, part);
        connection
            .send_datagram_wait(frame.into())
            .await
            .map_err(io::Error::other)?;
    }
    Ok(())
}

async fn send_stream(connection: &Connection, frame: &[u8]) -> io::Result<()> {
    let mut stream = connection.open_uni().await.map_err(io::Error::other)?;
    stream.write_all(frame).await.map_err(io::Error::from)?;
    stream.finish().map_err(io::Error::from)
}

async fn close_associations(
    connection: &Connection,
    protocol: Protocol,
    mut requests: mpsc::Receiver<u16>,
) {
    while let Some(id) = requests.recv().await {
        match protocol {
            Protocol::V4 => {
                let id = u32::from(id).to_be_bytes();
                let frame = [VERSION_V4, DISSOCIATE, id[0], id[1], id[2], id[3]];
                let _ = timeout(Duration::from_secs(2), send_stream(connection, &frame)).await;
            }
            Protocol::V5 => {
                let id = id.to_be_bytes();
                let frame = [VERSION_V5, DISSOCIATE, id[0], id[1]];
                let _ = timeout(Duration::from_secs(2), send_stream(connection, &frame)).await;
            }
        }
    }
}

async fn receive_packets(
    connection: &Connection,
    associations: &Mutex<Associations>,
    protocol: Protocol,
    mode: RelayMode,
) {
    let mut streams = FuturesUnordered::new();
    loop {
        let frame = tokio::select! {
            result = connection.read_datagram() => {
                let Ok(packet) = result else { return };
                if mode == RelayMode::Stream {
                    continue;
                }
                packet
            }
            result = connection.accept_uni(), if mode == RelayMode::Stream && streams.len() < MAX_PACKET_STREAMS => {
                let Ok(stream) = result else { return };
                streams.push(read_packet_stream(stream));
                continue;
            }
            Some(result) = streams.next(), if !streams.is_empty() => {
                let Ok(packet) = result else { continue };
                packet
            }
        };
        let parsed = match protocol {
            Protocol::V4 => parse_v4_packet(frame),
            Protocol::V5 => parse_v5_packet(frame),
        };
        if let Some((id, fragment)) = parsed
            && let Some(sender) = associations.lock().unwrap().receivers.get(&id)
        {
            let _ = sender.try_send(fragment);
        }
    }
}

async fn read_packet_stream(mut stream: RecvStream) -> io::Result<Bytes> {
    let data = stream
        .read_to_end(PACKET_HEADER_V5 + MAX_IP_ADDRESS + MAX_UDP_PAYLOAD)
        .await
        .map_err(io::Error::other)?;
    Ok(data.into())
}

fn encode_v4_packet(association: u32, address: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(PACKET_HEADER_V4 + address.len() + payload.len());
    frame.extend_from_slice(&[VERSION_V4, PACKET]);
    frame.extend_from_slice(&association.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(address);
    frame.extend_from_slice(payload);
    frame
}

fn encode_v5_packet(
    association: u16,
    packet: u16,
    count: u8,
    index: u8,
    address: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(PACKET_HEADER_V5 + address.len() + payload.len());
    frame.extend_from_slice(&[VERSION_V5, PACKET]);
    frame.extend_from_slice(&association.to_be_bytes());
    frame.extend_from_slice(&packet.to_be_bytes());
    frame.extend_from_slice(&[count, index]);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(address);
    frame.extend_from_slice(payload);
    frame
}

fn parse_v4_packet(frame: Bytes) -> Option<(u16, Fragment)> {
    let (id, fragment) = parse_v4(frame, decode_packet_address)?;
    Some((id.try_into().ok()?, fragment))
}

fn parse_v4<Address>(
    frame: Bytes,
    decode_target: impl FnOnce(&[u8]) -> io::Result<(Address, usize)>,
) -> Option<(u32, Fragment<Address>)> {
    let header = frame.get(..PACKET_HEADER_V4)?;
    if header[..2] != [VERSION_V4, PACKET] {
        return None;
    }
    let id = u32::from_be_bytes(header[2..6].try_into().ok()?);
    let size = usize::from(u16::from_be_bytes(header[6..8].try_into().ok()?));
    let (source, address_len) = decode_target(&frame[PACKET_HEADER_V4..]).ok()?;
    let offset = PACKET_HEADER_V4 + address_len;
    if frame.len() != offset + size {
        return None;
    }
    Some((
        id,
        Fragment {
            packet: 0,
            index: 0,
            count: 1,
            source: Some(source),
            payload: frame.slice(offset..),
        },
    ))
}

fn parse_v5_packet(frame: Bytes) -> Option<(u16, Fragment)> {
    parse_v5(frame, decode_packet_address)
}

fn parse_v5<Address>(
    frame: Bytes,
    decode_target: impl FnOnce(&[u8]) -> io::Result<(Address, usize)>,
) -> Option<(u16, Fragment<Address>)> {
    let header = frame.get(..PACKET_HEADER_V5)?;
    if header[..2] != [VERSION_V5, PACKET] {
        return None;
    }
    let [
        _,
        _,
        high,
        low,
        packet_high,
        packet_low,
        count,
        index,
        size_high,
        size_low,
    ] = <[u8; PACKET_HEADER_V5]>::try_from(header).ok()?;
    let size = usize::from(u16::from_be_bytes([size_high, size_low]));
    let (source, address_len) = if *frame.get(PACKET_HEADER_V5)? == NO_ADDRESS {
        if index == 0 {
            return None;
        }
        (None, 1)
    } else {
        let (address, length) = decode_target(&frame[PACKET_HEADER_V5..]).ok()?;
        (Some(address), length)
    };
    let offset = PACKET_HEADER_V5 + address_len;
    if frame.len() != offset + size {
        return None;
    }
    Some((
        u16::from_be_bytes([high, low]),
        Fragment {
            packet: u16::from_be_bytes([packet_high, packet_low]),
            index: usize::from(index),
            count: usize::from(count),
            source,
            payload: frame.slice(offset..),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_initial_window_only_applies_to_bbr() {
        let now = Instant::now();
        for packets in [0, 8, 64] {
            for name in ["", "cubic", "new_reno", "new-reno", "BBR", "other"] {
                let controller = congestion_controller(name, packets, "").build(now, 1280);
                assert_eq!(controller.initial_window(), 32 * 1280);
                assert_eq!(controller.window(), 32 * 1280);
            }
            for name in ["bbr", "bbr_meta_v2"] {
                let controller = congestion_controller(name, packets, "").build(now, 1280);
                assert_eq!(
                    controller.initial_window(),
                    bbr::Config::new(packets, bbr::Profile::Standard).initial_window()
                );
                assert!(controller.tracks_packets());
            }
        }
    }
}
