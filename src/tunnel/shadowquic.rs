//! ShadowQUIC request and UDP context handling on an authenticated JLS connection.

mod bandwidth;
mod congestion;

pub(crate) use bandwidth::Bandwidth;
pub(crate) use congestion::configure as configure_congestion;

use std::{
    collections::{HashMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use hyper::body::Bytes;
use quinn_jls::{Connection, RecvStream, SendDatagramError, SendStream, TransportConfig, VarInt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::{Target, sudoku};

pub(crate) const CONNECT: u8 = 1;
pub(crate) const ASSOCIATE_DATAGRAM: u8 = 3;
pub(crate) const ASSOCIATE_STREAM: u8 = 4;
pub(crate) const EXTENSION: u8 = 0xff;
/// 流与连接接收窗口的默认上限，起始值为其十分之一。
pub(crate) const STREAM_WINDOW: u32 = 15 * 1024 * 1024;
pub(crate) const CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;
const DEFAULT_DATAGRAM_FRAME_SIZE: u32 = 1400;
const PENDING_PER_CONTEXT: usize = 32;
const MAX_PENDING_CONTEXTS: usize = 1024;
const UDP_QUEUE: usize = 128;

type Sender = mpsc::Sender<(Target, Vec<u8>)>;

/// Extensions carry a big-endian opcode in place of the usual SOCKS address.
pub(crate) async fn serve_extension(
    bandwidth: Bandwidth,
    connection: &Connection,
    mut send: SendStream,
    mut receive: RecvStream,
) -> io::Result<()> {
    const CONNECTION: u64 = 1;
    const USER: u64 = 2;
    const GET_STATS: u8 = 0;
    const NOT_AVAILABLE: [u8; 2] = [1, 0];

    match receive.read_u64().await? {
        bandwidth::OPCODE => {
            bandwidth
                .respond(connection, &mut receive, &mut send)
                .await?
        }
        CONNECTION if receive.read_u8().await? == GET_STATS => {
            let path = connection.stats().path;
            send.write_all(&stats_response(&path)).await?;
        }
        USER => {
            // The reference requires the subcommand but exposes no user operations.
            receive.read_u8().await?;
            send.write_all(&NOT_AVAILABLE).await?;
        }
        _ => send.write_all(&NOT_AVAILABLE).await?,
    }
    send.finish().map_err(io::Error::other)
}

fn stats_response(path: &quinn_jls::PathStats) -> [u8; 31] {
    let mut result = [0; 31];
    // Success byte, payload length, lost packets, sent packets, RTT in ms and MTU.
    result[1..5].copy_from_slice(&26u32.to_be_bytes());
    result[5..13].copy_from_slice(&path.lost_packets.to_be_bytes());
    result[13..21].copy_from_slice(&path.sent_packets.to_be_bytes());
    result[21..29].copy_from_slice(&(path.rtt.as_secs_f64() * 1000.0).to_be_bytes());
    result[29..].copy_from_slice(&path.current_mtu.to_be_bytes());
    result
}

pub(crate) fn configure_datagrams(
    transport: &mut TransportConfig,
    frame_size: i64,
) -> io::Result<()> {
    let frame_size = match frame_size {
        0 => DEFAULT_DATAGRAM_FRAME_SIZE.into(),
        -1 => 0u32.into(),
        value => VarInt::from_u64(u64::try_from(value).map_err(io::Error::other)?)
            .map_err(io::Error::other)?,
    };
    transport
        .datagram_receive_buffer_size(Some(1024 * 1024))
        .max_datagram_frame_size(Some(frame_size));
    Ok(())
}

pub(crate) struct ClientStream {
    send: SendStream,
    receive: RecvStream,
    read_closed: bool,
    _session: Arc<dyn Send + Sync>,
}

impl ClientStream {
    pub(crate) fn new(
        send: SendStream,
        receive: RecvStream,
        session: Arc<dyn Send + Sync>,
    ) -> Self {
        Self {
            send,
            receive,
            read_closed: false,
            _session: session,
        }
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_closed {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.receive).poll_read(context, buffer)
    }
}

impl AsyncWrite for ClientStream {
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
        // mihomo closes both sides of a ShadowQUIC stream on a local write EOF.
        self.read_closed = true;
        let _ = self.receive.stop(0u32.into());
        Pin::new(&mut self.send).poll_shutdown(context)
    }
}

pub(crate) struct Session {
    pub(crate) connection: Connection,
    routes: Arc<Routes>,
    driver: JoinHandle<()>,
}

impl Session {
    pub(crate) fn new(connection: Connection) -> Self {
        let routes = Arc::new(Routes::default());
        let driver = tokio::spawn(dispatch(connection.clone(), Arc::clone(&routes)));
        Self {
            connection,
            routes,
            driver,
        }
    }

    pub(crate) async fn associate(self: &Arc<Self>, over_stream: bool) -> io::Result<Association> {
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        let command = if over_stream {
            ASSOCIATE_STREAM
        } else {
            ASSOCIATE_DATAGRAM
        };
        let target = Target {
            host: "0.0.0.0".into(),
            port: 0,
        };
        send_request(&mut send, command, &target).await?;
        Ok(self.accept_association(send, receive, over_stream))
    }

    pub(crate) fn accept_association(
        self: &Arc<Self>,
        send: SendStream,
        receive: RecvStream,
        over_stream: bool,
    ) -> Association {
        let (output, input) = mpsc::channel(UDP_QUEUE);
        let closed = CancellationToken::new();
        let registration = Registration {
            route: Arc::clone(&self.routes),
            output,
            closed: closed.clone(),
        };
        let reader = tokio::spawn(read_control(receive, registration));
        Association {
            session: Arc::clone(self),
            control: send,
            registrations: HashMap::new(),
            streams: HashMap::new(),
            input,
            reader,
            closed,
            over_stream,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection
            .close(0u32.into(), b"ShadowQUIC session closed");
    }
}

pub(crate) async fn send_request(
    stream: &mut SendStream,
    command: u8,
    target: &Target,
) -> io::Result<()> {
    let mut request = vec![command];
    sudoku::encode_address(target, &mut request)?;
    stream.write_all(&request).await.map_err(io::Error::other)
}

pub(crate) async fn read_target(stream: &mut RecvStream) -> io::Result<Target> {
    let kind = stream.read_u8().await?;
    let mut address = vec![kind];
    let rest = match kind {
        1 => 6,
        4 => 18,
        3 => {
            let length = stream.read_u8().await?;
            address.push(length);
            usize::from(length) + 2
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let start = address.len();
    address.resize(start + rest, 0);
    AsyncReadExt::read_exact(stream, &mut address[start..]).await?;
    sudoku::decode_address(&address)
        .map(|(target, _)| target)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

pub(crate) struct Association {
    session: Arc<Session>,
    control: SendStream,
    registrations: HashMap<Target, u16>,
    streams: HashMap<u16, SendStream>,
    input: mpsc::Receiver<(Target, Vec<u8>)>,
    reader: JoinHandle<io::Result<()>>,
    closed: CancellationToken,
    over_stream: bool,
}

impl Association {
    pub(crate) async fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        if self.closed.is_cancelled() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let length = u16::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let id = self.register(target).await?;
        if self.over_stream {
            let stream = match self.streams.entry(id) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let mut stream = self
                        .session
                        .connection
                        .open_uni()
                        .await
                        .map_err(io::Error::other)?;
                    stream.write_u16(id).await?;
                    entry.insert(stream)
                }
            };
            stream.write_u16(length).await?;
            stream.write_all(payload).await.map_err(io::Error::other)
        } else {
            let mut packet = Vec::with_capacity(2 + payload.len());
            packet.extend_from_slice(&id.to_be_bytes());
            packet.extend_from_slice(payload);
            match self.session.connection.send_datagram(Bytes::from(packet)) {
                Err(SendDatagramError::TooLarge | SendDatagramError::UnsupportedByPeer) => {
                    Err(io::ErrorKind::InvalidInput.into())
                }
                result => result.map_err(io::Error::other),
            }
        }
    }

    async fn register(&mut self, target: &Target) -> io::Result<u16> {
        if let Some(id) = self.registrations.get(target) {
            return Ok(*id);
        }
        let mut frame = Vec::new();
        sudoku::encode_address(target, &mut frame)?;
        let id = self.session.routes.take_id()?;
        self.registrations.insert(target.clone(), id);
        frame.extend_from_slice(&id.to_be_bytes());
        self.control
            .write_all(&frame)
            .await
            .map_err(io::Error::other)?;
        Ok(id)
    }

    pub(crate) async fn receive(&mut self) -> io::Result<(Target, Vec<u8>)> {
        tokio::select! {
            packet = self.input.recv() => packet.ok_or_else(|| io::ErrorKind::ConnectionAborted.into()),
            () = self.closed.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.reader.abort();
        let mut state = self.session.routes.state.lock().unwrap();
        for id in self.registrations.values() {
            state.sending.remove(id);
        }
    }
}

#[derive(Default)]
struct Routes {
    state: Mutex<State>,
    registered: Notify,
}

#[derive(Default)]
struct State {
    next_id: u16,
    sending: HashSet<u16>,
    inbound: HashMap<u16, Output>,
    pending: HashMap<u16, Vec<Bytes>>,
}

#[derive(Clone)]
struct Output {
    target: Target,
    channel: Sender,
}

impl Output {
    fn deliver(&self, payload: &[u8]) {
        let _ = self
            .channel
            .try_send((self.target.clone(), payload.to_vec()));
    }
}

impl Routes {
    fn take_id(&self) -> io::Result<u16> {
        let mut state = self.state.lock().unwrap();
        for _ in 0..=u16::MAX {
            let id = state.next_id;
            state.next_id = id.wrapping_add(1);
            if state.sending.insert(id) {
                return Ok(id);
            }
        }
        Err(io::Error::other("ShadowQUIC UDP contexts exhausted"))
    }

    fn forward(&self, id: u16, datagram: Bytes) {
        let mut state = self.state.lock().unwrap();
        if let Some(route) = state.inbound.get(&id) {
            route.deliver(&datagram);
        } else if state.pending.len() < MAX_PENDING_CONTEXTS || state.pending.contains_key(&id) {
            let pending = state.pending.entry(id).or_default();
            if pending.len() < PENDING_PER_CONTEXT {
                pending.push(datagram);
            }
        }
    }

    async fn wait_output(&self, id: u16) -> Output {
        loop {
            let registered = self.registered.notified();
            if let Some(output) = self.state.lock().unwrap().inbound.get(&id).cloned() {
                return output;
            }
            registered.await;
        }
    }
}

struct Registration {
    route: Arc<Routes>,
    output: Sender,
    closed: CancellationToken,
}

impl Registration {
    fn add(&self, id: u16, target: Target) {
        let route = Output {
            target,
            channel: self.output.clone(),
        };
        let mut state = self.route.state.lock().unwrap();
        if let Some(pending) = state.pending.remove(&id) {
            for payload in pending {
                route.deliver(&payload);
            }
        }
        state.inbound.insert(id, route);
        self.route.registered.notify_waiters();
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.closed.cancel();
        let mut state = self.route.state.lock().unwrap();
        state
            .inbound
            .retain(|_, entry| !entry.channel.same_channel(&self.output));
    }
}

async fn read_control(mut stream: RecvStream, registration: Registration) -> io::Result<()> {
    loop {
        let target = read_target(&mut stream).await?;
        let id = stream.read_u16().await?;
        registration.add(id, target);
    }
}

async fn dispatch(connection: Connection, routes: Arc<Routes>) {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = streams.join_next() => {}
            message = connection.read_datagram() => {
                let Ok(datagram) = message else { break };
                if let Some(id) = datagram.get(..2) {
                    routes.forward(u16::from_be_bytes([id[0], id[1]]), datagram.slice(2..));
                }
            }
            stream = connection.accept_uni() => {
                let Ok(stream) = stream else { break };
                streams.spawn(read_stream(stream, Arc::clone(&routes)));
            }
        }
    }
}

async fn read_stream(mut stream: RecvStream, routes: Arc<Routes>) -> io::Result<()> {
    let id = stream.read_u16().await?;
    let route = timeout(Duration::from_secs(10), routes.wait_output(id)).await?;
    while let Ok(size) = stream.read_u16().await {
        let mut payload = vec![0; usize::from(size)];
        AsyncReadExt::read_exact(&mut stream, &mut payload).await?;
        route.deliver(&payload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_stats_encode_full_counters_and_fractional_milliseconds() {
        let mut path = quinn_jls::PathStats::default();
        path.lost_packets = 1 << 33;
        path.sent_packets = (1 << 40) + 1;
        path.rtt = Duration::from_micros(1250);
        path.current_mtu = 1280;
        assert_eq!(
            stats_response(&path),
            [
                0, 0, 0, 0, 26, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0x3f, 0xf4, 0, 0,
                0, 0, 0, 0, 5, 0,
            ]
        );
    }
}
