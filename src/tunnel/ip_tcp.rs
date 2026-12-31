//! TCP for tunnels that carry IP packets.
//!
//! smoltcp keeps handling UDP on these stacks. Its TCP has a fixed window, no
//! congestion control and resends whole windows after a loss, which leaves
//! little throughput on long paths. This engine opens connections only; one
//! task per stack owns the timers and pulls segments whenever the tunnel can
//! take another packet, so nothing queues up in between.
mod bbr3;
mod buffer;
mod congestion;
mod connection;
mod wire;

pub(crate) use congestion::Algorithm;
pub(crate) use wire::too_big;

use connection::Connection;
use std::{
    collections::{BTreeSet, HashMap, VecDeque, hash_map::RandomState},
    future::poll_fn,
    hash::BuildHasher,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc},
    task::JoinHandle,
};
use wire::{ACK, FIN, Header, Inbound, RST, SYN, Segment};

type Packet = Vec<u8>;
/// The peer, and our port.
type Key = (SocketAddr, u16);

const FIRST_PORT: u16 = 49_152;
/// Packets handled, and segments sent per connection, before others get a turn.
const BATCH: usize = 64;
const TURN: usize = 16;
/// Closed connections that still answer a repeated FIN.
const FAREWELL: Duration = Duration::from_secs(60);
const MAX_FAREWELLS: usize = 4096;

/// Opens TCP connections from one address of a tunnel.
#[derive(Clone)]
pub(crate) struct Net {
    shared: Arc<Shared>,
    /// Ends the engine with the last user of the stack.
    _task: Arc<Task>,
}

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Shared {
    address: IpAddr,
    mtu: usize,
    algorithm: Algorithm,
    table: Mutex<Table>,
    /// Connections with something to send or a timer to set.
    pending: Mutex<Vec<Arc<Socket>>>,
    notify: Notify,
    hasher: RandomState,
    started: Instant,
}

#[derive(Default)]
struct Table {
    connections: HashMap<Key, Arc<Socket>>,
    /// Sequence numbers for the last acknowledgement of finished connections.
    farewells: HashMap<Key, (u32, u32)>,
    expiry: VecDeque<(Instant, Key)>,
    next_port: u16,
    closed: bool,
}

struct Socket {
    key: Key,
    queued: AtomicBool,
    connection: Mutex<Connection>,
}

impl Socket {
    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.connection.lock().unwrap()
    }
}

impl Shared {
    /// Have the engine look at `socket`.
    fn wake(&self, socket: &Arc<Socket>) {
        if !socket.queued.swap(true, Ordering::AcqRel) {
            self.pending.lock().unwrap().push(Arc::clone(socket));
            self.notify.notify_one();
        }
    }

    fn open(&self, remote: SocketAddr, now: Instant) -> io::Result<Arc<Socket>> {
        let mut guard = self.table.lock().unwrap();
        let table = &mut *guard;
        if table.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let ports = u16::MAX - FIRST_PORT + 1;
        let port = (0..ports)
            .map(|_| {
                let port = FIRST_PORT + table.next_port % ports;
                table.next_port = (table.next_port + 1) % ports;
                port
            })
            .find(|&port| {
                let key = (remote, port);
                !table.connections.contains_key(&key) && !table.farewells.contains_key(&key)
            })
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        table.expire(now);
        // RFC 6528: unpredictable, yet increasing for a reused address pair.
        let clock = now.saturating_duration_since(self.started).as_micros() as u32 / 4;
        let seq = (self.hasher.hash_one((remote, port)) as u32).wrapping_add(clock);
        let local = SocketAddr::new(self.address, port);
        let socket = Arc::new(Socket {
            key: (remote, port),
            queued: AtomicBool::new(false),
            connection: Mutex::new(Connection::new(
                local,
                remote,
                seq,
                self.mtu,
                self.algorithm,
                now,
            )),
        });
        table.connections.insert(socket.key, Arc::clone(&socket));
        Ok(socket)
    }
}

impl Net {
    /// Start an engine for `address`. TCP packets from `incoming` stay here,
    /// all others go to `others`.
    pub(crate) fn start(
        address: IpAddr,
        mtu: usize,
        algorithm: Algorithm,
        incoming: mpsc::Receiver<Packet>,
        others: mpsc::Sender<Packet>,
        output: mpsc::Sender<Packet>,
    ) -> Self {
        let shared = Arc::new(Shared {
            address,
            mtu,
            algorithm,
            table: Mutex::new(Table {
                next_port: rand::random(),
                ..Table::default()
            }),
            pending: Mutex::default(),
            notify: Notify::new(),
            hasher: RandomState::new(),
            started: Instant::now() - Duration::from_secs(u64::from(rand::random::<u8>())),
        });
        let engine = Engine {
            shared: Arc::clone(&shared),
            incoming,
            others,
            output,
            ready: VecDeque::new(),
            replies: VecDeque::new(),
            timers: BTreeSet::new(),
        };
        Self {
            shared,
            _task: Arc::new(Task(tokio::spawn(engine.run()))),
        }
    }

    pub(crate) async fn connect(&self, remote: SocketAddr) -> io::Result<TcpStream> {
        if remote.is_ipv4() != self.shared.address.is_ipv4() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let socket = self.shared.open(remote, Instant::now())?;
        // Dropping the stream, also while waiting, gives the connection up.
        let stream = TcpStream {
            net: self.clone(),
            socket,
        };
        stream.net.shared.wake(&stream.socket);
        poll_fn(|cx| stream.socket.lock().poll_connect(cx)).await?;
        Ok(stream)
    }
}

pub(crate) struct TcpStream {
    net: Net,
    socket: Arc<Socket>,
}

impl TcpStream {
    fn wake(&self) {
        self.net.shared.wake(&self.socket);
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.socket.lock().release(Instant::now());
        self.wake();
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.socket.lock().poll_read(cx, buf, Instant::now());
        read.map_ok(|update| {
            if update {
                self.wake();
            }
        })
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.socket.lock().poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(_))) {
            self.wake();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.socket.lock().shutdown();
        self.wake();
        Poll::Ready(result)
    }
}

struct Engine {
    shared: Arc<Shared>,
    incoming: mpsc::Receiver<Packet>,
    others: mpsc::Sender<Packet>,
    output: mpsc::Sender<Packet>,
    ready: VecDeque<Arc<Socket>>,
    /// Answers to segments that belong to no connection.
    replies: VecDeque<Packet>,
    /// One entry per connection that waits for something.
    timers: BTreeSet<(Instant, Key)>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        let mut table = self.shared.table.lock().unwrap();
        table.closed = true;
        for socket in std::mem::take(&mut table.connections).into_values() {
            socket.lock().close(Some(io::ErrorKind::ConnectionAborted));
        }
    }
}

impl Engine {
    async fn run(mut self) {
        let shared = Arc::clone(&self.shared);
        let mut batch = Vec::with_capacity(BATCH);
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        loop {
            self.fire();
            self.ready.append(&mut VecDeque::from(std::mem::take(
                &mut *shared.pending.lock().unwrap(),
            )));
            let blocked = !self.transmit();
            let deadline = self.timers.first().map(|(at, _)| (*at).into());
            if let Some(deadline) = deadline
                && sleep.deadline() != deadline
            {
                sleep.as_mut().reset(deadline);
            }
            tokio::select! {
                biased;
                count = self.incoming.recv_many(&mut batch, BATCH) => {
                    if count == 0 {
                        return;
                    }
                    for packet in batch.drain(..) {
                        if let Some(packet) = self.receive(packet)
                            && self.others.send(packet).await.is_err()
                        {
                            return;
                        }
                    }
                }
                open = async { self.output.reserve().await.is_ok() }, if blocked => {
                    if !open {
                        return;
                    }
                }
                () = shared.notify.notified() => {}
                () = &mut sleep, if deadline.is_some() => {}
            }
        }
    }

    fn fire(&mut self) {
        if self.timers.is_empty() {
            return;
        }
        let now = Instant::now();
        while self.timers.first().is_some_and(|(at, _)| *at <= now) {
            let (_, key) = self.timers.pop_first().unwrap();
            let socket = {
                let table = self.shared.table.lock().unwrap();
                table.connections.get(&key).cloned()
            };
            if let Some(socket) = socket {
                socket.lock().on_timer(now);
                self.enqueue(socket);
            }
        }
    }

    fn enqueue(&mut self, socket: Arc<Socket>) {
        if !socket.queued.swap(true, Ordering::AcqRel) {
            self.ready.push_back(socket);
        }
    }

    /// Hand segments to the tunnel. Returns false when it is full.
    fn transmit(&mut self) -> bool {
        let now = Instant::now();
        while let Some(reply) = self.replies.pop_front() {
            if let Err(mpsc::error::TrySendError::Full(reply)) = self.output.try_send(reply) {
                self.replies.push_front(reply);
                return false;
            }
        }
        while let Some(socket) = self.ready.pop_front() {
            // Cleared first, so that a wake from now on queues it again.
            socket.queued.store(false, Ordering::Release);
            let mut connection = socket.lock();
            let mut sent = 0;
            let more = loop {
                if sent == TURN {
                    break true;
                }
                let Ok(permit) = self.output.try_reserve() else {
                    // 通道已满或已关闭，等有名额时继续。
                    drop(connection);
                    if !socket.queued.swap(true, Ordering::AcqRel) {
                        self.ready.push_front(socket);
                    }
                    return false;
                };
                let Some(packet) = connection.transmit(now) else {
                    break false;
                };
                permit.send(packet);
                sent += 1;
            };
            if more {
                drop(connection);
                self.enqueue(socket);
                continue;
            }
            if connection.is_closed() {
                let farewell = connection.farewell();
                drop(connection);
                self.shared
                    .table
                    .lock()
                    .unwrap()
                    .remove(socket.key, farewell, now);
            } else if let Some((at, previous)) = connection.arm() {
                if let Some(previous) = previous {
                    self.timers.remove(&(previous, socket.key));
                }
                self.timers.insert((at, socket.key));
            }
        }
        true
    }

    /// Returns packets that are not TCP.
    fn receive(&mut self, packet: Packet) -> Option<Packet> {
        match wire::parse(&packet) {
            Inbound::Tcp {
                source,
                destination,
                segment,
            } => {
                let key = (source, destination.port());
                let known = if destination.ip() == self.shared.address {
                    let table = self.shared.table.lock().unwrap();
                    match table.connections.get(&key) {
                        Some(socket) => Ok(Arc::clone(socket)),
                        None => Err(table.farewells.get(&key).copied()),
                    }
                } else {
                    // Not addressed to us at all.
                    return None;
                };
                match known {
                    Ok(socket) => {
                        let mut connection = socket.lock();
                        if connection.is_closed() {
                            // It ended within this batch and is about to be removed.
                            let farewell = connection.farewell();
                            drop(connection);
                            self.reply(source, destination, &segment, farewell);
                            return None;
                        }
                        if connection.on_segment(&segment, packet, Instant::now())
                            && let Ok(permit) = self.output.try_reserve()
                        {
                            permit.send(connection.gap_ack());
                        }
                        drop(connection);
                        self.enqueue(socket);
                    }
                    Err(farewell) => self.reply(source, destination, &segment, farewell),
                }
                None
            }
            Inbound::Trouble {
                source,
                destination,
                seq,
                trouble,
            } => {
                let key = (destination, source.port());
                let socket = {
                    let table = self.shared.table.lock().unwrap();
                    table.connections.get(&key).cloned()
                };
                if let Some(socket) = socket {
                    socket.lock().on_trouble(seq, trouble, Instant::now());
                    self.enqueue(socket);
                }
                None
            }
            Inbound::Invalid => None,
            Inbound::Other => Some(packet),
        }
    }

    /// Acknowledge the end of a finished connection again, or refuse.
    fn reply(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        segment: &Segment,
        farewell: Option<(u32, u32)>,
    ) {
        if segment.has(RST) || self.replies.len() >= BATCH {
            return;
        }
        let (seq, ack, flags) = match farewell {
            Some((seq, ack)) => (seq, ack, ACK),
            None if segment.has(ACK) => (segment.ack, 0, RST),
            None => {
                let length = segment.payload.len() as u32
                    + u32::from(segment.has(SYN))
                    + u32::from(segment.has(FIN));
                (0, segment.seq.wrapping_add(length), RST | ACK)
            }
        };
        let header = Header {
            source: destination,
            destination: source,
            seq,
            ack,
            flags,
            window: 0,
            options: &[],
        };
        self.replies.push_back(header.build(0, |_| {}));
    }
}

impl Table {
    fn remove(&mut self, key: Key, farewell: Option<(u32, u32)>, now: Instant) {
        if self.connections.remove(&key).is_none() {
            return;
        }
        if let Some(seqs) = farewell {
            self.farewells.insert(key, seqs);
            self.expiry.push_back((now + FAREWELL, key));
        }
        self.expire(now);
        // A burst of connections should not leave its table behind.
        if self.connections.len() * 8 < self.connections.capacity() {
            self.connections.shrink_to(64);
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, key)) = self.expiry.front() {
            if at > now && self.expiry.len() <= MAX_FAREWELLS {
                break;
            }
            self.expiry.pop_front();
            self.farewells.remove(&key);
        }
        if self.expiry.is_empty() && self.expiry.capacity() > 64 {
            self.expiry = VecDeque::new();
            self.farewells = HashMap::new();
        }
    }
}

#[cfg(test)]
mod tests;
