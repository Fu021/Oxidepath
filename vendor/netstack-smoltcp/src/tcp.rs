use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll, Waker},
};

use futures::{stream::FuturesUnordered, Stream, StreamExt};
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    phy::Device,
    socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState},
    storage::RingBuffer,
    time::{Duration, Instant},
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv6Address, TcpPacket,
        TcpSeqNumber,
    },
};
use spin::Mutex as SpinMutex;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{
        mpsc::{unbounded_channel, Receiver, Sender, UnboundedReceiver, UnboundedSender},
        Notify,
    },
};
use tracing::{error, trace};

use crate::{
    device::VirtualDevice,
    packet::{AnyIpPktFrame, IpPacket},
    Runner,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum TcpSocketState {
    Normal,
    Close,
    Closing,
    Closed,
}

// The bridge only stages data until the stack next runs. Outstanding
// unacknowledged bytes live in the separate TCP retransmit window.
const SEND_BRIDGE_LIMIT: u32 = 16 * 1024;
const SMALL_BRIDGE: usize = 1024;

// A large download often only needs a few request bytes in the other
// direction. Keep those bursts small, even after idle reclamation. If
// pending data no longer fits, grow once to the normal bridge limit.
fn bridge_growth(ring: &RingBuffer<'_, u8>, pending: usize, limit: u32) -> Option<usize> {
    let limit = limit as usize;
    if ring.capacity() >= limit || pending <= ring.window() {
        None
    } else if ring.capacity() == 0 && pending <= SMALL_BRIDGE {
        Some(limit.min(SMALL_BRIDGE))
    } else {
        Some(limit)
    }
}

fn install_bridge(ring: &mut RingBuffer<'static, u8>, storage: Vec<u8>) {
    // The consumer may have advanced while the allocation was in progress.
    // Preserve the current tail in order, including a wrap at the old end.
    let mut larger = RingBuffer::new(storage);
    let len = ring.len();
    if len != 0 {
        let copied = ring.dequeue_slice(larger.enqueue_many(len));
        debug_assert_eq!(copied, len);
    }
    *ring = larger;
}

struct TcpSocketControl {
    send_buffer: RingBuffer<'static, u8>,
    send_buffer_size: u32,
    send_idle: bool,
    send_waker: Option<Waker>,
    recv_buffer: RingBuffer<'static, u8>,
    recv_buffer_size: u32,
    recv_idle: bool,
    recv_waker: Option<Waker>,
    recv_state: TcpSocketState,
    send_state: TcpSocketState,
}

impl TcpSocketControl {
    fn new(recv_buffer_size: u32, send_buffer_size: u32) -> Self {
        Self {
            // The bridge needs no storage before the first write. The actual
            // TCP socket still has its full receive and retransmit windows.
            send_buffer: RingBuffer::new(Vec::new()),
            send_buffer_size: send_buffer_size.min(SEND_BRIDGE_LIMIT),
            send_idle: false,
            send_waker: None,
            // The stack installs the bridge only once the first bytes
            // arrive. Its negotiated TCP window is independent of this ring.
            recv_buffer: RingBuffer::new(Vec::new()),
            recv_buffer_size,
            recv_idle: false,
            recv_waker: None,
            recv_state: TcpSocketState::Normal,
            send_state: TcpSocketState::Normal,
        }
    }

    fn ready_to_close(&self, state: TcpState) -> bool {
        self.send_state == TcpSocketState::Close
            && self.send_buffer.is_empty()
            && !matches!(state, TcpState::Listen | TcpState::SynReceived)
    }

    // A new SYN is taking over a closed tuple. Only on this rare collision
    // must the old stream drain without its socket, even if its ring is full.
    fn detach(&mut self, socket: &mut TcpSocket<'_>) {
        if self.recv_state == TcpSocketState::Normal && socket.can_recv() {
            let len = self.recv_buffer.len() + socket.recv_queue();
            let mut ring = RingBuffer::new(vec![0; len]);
            let bytes = ring.enqueue_many(len);
            let used = self.recv_buffer.dequeue_slice(bytes);
            // No other task can touch this socket. Its queue is nonempty
            // and recv_slice drains both slices of a wrapped receive ring.
            let count = socket
                .recv_slice(&mut bytes[used..])
                .expect("queued TCP data");
            debug_assert_eq!(used + count, len);
            self.recv_buffer = ring;
        }
        self.recv_state = TcpSocketState::Closed;
        self.send_state = TcpSocketState::Closed;
        self.send_buffer = RingBuffer::new(Vec::new());
        if let Some(waker) = self.recv_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.send_waker.take() {
            waker.wake();
        }
    }

    // Reuse the group idle deadline for both directions. Receiving
    // any data clears the mark even if the reader drains it before the
    // deadline. Unread bytes must survive shutdown and tuple reuse.
    fn check_idle_receive(
        &mut self,
        now: Instant,
        next_check: &mut Option<Instant>,
    ) -> Option<RingBuffer<'static, u8>> {
        if self.recv_buffer.capacity() == 0 || !self.recv_buffer.is_empty() {
            self.recv_idle = false;
            return None;
        }
        if self.recv_idle || self.recv_state == TcpSocketState::Closed {
            self.recv_idle = false;
            return Some(std::mem::replace(
                &mut self.recv_buffer,
                RingBuffer::new(Vec::new()),
            ));
        }
        self.recv_idle = true;
        *next_check = Some(now + Duration::from_secs(1));
        None
    }

    // Require two consecutive idle checks a second apart. A write in
    // between clears the mark even if the new data has already been ACKed.
    fn check_idle_send(
        &mut self,
        queued: usize,
        now: Instant,
        next_check: &mut Option<Instant>,
    ) -> Option<RingBuffer<'static, u8>> {
        let drained =
            queued == 0 && self.send_buffer.capacity() != 0 && self.send_buffer.is_empty();
        let idle =
            drained && self.send_state == TcpSocketState::Normal && self.send_waker.is_none();
        // After SHUT_WR no new writes are possible. A shutdown waiter
        // needs the final ACK notification, not the empty bridge ring.
        if (idle && self.send_idle) || (drained && self.send_state == TcpSocketState::Closing) {
            self.send_idle = false;
            return Some(std::mem::replace(
                &mut self.send_buffer,
                RingBuffer::new(Vec::new()),
            ));
        }
        self.send_idle = idle;
        if idle {
            *next_check = Some(now + Duration::from_secs(1));
        }
        None
    }
}

struct Connection {
    handle: SocketHandle,
    initial_seq: TcpSeqNumber,
    control: SharedControl,
    activity: Activity,
}

/// Whether a connection recently carried data and may hold buffer storage.
/// New connections count as busy, so a batch of them cannot all take the
/// largest window before the first segment arrives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Activity {
    Busy,
    Draining,
    Idle,
}

impl Activity {
    fn touch(&mut self, busy: &AtomicUsize) {
        if *self == Self::Idle {
            busy.fetch_add(1, Ordering::Relaxed);
        }
        *self = Self::Busy;
    }

    /// Returns true once two consecutive checks found the connection quiet.
    fn rest(
        &mut self,
        busy: &AtomicUsize,
        now: Instant,
        next_check: &mut Option<Instant>,
    ) -> bool {
        match *self {
            Self::Busy => {
                *self = Self::Draining;
                *next_check = Some(now + Duration::from_secs(1));
                false
            }
            Self::Draining => {
                busy.fetch_sub(1, Ordering::Relaxed);
                *self = Self::Idle;
                true
            }
            Self::Idle => false,
        }
    }

    fn close(self, busy: &AtomicUsize) {
        if self != Self::Idle {
            busy.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

type IncomingSyn = (SocketAddr, SocketAddr, TcpSeqNumber);
type SharedNotify = Arc<Notify>;
type SharedControl = Arc<SpinMutex<TcpSocketControl>>;

/// Window and reader bridge capacities for a newly accepted connection.
#[derive(Clone, Copy)]
pub(super) struct ReceiveBuffers {
    pub(super) window: u32,
    pub(super) bridge_limit: u32,
    pub(super) tiers: [(usize, u32); 2],
    pub(super) burst_bridge_limit: u32,
}

impl ReceiveBuffers {
    pub(super) fn fixed(window: u32) -> Self {
        Self {
            window,
            bridge_limit: u32::MAX,
            tiers: [(0, 0); 2],
            burst_bridge_limit: u32::MAX,
        }
    }

    fn capacities(self, busy: usize) -> (u32, u32) {
        for (slots, window) in self.tiers {
            if busy < slots {
                let window = window.max(self.window);
                return (window, window.min(self.burst_bridge_limit));
            }
        }
        (self.window, self.window.min(self.bridge_limit))
    }
}

// smoltcp polls its socket set linearly. Keep independent sets in the
// same task so a busy flow does not repeatedly scan all the idle ones.
const TCP_GROUPS: usize = 16;

struct Ingress {
    notify: SharedNotify,
    frames: UnboundedSender<AnyIpPktFrame>,
    pending: Arc<AtomicBool>,
    accepts: UnboundedSender<IncomingSyn>,
}

impl Ingress {
    fn send(&self, frame: AnyIpPktFrame) -> std::io::Result<()> {
        self.frames
            .send(frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
        self.pending.store(true, Ordering::Release);
        self.notify.notify_one();
        Ok(())
    }
}

struct TcpListenerRunner;

impl TcpListenerRunner {
    async fn handle_packet(
        inputs: Vec<Ingress>,
        mut tcp_rx: Receiver<AnyIpPktFrame>,
    ) -> std::io::Result<()> {
        use std::hash::{BuildHasher, RandomState};
        let hash = RandomState::new();
        while let Some(frame) = tcp_rx.recv().await {
            let packet = match IpPacket::new_checked(frame.as_slice()) {
                Ok(p) => p,
                Err(err) => {
                    error!("invalid TCP IP packet: {:?}", err,);
                    continue;
                }
            };

            // A single interface handles ICMP, independent of TCP tuples.
            if matches!(packet.protocol(), IpProtocol::Icmp | IpProtocol::Icmpv6) {
                inputs[0].send(frame)?;
                continue;
            }

            let src_ip = packet.src_addr();
            let dst_ip = packet.dst_addr();
            let payload = packet.payload();

            let packet = match TcpPacket::new_checked(payload) {
                Ok(p) => p,
                Err(err) => {
                    error!("invalid TCP err: {err}, src_ip: {src_ip}, dst_ip: {dst_ip}, payload: {payload:?}");
                    continue;
                }
            };
            // Preserve packet order for a tuple, including across SYN retries
            // and immediate port reuse. Unrelated groups need not be polled.
            let index = hash.hash_one((src_ip, packet.src_port(), dst_ip, packet.dst_port()))
                as usize
                % TCP_GROUPS;
            let input = &inputs[index];
            if packet.syn() && !packet.ack() && !packet.rst() && !packet.fin() {
                let src = SocketAddr::new(src_ip, packet.src_port());
                let dst = SocketAddr::new(dst_ip, packet.dst_port());
                // smoltcp binds a passive socket to its peer only after it
                // consumes the SYN. Let it process all earlier packets first
                // (including a previous SYN, RST, FIN, or final ACK closing
                // LAST-ACK) before deciding whether to replace the tuple.
                while input.pending.load(Ordering::Acquire) {
                    tokio::task::yield_now().await;
                }
                input
                    .accepts
                    .send((src, dst, packet.seq_number()))
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
            }

            // Pipeline tcp stream packet
            input.send(frame)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_socket(
        notify: SharedNotify,
        mut device: VirtualDevice,
        mut iface: Interface,
        iface_ingress_tx_avail: Arc<AtomicBool>,
        mut socket_rx: UnboundedReceiver<IncomingSyn>,
        busy: Arc<AtomicUsize>,
        stream_tx: UnboundedSender<TcpStream>,
        receive: ReceiveBuffers,
        tcp_send_buffer_size: u32,
    ) -> std::io::Result<()> {
        let mut sockets: HashMap<(SocketAddr, SocketAddr), Connection> = HashMap::new();
        let mut socket_set = SocketSet::new(vec![]);
        let mut next_check = None;
        let mut repolled = false;
        loop {
            while let Ok((src_addr, dst_addr, initial_seq)) = socket_rx.try_recv() {
                let key = (src_addr, dst_addr);
                if let Some(old) = sockets.get(&key) {
                    let socket = socket_set.get_mut::<TcpSocket>(old.handle);
                    // After we close first, the peer can immediately reuse
                    // its source port. Leave retransmissions for smoltcp.
                    if socket.state() != TcpState::Closed
                        && !(socket.state() == TcpState::TimeWait && old.initial_seq != initial_seq)
                    {
                        continue;
                    }
                    old.control.lock().detach(socket);
                    // abort() would send a RST into the new connection.
                    socket_set.remove(old.handle);
                    old.activity.close(&busy);
                    sockets.remove(&key);
                }

                // The window is only a promise. Storage follows the data and is
                // returned when the connection rests, so idle sockets do not
                // count towards the limits on larger windows.
                let (window, bridge) = receive.capacities(busy.load(Ordering::Relaxed));
                let mut socket = TcpSocket::new(
                    TcpSocketBuffer::elastic(window as usize),
                    TcpSocketBuffer::elastic(tcp_send_buffer_size as usize),
                );
                socket.set_keep_alive(Some(Duration::from_secs(28)));
                // FIXME: It should follow system's setting. 7200 is Linux's default.
                socket.set_timeout(Some(Duration::from_secs(7200)));
                // NO ACK delay
                // socket.set_ack_delay(None);

                if let Err(err) = socket.listen(dst_addr) {
                    error!("listen error: {:?}", err);
                    continue;
                }

                trace!("created TCP connection for {} <-> {}", src_addr, dst_addr);

                let control = Arc::new(SpinMutex::new(TcpSocketControl::new(
                    bridge,
                    tcp_send_buffer_size,
                )));

                stream_tx
                    .send(TcpStream {
                        src_addr,
                        dst_addr,
                        notify: notify.clone(),
                        control: control.clone(),
                    })
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                busy.fetch_add(1, Ordering::Relaxed);
                sockets.insert(
                    key,
                    Connection {
                        handle: socket_set.add(socket),
                        initial_seq,
                        control,
                        activity: Activity::Busy,
                    },
                );
            }

            let before_poll = Instant::now();
            let updated_sockets = iface.poll(before_poll, &mut device, &mut socket_set);
            if matches!(
                updated_sockets,
                smoltcp::iface::PollResult::SocketStateChanged
            ) {
                trace!("VirtDevice::poll costed {}", Instant::now() - before_poll);
            }

            // Check all the sockets' status
            let mut sockets_to_remove = Vec::new();
            // One deadline for the group, only while a drained buffer
            // awaits confirmation. Otherwise look for one during normal polls.
            let check_idle = !matches!(next_check, Some(at) if at > before_poll);
            if check_idle {
                next_check = None;
            }

            let input_drained = !iface_ingress_tx_avail.load(Ordering::Acquire);
            let mut queued_data = false;
            for (&key, connection) in &mut sockets {
                let socket = socket_set.get_mut::<TcpSocket>(connection.handle);
                // A handshake RST returns a passive socket to LISTEN. Our
                // listeners are single-use. Never discard a new listener
                // while backpressure could still be holding its first SYN.
                if input_drained && socket.state() == TcpState::Listen {
                    socket.close();
                }
                let mut control = connection.control.lock();

                let closed = socket.state() == TcpState::Closed;

                // SHUT_WR — only close once the send_buffer has been fully
                // drained into the smoltcp socket.  Closing earlier transitions
                // the socket to FIN_WAIT_1, making can_send() return false, so
                // the send loop below never runs and the remaining data is lost.
                // Wait for the handshake as well: smoltcp miscounts the ACK of
                // its SYN once the socket left SYN_RECEIVED and never sends FIN.
                if !closed && control.ready_to_close(socket.state()) {
                    trace!("closing TCP Write Half, {:?}", socket.state());

                    socket.close();
                    control.send_state = TcpSocketState::Closing;
                }

                // Check if readable
                let mut wake_receiver = false;
                if socket.can_recv() {
                    connection.activity.touch(&busy);
                    control.recv_idle = false;
                    if let Some(size) = bridge_growth(
                        &control.recv_buffer,
                        socket.recv_queue(),
                        control.recv_buffer_size,
                    ) {
                        // Only this task installs or retires a receive ring.
                        // Do not hold the stream lock while allocating it.
                        drop(control);
                        let storage = vec![0; size];
                        control = connection.control.lock();
                        install_bridge(&mut control.recv_buffer, storage);
                    }
                }
                while socket.can_recv() && !control.recv_buffer.is_full() {
                    let result = socket.recv(|buffer| {
                        let n = control.recv_buffer.enqueue_slice(buffer);
                        (n, ())
                    });

                    match result {
                        Ok(..) => wake_receiver = true,
                        Err(err) => {
                            error!("socket recv error: {:?}, {:?}", err, socket.state());

                            // Don't know why. Abort the connection.
                            socket.abort();

                            if matches!(control.recv_state, TcpSocketState::Normal) {
                                control.recv_state = TcpSocketState::Closed;
                            }
                            wake_receiver = true;

                            // The socket will be recycled in the next poll.
                            break;
                        }
                    }
                }

                // If socket is not in ESTABLISH, FIN-WAIT-1, FIN-WAIT-2,
                // the local client have closed our receiver.
                let states = [
                    TcpState::Listen,
                    TcpState::SynReceived,
                    TcpState::Established,
                    TcpState::FinWait1,
                    TcpState::FinWait2,
                ];
                if matches!(control.recv_state, TcpSocketState::Normal)
                    && !socket.may_recv()
                    && !states.contains(&socket.state())
                {
                    trace!("closed TCP Read Half, {:?}", socket.state());

                    // Let TcpStream::poll_read returns EOF.
                    control.recv_state = TcpSocketState::Closed;
                    wake_receiver = true;
                }

                if wake_receiver && control.recv_waker.is_some() {
                    if let Some(waker) = control.recv_waker.take() {
                        waker.wake();
                    }
                }

                if closed {
                    // The final ACK can arrive while the reader's ring is full.
                    // Complete shutdown now, but keep any unread bytes in smoltcp
                    // until poll_read makes space or the reader drops the stream.
                    control.send_state = TcpSocketState::Closed;
                    if let Some(waker) = control.send_waker.take() {
                        waker.wake();
                    }
                    if control.recv_state != TcpSocketState::Normal {
                        sockets_to_remove.push(key);
                        trace!("closed TCP connection");
                    }
                    continue;
                }

                // Check if writable
                let mut wake_sender = false;
                if socket.can_send() && !control.send_buffer.is_empty() {
                    connection.activity.touch(&busy);
                    socket.reserve_send(control.send_buffer.len());
                }
                while socket.can_send() && !control.send_buffer.is_empty() {
                    let result = socket.send(|buffer| {
                        let n = control.send_buffer.dequeue_slice(buffer);
                        (n, n)
                    });

                    match result {
                        Ok(0) => break,
                        Ok(_) => {
                            queued_data = true;
                            wake_sender = true;
                        }
                        Err(err) => {
                            error!("socket send error: {:?}, {:?}", err, socket.state());

                            // Don't know why. Abort the connection.
                            socket.abort();

                            if matches!(control.send_state, TcpSocketState::Normal) {
                                control.send_state = TcpSocketState::Closed;
                            }
                            wake_sender = true;

                            // The socket will be recycled in the next poll.
                            break;
                        }
                    }
                }

                if wake_sender && control.send_waker.is_some() {
                    if let Some(waker) = control.send_waker.take() {
                        waker.wake();
                    }
                }

                if check_idle {
                    let retired =
                        control.check_idle_send(socket.send_queue(), before_poll, &mut next_check);
                    let received = control.check_idle_receive(before_poll, &mut next_check);
                    drop(control);
                    drop(retired);
                    drop(received);
                    if socket.recv_queue() == 0
                        && socket.send_queue() == 0
                        && connection.activity.rest(&busy, before_poll, &mut next_check)
                    {
                        socket.release_buffers();
                    }
                }
            }

            for key in sockets_to_remove {
                let connection = sockets.remove(&key).unwrap();
                connection.activity.close(&busy);
                socket_set.remove(connection.handle);
            }

            // Backpressure always yields. Empty groups have no TCP timers
            // and are woken by the next frame, including ICMP.
            if iface_ingress_tx_avail.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            } else if sockets.is_empty() {
                notify.notified().await;
            } else {
                let delay = iface.poll_delay(before_poll, &socket_set);
                // The bridge just filled a socket after iface.poll(). Give
                // smoltcp one turn to emit those bytes without rescheduling.
                // Never spin on a timer, a full window, or a stalled sender.
                if queued_data && !repolled && delay == Some(Duration::ZERO) {
                    repolled = true;
                    continue;
                }
                let mut next_duration = delay.unwrap_or(Duration::from_millis(5));
                if let Some(at) = next_check {
                    next_duration = next_duration.min(at - before_poll);
                }
                if next_duration != Duration::ZERO {
                    let _ = tokio::time::timeout(
                        tokio::time::Duration::from(next_duration),
                        notify.notified(),
                    )
                    .await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
            repolled = false;
        }
    }
}

pub struct TcpListener {
    stream_rx: UnboundedReceiver<TcpStream>,
}

impl TcpListener {
    pub(super) fn new(
        tcp_rx: Receiver<AnyIpPktFrame>,
        stack_tx: Sender<AnyIpPktFrame>,
        mtu: usize,
        receive: ReceiveBuffers,
        tcp_send_buffer_size: u32,
    ) -> std::io::Result<(Runner, Self)> {
        let (stream_tx, stream_rx) = unbounded_channel();
        // The window budget includes all groups. Only this task allocates
        // and removes sockets, so the admission check and insert are serial.
        let busy = Arc::new(AtomicUsize::new(0));
        let mut inputs = Vec::with_capacity(TCP_GROUPS);
        let mut runners = FuturesUnordered::new();
        for _ in 0..TCP_GROUPS {
            let (mut device, frames, pending) = VirtualDevice::new(stack_tx.clone(), mtu);
            let iface = Self::create_interface(&mut device)?;
            let notify = Arc::new(Notify::new());
            let (accepts, socket_rx) = unbounded_channel();
            runners.push(TcpListenerRunner::handle_socket(
                notify.clone(),
                device,
                iface,
                pending.clone(),
                socket_rx,
                busy.clone(),
                stream_tx.clone(),
                receive,
                tcp_send_buffer_size,
            ));
            inputs.push(Ingress {
                notify,
                frames,
                pending,
                accepts,
            });
        }
        let runner = Runner::new(async move {
            tokio::select! {
                v = TcpListenerRunner::handle_packet(inputs, tcp_rx) => v,
                v = runners.select_next_some() => v,
            }
        });

        Ok((runner, Self { stream_rx }))
    }

    fn create_interface<D>(device: &mut D) -> std::io::Result<Interface>
    where
        D: Device + ?Sized,
    {
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let mut iface = Interface::new(iface_config, device, Instant::now());
        iface.update_ip_addrs(|ip_addrs| {
            ip_addrs
                .push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0))
                .expect("iface IPv4");
            ip_addrs
                .push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0))
                .expect("iface IPv6");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, e))?;
        iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, e))?;
        iface.set_any_ip(true);
        Ok(iface)
    }
}

impl Stream for TcpListener {
    type Item = (TcpStream, SocketAddr, SocketAddr);

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.stream_rx.poll_recv(cx).map(|stream| {
            stream.map(|stream| {
                let local_addr = *stream.local_addr();
                let remote_addr: SocketAddr = *stream.remote_addr();
                (stream, local_addr, remote_addr)
            })
        })
    }
}

pub struct TcpStream {
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    notify: SharedNotify,
    control: SharedControl,
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut control = self.control.lock();

        if matches!(control.recv_state, TcpSocketState::Normal) {
            control.recv_state = TcpSocketState::Close;
        }

        if matches!(control.send_state, TcpSocketState::Normal) {
            control.send_state = TcpSocketState::Close;
        }

        self.notify.notify_one();
    }
}

impl TcpStream {
    pub fn local_addr(&self) -> &SocketAddr {
        &self.src_addr
    }

    pub fn remote_addr(&self) -> &SocketAddr {
        &self.dst_addr
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut control = self.control.lock();

        // Read from buffer
        if control.recv_buffer.is_empty() {
            // If socket is already closed / half closed, just return EOF directly.
            if matches!(control.recv_state, TcpSocketState::Closed) {
                return Ok(()).into();
            }

            // Nothing could be read. Wait for notify.
            if let Some(old_waker) = control.recv_waker.replace(cx.waker().clone()) {
                if !old_waker.will_wake(cx.waker()) {
                    old_waker.wake();
                }
            }

            return Poll::Pending;
        }

        let count = buf.remaining().min(control.recv_buffer.len());
        let recv_buf = buf.initialize_unfilled_to(count);
        let n = control.recv_buffer.dequeue_slice(recv_buf);
        buf.advance(n);

        if n > 0 {
            self.notify.notify_one();
        }

        Ok(()).into()
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut control = self.control.lock();

        // If state == Close | Closing | Closed, the TCP stream WR half is closed.
        if !matches!(control.send_state, TcpSocketState::Normal) {
            return Err(std::io::ErrorKind::BrokenPipe.into()).into();
        }

        // Allocate outside the spin lock. Only the stream can install a
        // buffer, but the stack can close the socket while the lock is free.
        if buf.is_empty() {
            return Ok(0).into();
        }
        if let Some(size) = bridge_growth(&control.send_buffer, buf.len(), control.send_buffer_size)
        {
            drop(control);
            let storage = vec![0; size];
            control = self.control.lock();
            if control.send_state != TcpSocketState::Normal {
                drop(control);
                return Err(std::io::ErrorKind::BrokenPipe.into()).into();
            }
            install_bridge(&mut control.send_buffer, storage);
        }

        if control.send_buffer.is_full() {
            if let Some(old_waker) = control.send_waker.replace(cx.waker().clone()) {
                if !old_waker.will_wake(cx.waker()) {
                    old_waker.wake();
                }
            }

            return Poll::Pending;
        }

        let n = control.send_buffer.enqueue_slice(buf);

        if n > 0 {
            control.send_idle = false;
            self.notify.notify_one();
        }

        Ok(n).into()
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Ok(()).into()
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut control = self.control.lock();

        if matches!(control.send_state, TcpSocketState::Closed) {
            return Ok(()).into();
        }

        // SHUT_WR
        if matches!(control.send_state, TcpSocketState::Normal) {
            control.send_state = TcpSocketState::Close;
        }

        if let Some(old_waker) = control.send_waker.replace(cx.waker().clone()) {
            if !old_waker.will_wake(cx.waker()) {
                old_waker.wake();
            }
        }

        self.notify.notify_one();

        Poll::Pending
    }
}

#[cfg(test)]
mod tests;
