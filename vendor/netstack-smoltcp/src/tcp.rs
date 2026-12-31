use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll, Waker},
};

use futures::Stream;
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

    // Reuse the stack-wide idle deadline for both directions. Receiving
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

    fn capacities(self, open: usize) -> (u32, u32) {
        for (slots, window) in self.tiers {
            if open < slots {
                let window = window.max(self.window);
                return (window, window.min(self.burst_bridge_limit));
            }
        }
        (self.window, self.window.min(self.bridge_limit))
    }
}

struct TcpListenerRunner;

impl TcpListenerRunner {
    #[allow(clippy::too_many_arguments)]
    fn create(
        device: VirtualDevice,
        iface: Interface,
        iface_ingress_tx: UnboundedSender<Vec<u8>>,
        iface_ingress_tx_avail: Arc<AtomicBool>,
        tcp_rx: Receiver<AnyIpPktFrame>,
        stream_tx: UnboundedSender<TcpStream>,
        receive: ReceiveBuffers,
        tcp_send_buffer_size: u32,
    ) -> Runner {
        Runner::new(async move {
            let notify = Arc::new(Notify::new());
            let (socket_tx, socket_rx) = unbounded_channel();
            let res = tokio::select! {
                v = Self::handle_packet(notify.clone(), iface_ingress_tx, iface_ingress_tx_avail.clone(), tcp_rx, socket_tx) => v,
                v = Self::handle_socket(notify, device, iface, iface_ingress_tx_avail, socket_rx, stream_tx, receive, tcp_send_buffer_size) => v,
            };
            res?;
            trace!("VirtDevice::poll thread exited");
            Ok(())
        })
    }

    async fn handle_packet(
        notify: SharedNotify,
        iface_ingress_tx: UnboundedSender<Vec<u8>>,
        iface_ingress_tx_avail: Arc<AtomicBool>,
        mut tcp_rx: Receiver<AnyIpPktFrame>,
        socket_tx: UnboundedSender<IncomingSyn>,
    ) -> std::io::Result<()> {
        while let Some(frame) = tcp_rx.recv().await {
            let packet = match IpPacket::new_checked(frame.as_slice()) {
                Ok(p) => p,
                Err(err) => {
                    error!("invalid TCP IP packet: {:?}", err,);
                    continue;
                }
            };

            // Specially handle icmp packet by TCP interface.
            if matches!(packet.protocol(), IpProtocol::Icmp | IpProtocol::Icmpv6) {
                iface_ingress_tx
                    .send(frame)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                iface_ingress_tx_avail.store(true, Ordering::Release);
                notify.notify_one();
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
            // Forward retransmitted SYNs to TCP too. Only the socket owner
            // can tell whether this pair of endpoints needs a new stream.
            if packet.syn() && !packet.ack() && !packet.rst() && !packet.fin() {
                let src = SocketAddr::new(src_ip, packet.src_port());
                let dst = SocketAddr::new(dst_ip, packet.dst_port());
                // smoltcp binds a passive socket to its peer only after it
                // consumes the SYN. Let it process all earlier packets first
                // (including a previous SYN, RST, FIN, or final ACK closing
                // LAST-ACK) before deciding whether to replace the tuple.
                while iface_ingress_tx_avail.load(Ordering::Acquire) {
                    tokio::task::yield_now().await;
                }
                socket_tx
                    .send((src, dst, packet.seq_number()))
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
            }

            // Pipeline tcp stream packet
            iface_ingress_tx
                .send(frame)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
            iface_ingress_tx_avail.store(true, Ordering::Release);
            notify.notify_one();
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
        stream_tx: UnboundedSender<TcpStream>,
        receive: ReceiveBuffers,
        tcp_send_buffer_size: u32,
    ) -> std::io::Result<()> {
        let mut sockets: HashMap<(SocketAddr, SocketAddr), Connection> = HashMap::new();
        let mut socket_set = SocketSet::new(vec![]);
        let mut next_check = None;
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
                    sockets.remove(&key);
                }

                // Only a bounded number of live sockets can use larger windows.
                // Account for sockets still draining data or waiting for FIN.
                let (window, bridge) = receive.capacities(sockets.len());
                let mut socket = TcpSocket::new(
                    TcpSocketBuffer::new(vec![0u8; window as usize]),
                    TcpSocketBuffer::new(vec![0u8; tcp_send_buffer_size as usize]),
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
                sockets.insert(
                    key,
                    Connection {
                        handle: socket_set.add(socket),
                        initial_seq,
                        control,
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
            // One deadline for the whole stack, only while a drained buffer
            // awaits confirmation. Otherwise look for one during normal polls.
            let check_idle = !matches!(next_check, Some(at) if at > before_poll);
            if check_idle {
                next_check = None;
            }

            let input_drained = !iface_ingress_tx_avail.load(Ordering::Acquire);
            for (&key, connection) in &sockets {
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
                    control.recv_idle = false;
                    if control.recv_buffer.capacity() == 0 {
                        // Only this task installs or retires a receive ring.
                        // Do not hold the stream lock while allocating it.
                        let size = control.recv_buffer_size;
                        drop(control);
                        let ring = RingBuffer::new(vec![0u8; size as usize]);
                        control = connection.control.lock();
                        control.recv_buffer = ring;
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
                while socket.can_send() && !control.send_buffer.is_empty() {
                    let result = socket.send(|buffer| {
                        let n = control.send_buffer.dequeue_slice(buffer);
                        (n, ())
                    });

                    match result {
                        Ok(..) => wake_sender = true,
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
                }
            }

            for key in sockets_to_remove {
                let connection = sockets.remove(&key).unwrap();
                socket_set.remove(connection.handle);
            }

            // Ensure every loop iteration yields to the runtime. When egress
            // capacity is available OR when `poll_delay` returns ZERO ("re-poll
            // now"), this loop otherwise takes no `.await`, so under an active
            // flow it busy-spins. Because `handle_socket` and `handle_packet`
            // are arms of one `tokio::select!` future, a never-yielding
            // `handle_socket` never returns control to the sibling SYN-accept
            // arm: one core pins flat at 100% and new inbound connections are
            // starved (observed as connect timeouts with no SYN-ACK). A
            // cooperative `yield_now()` keeps the re-poll just as prompt while
            // letting `handle_packet` make progress. The timed-park path and the
            // 5 ms idle fallback are unchanged, so there is no missed-wake risk.
            if iface_ingress_tx_avail.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            } else {
                let mut next_duration = iface
                    .poll_delay(before_poll, &socket_set)
                    .unwrap_or(Duration::from_millis(5));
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
        let (mut device, iface_ingress_tx, iface_ingress_tx_avail) =
            VirtualDevice::new(stack_tx, mtu);
        let iface = Self::create_interface(&mut device)?;

        let (stream_tx, stream_rx) = unbounded_channel();

        let runner = TcpListenerRunner::create(
            device,
            iface,
            iface_ingress_tx,
            iface_ingress_tx_avail,
            tcp_rx,
            stream_tx,
            receive,
            tcp_send_buffer_size,
        );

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
        if control.send_buffer.capacity() == 0 {
            if buf.is_empty() {
                return Ok(0).into();
            }
            let size = control.send_buffer_size;
            drop(control);
            let storage = vec![0u8; size as usize];
            control = self.control.lock();
            if control.send_state != TcpSocketState::Normal {
                drop(control);
                return Err(std::io::ErrorKind::BrokenPipe.into()).into();
            }
            control.send_buffer = RingBuffer::new(storage);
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
