//! One actively opened TCP connection: sequence bookkeeping, loss recovery
//! with SACK and RACK-TLP (RFC 8985), and receive window tuning. It performs
//! no I/O itself; the engine feeds it segments and takes packets out.
use super::{
    buffer::{Ranges, ReceiveBuffer, SendBuffer},
    congestion::{Algorithm, Control, Settled, Window},
    wire::{ACK, FIN, Header, PSH, RST, SYN, Segment, Trouble, headers},
};
use std::{
    collections::{BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::ReadBuf;

const MS: Duration = Duration::from_millis(1);
const DELAYED_ACK: Duration = Duration::from_millis(25);
const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// Kept above the round trip even when it hardly varies, as Linux does.
const MIN_VARIATION: Duration = Duration::from_millis(200);
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_ATTEMPTS: u32 = 7;
const MAX_TIMEOUTS: u32 = 15;
/// mihomo's settings for connections inside a tunnel.
const KEEPALIVE: Duration = Duration::from_secs(15);
const KEEPALIVE_PROBES: u32 = 9;
/// How long a connection the application has closed waits for the peer.
const LINGER: Duration = Duration::from_secs(60);

/// Lets the window reach 16 MiB in steps of 256 bytes.
const WINDOW_SCALE: u8 = 8;
const INITIAL_RECEIVE_WINDOW: u64 = 256 * 1024;
const MAX_RECEIVE_WINDOW: u64 = 0xffff << WINDOW_SCALE;
/// Accepted from the application beyond what the congestion window covers.
const MIN_UNSENT: u64 = 64 * 1024;
const MAX_UNSENT: u64 = 4 << 20;
const MIN_MSS: usize = 216;
const DEFAULT_PEER_MSS: usize = 536;
/// Lower limits for path MTU reports.
const MIN_MTU_V4: usize = 576;
const MIN_MTU_V6: usize = 1280;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Connecting,
    Open,
    /// Nothing more is sent. Received data can still be read.
    Closed,
}

/// A segment in flight, or waiting to be sent again.
#[derive(Debug)]
struct Sent {
    start: u64,
    length: u32,
    fin: bool,
    /// Number of its latest transmission.
    packet: u64,
    at: Instant,
    retransmitted: bool,
    sacked: bool,
    lost: bool,
}

impl Sent {
    fn end(&self) -> u64 {
        self.start + u64::from(self.length) + u64::from(self.fin)
    }

    fn size(&self) -> u64 {
        self.end() - self.start
    }
}

#[derive(Debug, Clone, Copy)]
struct Transmission {
    packet: u64,
    start: u64,
    at: Instant,
}

/// The most recently sent segment known to have arrived.
#[derive(Debug, Clone, Copy)]
struct Rack {
    packet: u64,
    rtt: Duration,
}

/// What to restore when a loss turns out not to have happened.
#[derive(Debug)]
struct Undo {
    window: Window,
    /// Retransmissions not yet reported as duplicates.
    pending: u32,
    retransmitted: bool,
}

#[derive(Debug, Default)]
struct Timers {
    retransmit: Option<Instant>,
    reorder: Option<Instant>,
    pace: Option<Instant>,
    persist: Option<Instant>,
    ack: Option<Instant>,
    keepalive: Option<Instant>,
    linger: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct Connection {
    local: SocketAddr,
    remote: SocketAddr,
    state: State,
    error: Option<io::ErrorKind>,
    reader: Option<Waker>,
    writer: Option<Waker>,
    /// The application dropped the stream.
    orphaned: bool,
    timers: Timers,
    /// Earliest pending timer the engine holds for this connection.
    armed: Option<Instant>,

    // Sending. Offset 0 is the first byte after the SYN.
    initial_seq: u32,
    buffer: SendBuffer,
    acknowledged: u64,
    next: u64,
    closing: bool,
    mss: usize,
    peer_scale: u8,
    selective: bool,
    peer_limit: u64,
    /// Sequence and acknowledgement of the segment that last set the window.
    window_from: (i64, u64),
    sent: VecDeque<Sent>,
    order: VecDeque<Transmission>,
    lost: BTreeSet<u64>,
    sacked: Ranges,
    sacked_segments: usize,
    in_flight: u64,
    packet: u64,
    duplicate_acks: u32,
    control: Control,
    /// Packets numbered below were sent before the last window reduction.
    recovery: u64,
    /// Stream position to pass before that reduction is over.
    recovery_end: u64,
    /// Packets numbered below were sent while the window was full.
    limited: u64,
    highest_delivered: u64,
    rack: Option<Rack>,
    reordering: bool,
    reorder_steps: u32,
    undo: Option<Undo>,
    timed_out: bool,
    smoothed_rtt: Option<Duration>,
    rtt_variation: Duration,
    min_rtt: Duration,
    min_rtt_at: Instant,
    attempts: u32,
    probe: bool,
    probed: bool,
    persist_probe: bool,
    /// Probes sent into a closed window since it last opened.
    persists: u32,
    peer_window_max: u64,
    allowance: f64,
    paced_at: Instant,

    // Receiving. Offset 0 is the first byte after the peer's SYN.
    peer_initial_seq: u32,
    received: ReceiveBuffer,
    receive_next: u64,
    consumed: u64,
    advertised: u64,
    receive_window: u64,
    window_scaled: bool,
    islands: Ranges,
    recent: [u64; 3],
    duplicate: Option<(u64, u64)>,
    peer_fin: Option<u64>,
    finished: bool,
    unacknowledged: u32,
    acknowledge: bool,
    /// Immediate duplicate ACKs already sent for the current hole.
    gap_acks: u8,
    /// Consumed at the start of the current measurement, when it began, and
    /// the previous result.
    tuning: (u64, Instant, u64),
    last_received: Instant,
    keepalives: u32,
    /// Refuse a segment that belongs to no connection of ours.
    refuse: Option<u32>,
    reset: bool,

    scratch_acked: Vec<(u64, u64)>,
    scratch_lost: Vec<(u64, u64)>,
}

impl Connection {
    pub(super) fn new(
        local: SocketAddr,
        remote: SocketAddr,
        initial_seq: u32,
        mtu: usize,
        algorithm: Algorithm,
        now: Instant,
    ) -> Self {
        let mss = (mtu.min(65_535) - headers(local.is_ipv4()).min(mtu)).max(MIN_MSS);
        Self {
            local,
            remote,
            state: State::Connecting,
            error: None,
            reader: None,
            writer: None,
            orphaned: false,
            timers: Timers {
                retransmit: Some(now),
                ..Timers::default()
            },
            armed: None,
            initial_seq,
            buffer: SendBuffer::default(),
            acknowledged: 0,
            next: 0,
            closing: false,
            mss,
            peer_scale: 0,
            selective: false,
            peer_limit: 0,
            window_from: (-1, 0),
            sent: VecDeque::new(),
            order: VecDeque::new(),
            lost: BTreeSet::new(),
            sacked: Ranges::default(),
            sacked_segments: 0,
            in_flight: 0,
            packet: 0,
            duplicate_acks: 0,
            control: Control::new(algorithm, mss, now),
            recovery: 0,
            recovery_end: 0,
            limited: 0,
            highest_delivered: 0,
            rack: None,
            reordering: false,
            reorder_steps: 1,
            undo: None,
            timed_out: false,
            smoothed_rtt: None,
            rtt_variation: Duration::ZERO,
            min_rtt: Duration::MAX,
            min_rtt_at: now,
            attempts: 0,
            probe: false,
            probed: false,
            persist_probe: false,
            persists: 0,
            peer_window_max: 0,
            // The first flight is not held back.
            allowance: f64::INFINITY,
            paced_at: now,
            peer_initial_seq: 0,
            received: ReceiveBuffer::default(),
            receive_next: 0,
            consumed: 0,
            advertised: 0,
            receive_window: INITIAL_RECEIVE_WINDOW,
            window_scaled: false,
            islands: Ranges::default(),
            recent: [0; 3],
            duplicate: None,
            peer_fin: None,
            finished: false,
            unacknowledged: 0,
            gap_acks: 0,
            acknowledge: false,
            tuning: (0, now, 0),
            last_received: now,
            keepalives: 0,
            refuse: None,
            reset: false,
            scratch_acked: Vec::new(),
            scratch_lost: Vec::new(),
        }
    }

    // ---- Application side ----

    pub(super) fn poll_connect(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.state {
            State::Connecting => {
                self.writer = Some(cx.waker().clone());
                Poll::Pending
            }
            State::Open => Poll::Ready(Ok(())),
            State::Closed => Poll::Ready(self.failure().map_or(Ok(()), Err)),
        }
    }

    fn failure(&self) -> Option<io::Error> {
        self.error.map(io::Error::from)
    }

    /// Returns whether the peer has to be told about the freed space.
    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        now: Instant,
    ) -> Poll<io::Result<bool>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(false));
        }
        let read = self.received.read(buf);
        if read == 0 {
            if self.finished {
                return Poll::Ready(Ok(false));
            }
            if let Some(error) = self.failure() {
                return Poll::Ready(Err(error));
            }
            if self.state == State::Closed {
                return Poll::Ready(Ok(false));
            }
            self.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.consumed += read as u64;
        if self.finished || self.state != State::Open {
            return Poll::Ready(Ok(false));
        }
        self.tune_window(now);
        let update = self.window_update_due();
        self.acknowledge |= update;
        Poll::Ready(Ok(update))
    }

    /// Returns how much was accepted.
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.failure() {
            return Poll::Ready(Err(error));
        }
        if self.closing || self.state == State::Closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let room = self.room();
        if room == 0 {
            self.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let length = data.len().min(room as usize);
        self.buffer.write(&data[..length]);
        Poll::Ready(Ok(length))
    }

    /// Unsent bytes are limited to about one round trip of sending.
    fn room(&self) -> u64 {
        let limit = self.control.window().clamp(MIN_UNSENT, MAX_UNSENT);
        limit.saturating_sub(self.buffer.end().saturating_sub(self.next))
    }

    pub(super) fn shutdown(&mut self) -> io::Result<()> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        self.closing = true;
        Ok(())
    }

    /// The application dropped the stream. Unread data means it lost interest
    /// in the middle of an exchange, which the peer learns through a reset.
    pub(super) fn release(&mut self, now: Instant) {
        self.orphaned = true;
        self.reader = None;
        self.writer = None;
        match self.state {
            State::Connecting => self.close(None),
            State::Open if self.received.len() > 0 || self.received.has_gap() => self.abort(None),
            State::Open => {
                self.closing = true;
                self.timers.linger = Some(now + LINGER);
            }
            State::Closed => {}
        }
        self.received.clear();
    }

    /// Stop with a reset.
    fn abort(&mut self, error: Option<io::ErrorKind>) {
        self.reset = self.state == State::Open;
        self.close(error);
    }

    pub(super) fn close(&mut self, error: Option<io::ErrorKind>) {
        if self.state == State::Closed {
            return;
        }
        self.state = State::Closed;
        self.error = error;
        self.timers = Timers::default();
        self.buffer.clear();
        self.sent = VecDeque::new();
        self.order = VecDeque::new();
        self.lost.clear();
        self.sacked.clear();
        self.islands.clear();
        self.undo = None;
        self.scratch_acked = Vec::new();
        self.scratch_lost = Vec::new();
        self.wake();
    }

    fn wake(&mut self) {
        for waker in [self.reader.take(), self.writer.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }

    // ---- Engine side ----

    pub(super) fn is_closed(&self) -> bool {
        self.state == State::Closed && !self.reset && self.refuse.is_none()
    }

    /// Both directions ended in order, so late duplicates of the peer's FIN
    /// still deserve an answer: the sequence numbers to give.
    pub(super) fn farewell(&self) -> Option<(u32, u32)> {
        (self.state == State::Closed && self.finished && self.error.is_none())
            .then(|| (self.seq(self.next), self.peer_seq(self.receive_next)))
    }

    /// The timer to set, if none set so far is early enough, and the one it
    /// replaces.
    pub(super) fn arm(&mut self) -> Option<(Instant, Option<Instant>)> {
        let deadline = self.deadline()?;
        if self.armed.is_some_and(|armed| armed <= deadline) {
            return None;
        }
        Some((deadline, self.armed.replace(deadline)))
    }

    fn deadline(&self) -> Option<Instant> {
        let timers = &self.timers;
        [
            timers.retransmit,
            timers.reorder,
            timers.pace,
            timers.persist,
            timers.ack,
            timers.keepalive,
            timers.linger,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn seq(&self, offset: u64) -> u32 {
        self.initial_seq.wrapping_add(1).wrapping_add(offset as u32)
    }

    fn peer_seq(&self, offset: u64) -> u32 {
        self.peer_initial_seq
            .wrapping_add(1)
            .wrapping_add(offset as u32)
    }

    /// The offset nearest to `reference` that `seq` can stand for.
    fn place(seq: u32, reference_seq: u32, reference: u64) -> i64 {
        reference as i64 + i64::from(seq.wrapping_sub(reference_seq) as i32)
    }

    /// The timer the engine held went off.
    pub(super) fn on_timer(&mut self, now: Instant) {
        self.armed = None;
        let due = |timer: &mut Option<Instant>| timer.take_if(|at| *at <= now).is_some();
        if due(&mut self.timers.linger) {
            if self.sent.is_empty() && self.next > self.buffer.end() {
                return self.abort(None);
            }
            // 仍在发送关闭前写入的数据，由重传与窗口探测判断对端是否还在。
            self.timers.linger = Some(now + LINGER);
        }
        due(&mut self.timers.pace);
        if due(&mut self.timers.ack) {
            self.acknowledge = true;
        }
        if due(&mut self.timers.reorder) {
            self.scratch_acked.clear();
            let prior = self.pipe();
            self.detect_losses(now);
            self.settle(now, prior, None, false);
            self.arm_retransmit(now);
        }
        if due(&mut self.timers.retransmit) {
            self.on_retransmit_timer(now);
        }
        if self.state == State::Open && due(&mut self.timers.persist) {
            let silent = now.saturating_duration_since(self.last_received) > MAX_TIMEOUT * 2;
            if self.persists >= MAX_TIMEOUTS && (silent || self.orphaned) {
                return self.abort(Some(io::ErrorKind::TimedOut));
            }
            self.persists += 1;
            self.persist_probe = true;
        }
        if self.state == State::Open && due(&mut self.timers.keepalive) {
            let due = self.last_received + KEEPALIVE * (self.keepalives + 1);
            if due > now {
                self.timers.keepalive = Some(due);
            } else if !self.sent.is_empty() {
                // Retransmissions already ask whether the peer is there.
                self.timers.keepalive = Some(now + KEEPALIVE);
            } else if self.keepalives >= KEEPALIVE_PROBES {
                self.abort(Some(io::ErrorKind::TimedOut));
            } else {
                self.keepalives += 1;
                self.timers.keepalive = Some(now + KEEPALIVE);
                self.persist_probe = true;
            }
        }
    }

    fn timeout(&self) -> Duration {
        let base = self.smoothed_rtt.map_or(INITIAL_TIMEOUT, |rtt| {
            rtt + (self.rtt_variation * 4).max(MIN_VARIATION)
        });
        (base * (1 << self.attempts.max(self.persists).min(10))).min(MAX_TIMEOUT)
    }

    fn arm_retransmit(&mut self, now: Instant) {
        self.timers.retransmit = None;
        if self.sent.is_empty() {
            return;
        }
        let timeout = self.timeout();
        let recovering = !self.lost.is_empty() || self.recovering();
        self.timers.retransmit = Some(
            now + match self.smoothed_rtt {
                // 尾部丢包没有后续确认来触发重传，先提前探测一次。
                Some(rtt)
                    if self.selective && !self.probed && !recovering && self.attempts == 0 =>
                {
                    let single = self.sent.len() == 1;
                    (rtt * 2 + if single { MIN_VARIATION / 2 } else { MS * 2 })
                        .max(MS * 10)
                        .min(timeout)
                }
                _ => timeout,
            },
        );
    }

    fn recovering(&self) -> bool {
        self.acknowledged < self.recovery_end
    }

    fn on_retransmit_timer(&mut self, now: Instant) {
        if self.state == State::Connecting {
            if self.attempts >= CONNECT_ATTEMPTS {
                self.close(Some(io::ErrorKind::TimedOut));
            }
            // `transmit` sends the SYN and sets the next deadline.
            return;
        }
        if self.sent.is_empty() {
            return;
        }
        let recovering = !self.lost.is_empty() || self.recovering();
        if self.selective && !self.probed && !recovering && self.attempts == 0 {
            self.probed = true;
            self.probe = true;
            // The probe itself arms the timeout when it leaves.
            self.timers.retransmit = Some(now + self.timeout());
            return;
        }
        if self.attempts >= MAX_TIMEOUTS {
            return self.close(Some(io::ErrorKind::TimedOut));
        }
        let prior = self.pipe();
        if self.sent.front().is_some_and(|sent| sent.sacked) {
            // 对端丢弃了先前确认过的乱序数据，此前的选择确认全部作废。
            self.sacked.clear();
            self.sacked_segments = 0;
            for sent in &mut self.sent {
                if std::mem::take(&mut sent.sacked) {
                    sent.lost = true;
                    self.lost.insert(sent.start);
                }
            }
        }
        if self.attempts == 0 {
            self.undo = self.control.snapshot().map(|window| Undo {
                window,
                pending: 0,
                retransmitted: false,
            });
            self.timed_out = true;
        }
        self.scratch_acked.clear();
        self.scratch_lost.clear();
        for sent in &mut self.sent {
            if !sent.sacked && !sent.lost {
                sent.lost = true;
                self.lost.insert(sent.start);
                self.scratch_lost.push((sent.packet, sent.size()));
            }
        }
        self.scratch_lost.sort_unstable();
        self.order.clear();
        self.in_flight = 0;
        self.duplicate_acks = 0;
        self.probe = false;
        self.timers.reorder = None;
        self.timers.pace = None;
        self.recovery = self.packet;
        self.recovery_end = self.next;
        self.control.on_timeout(now);
        self.report(now, prior, None, true);
        self.attempts += 1;
        self.timers.retransmit = Some(now + self.timeout());
    }

    /// Bytes believed to be in the network.
    fn pipe(&self) -> u64 {
        // Without SACK each duplicate acknowledgement stands for one arrival.
        self.in_flight
            .saturating_sub(u64::from(self.duplicate_acks) * self.mss as u64)
    }

    // ---- Incoming segments ----

    pub(super) fn on_trouble(&mut self, seq: u32, trouble: Trouble, now: Instant) {
        if self.state == State::Connecting {
            if seq == self.initial_seq {
                match trouble {
                    Trouble::Refused => self.close(Some(io::ErrorKind::ConnectionRefused)),
                    Trouble::Unreachable => self.close(Some(io::ErrorKind::HostUnreachable)),
                    Trouble::TooBig(_) => {}
                }
            }
            return;
        }
        let Trouble::TooBig(mtu) = trouble else {
            return;
        };
        let offset = Self::place(seq, self.seq(self.acknowledged), self.acknowledged);
        if self.state != State::Open
            || offset < self.acknowledged as i64
            || offset >= self.next as i64
        {
            return;
        }
        let ipv4 = self.local.is_ipv4();
        let floor = if ipv4 { MIN_MTU_V4 } else { MIN_MTU_V6 };
        // Old routers do not say what fits.
        let mtu = if mtu == 0 { floor } else { mtu.max(floor) };
        let mss = mtu - headers(ipv4);
        if mss >= self.mss {
            return;
        }
        self.mss = mss;
        self.control.set_mss(mss);
        // 过大的报文都没有送达，这不是拥塞，直接按新长度重发。
        for sent in &mut self.sent {
            if sent.length as usize > mss && !sent.sacked && !sent.lost {
                sent.lost = true;
                self.in_flight -= sent.size();
                self.lost.insert(sent.start);
            }
        }
        self.arm_retransmit(now);
    }

    /// Batch normal ACKs, but keep the first three indications of a short
    /// gap separate so the peer can fast retransmit a missing segment.
    /// Larger gaps often span an entire offloaded batch.
    pub(super) fn on_segment(&mut self, segment: &Segment, packet: Vec<u8>, now: Instant) -> bool {
        let next = self.receive_next;
        match self.state {
            State::Connecting => self.on_handshake(segment, now),
            State::Open => self.on_open_segment(segment, packet, now),
            State::Closed => {}
        }
        if self.receive_next != next {
            self.gap_acks = 0;
        }
        self.state == State::Open
            && self.acknowledge
            && !segment.payload.is_empty()
            && self.gap_acks < 3
            && self
                .received
                .gap_within(self.receive_next, 2 * self.mss as u64)
    }

    /// Called only after reserving output space. If the queue is full,
    /// transmit() will still send the cumulative ACK and latest SACK blocks.
    pub(super) fn gap_ack(&mut self) -> Vec<u8> {
        if self.received.has_gap() {
            self.gap_acks += 1;
        }
        let packet = self.transmit_ack(self.next);
        self.finish();
        packet
    }

    fn on_handshake(&mut self, segment: &Segment, now: Instant) {
        if segment.has(ACK) && segment.ack != self.initial_seq.wrapping_add(1) {
            if !segment.has(RST) {
                self.refuse = Some(segment.ack);
            }
            return;
        }
        if segment.has(RST) {
            if segment.has(ACK) {
                self.close(Some(io::ErrorKind::ConnectionRefused));
            }
            return;
        }
        if !segment.has(SYN) || !segment.has(ACK) {
            return;
        }
        self.peer_initial_seq = segment.seq;
        let mss = segment.mss.map_or(DEFAULT_PEER_MSS, usize::from);
        self.mss = self.mss.min(mss.max(MIN_MSS));
        self.control.set_mss(self.mss);
        self.selective = segment.sack_permitted;
        self.window_scaled = segment.scale.is_some();
        self.peer_scale = segment.scale.unwrap_or(0);
        if !self.window_scaled {
            self.receive_window = self.receive_window.min(0xffff);
        }
        // The window of a SYN is never scaled.
        self.peer_limit = u64::from(segment.window);
        self.advertised = self.receive_window.min(0xffff);
        self.state = State::Open;
        self.acknowledge = true;
        self.last_received = now;
        self.tuning = (0, now, 0);
        self.timers.retransmit = None;
        self.timers.keepalive = Some(now + KEEPALIVE);
        if self.attempts == 1 {
            self.sample_rtt(now.saturating_duration_since(self.paced_at), now);
        }
        self.attempts = 0;
        self.paced_at = now;
        self.wake();
    }

    fn on_open_segment(&mut self, segment: &Segment, packet: Vec<u8>, now: Instant) {
        let start = Self::place(
            segment.seq,
            self.peer_seq(self.receive_next),
            self.receive_next,
        );
        let next = self.receive_next as i64;
        let limit = self.advertised.max(self.receive_next) as i64;
        let length = segment.payload.len() as i64;
        let end = start + length + i64::from(segment.has(FIN));
        if segment.has(RST) {
            if start == next {
                self.close(Some(io::ErrorKind::ConnectionReset));
            } else if start > next && start < limit.max(next + 1) {
                self.acknowledge = true;
            }
            return;
        }
        if segment.has(SYN) {
            self.acknowledge = true;
            return;
        }
        let acceptable = if end == start {
            start >= next && start <= limit
        } else {
            end > next && start < limit
        };
        if !acceptable {
            self.acknowledge = true;
            if end <= next && length > 0 && start >= 0 {
                self.duplicate = Some((start as u64, (start + length) as u64));
            }
        }
        self.last_received = now;
        self.keepalives = 0;
        if !segment.has(ACK) {
            return;
        }
        let ack = Self::place(segment.ack, self.seq(self.acknowledged), self.acknowledged);
        if ack > self.next as i64 {
            self.acknowledge = true;
            return;
        }
        if ack >= 0 {
            self.on_ack(ack as u64, start, segment, now);
        }
        if self.state != State::Open || !acceptable || end == start {
            return;
        }
        if self.orphaned && length > 0 {
            // 应用已不再读取，与内核一样用复位告知对端。
            return self.abort(None);
        }
        self.on_payload(start, segment, packet, limit as u64);
    }

    fn on_payload(&mut self, start: i64, segment: &Segment, packet: Vec<u8>, limit: u64) {
        let next = self.receive_next;
        let mut range = segment.payload.clone();
        let mut offset = start.max(0) as u64;
        if start < next as i64 {
            // 部分重复，只取新的字节。
            let known = (next as i64 - start) as usize;
            if start >= 0 && !range.is_empty() {
                self.duplicate = Some((offset, next.min(offset + range.len() as u64)));
            }
            range.start = (range.start + known).min(range.end);
            offset = next;
        }
        let stream_end = offset + range.len() as u64;
        let mut fin = segment.has(FIN);
        if stream_end > limit {
            range.end -= (stream_end - limit) as usize;
            fin = false;
            self.acknowledge = true;
        }
        let stream_end = offset + range.len() as u64;
        if fin {
            self.peer_fin.get_or_insert(stream_end);
        }
        if let Some(fin) = self.peer_fin
            && stream_end > fin
        {
            // Nothing follows a FIN.
            range.end -= ((stream_end - fin) as usize).min(range.len());
        }
        let length = range.len() as u64;
        if offset > next {
            if length > 0 {
                let end = offset + length;
                if self
                    .islands
                    .containing(offset)
                    .is_some_and(|(_, known)| end <= known)
                {
                    self.duplicate = Some((offset, end));
                } else if self.received.hold(offset, packet, range.start, range.end) {
                    self.islands.insert(offset, end);
                    self.remember(offset);
                }
            }
            // Report the gap at once.
            self.acknowledge = true;
            return;
        }
        if length > 0 {
            let had_gap = self.received.has_gap();
            self.received.push(packet, range.start, range.end);
            self.receive_next = self.received.advance(next + length);
            self.islands.remove_before(self.receive_next);
            self.unacknowledged += 1;
            if had_gap || self.unacknowledged >= 2 {
                self.acknowledge = true;
            } else if self.timers.ack.is_none() {
                self.timers.ack = Some(self.last_received + DELAYED_ACK);
            }
        }
        if self.peer_fin == Some(self.receive_next) && !self.finished {
            self.finished = true;
            self.receive_next += 1;
            self.acknowledge = true;
        }
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }

    /// Remember which gap report is the most recent (RFC 2018 section 4).
    fn remember(&mut self, offset: u64) {
        let island = self.islands.containing(offset);
        let mut kept = self
            .recent
            .into_iter()
            .filter(|&other| other != 0 && self.islands.containing(other) != island);
        self.recent = [offset, kept.next().unwrap_or(0), kept.next().unwrap_or(0)];
    }

    fn on_ack(&mut self, ack: u64, seq: i64, segment: &Segment, now: Instant) {
        let old_limit = self.peer_limit;
        if ack >= self.acknowledged && (seq, ack) >= self.window_from {
            self.window_from = (seq, ack);
            let window = u64::from(segment.window) << self.peer_scale;
            self.peer_window_max = self.peer_window_max.max(window);
            self.peer_limit = ack + window;
        }
        if self.peer_limit > self.next {
            self.timers.persist = None;
            self.persists = 0;
        }
        if self.sent.is_empty() {
            self.attempts = 0;
            return;
        }
        let prior = self.pipe();
        self.scratch_acked.clear();
        self.scratch_lost.clear();
        let mut newest: Option<(u64, Instant, bool)> = None;
        let mut untouched = false;
        let advanced = ack > self.acknowledged;
        if advanced {
            while let Some(front) = self.sent.front_mut() {
                if front.end() <= ack {
                    let sent = self.sent.pop_front().unwrap();
                    untouched |= !sent.retransmitted && sent.lost;
                    self.deliver(sent, &mut newest, now);
                } else {
                    if front.start < ack {
                        let known = ack - front.start;
                        if front.lost {
                            self.lost.remove(&front.start);
                            self.lost.insert(ack);
                        } else if !front.sacked {
                            self.in_flight -= known;
                        }
                        front.start = ack;
                        front.length -= known as u32;
                    }
                    break;
                }
            }
            self.acknowledged = ack;
            self.buffer.release(ack);
            self.sacked.remove_before(ack);
            self.duplicate_acks = 0;
            self.probed = false;
        }
        let mut spurious = false;
        if self.selective {
            for (index, &(start, end)) in segment.sack[..segment.sack_blocks].iter().enumerate() {
                let reference = self.seq(self.acknowledged);
                let start = Self::place(start, reference, self.acknowledged);
                let end = Self::place(end, reference, self.acknowledged);
                if index == 0 && start < end && self.reports_duplicate(start, end, ack, segment) {
                    spurious |= self.on_duplicate_report();
                    continue;
                }
                if start >= self.acknowledged as i64 && end <= self.next as i64 && start < end {
                    untouched |= self.on_sack(start as u64, end as u64, &mut newest, now);
                }
            }
        } else if !advanced
            && ack == self.acknowledged
            && segment.payload.is_empty()
            && !segment.has(FIN)
            && self.peer_limit == old_limit
        {
            self.duplicate_acks += 1;
        }

        let mut sample = None;
        if let Some((packet, at, retransmitted)) = newest {
            let rtt = now.saturating_duration_since(at);
            if !retransmitted {
                sample = Some(rtt);
                self.sample_rtt(rtt, now);
            }
            if self.rack.is_none_or(|rack| packet > rack.packet) {
                self.rack = Some(Rack { packet, rtt });
            }
        }
        if self.timed_out && (advanced || newest.is_some()) {
            // F-RTO：超时后先到的确认若属于未重传的数据，说明只是延迟突增。
            self.timed_out = false;
            spurious |= untouched;
            if untouched {
                self.revive();
            }
        }
        let progress = !self.scratch_acked.is_empty() || advanced;
        if progress {
            self.attempts = 0;
        }
        if self.selective {
            self.detect_losses(now);
        } else if self.duplicate_acks == 3 || (advanced && self.recovering()) {
            // NewReno：没有选择确认时，每次只能推断最早的一段丢失。
            self.lose_first();
        }
        if spurious && let Some(undo) = self.undo.take() {
            self.control.restore(undo.window);
            self.recovery = 0;
            self.recovery_end = 0;
        }
        if progress || !self.scratch_lost.is_empty() {
            self.settle(now, prior, sample, true);
            self.arm_retransmit(now);
        }
        if self.sent.is_empty() && self.sent.capacity() > 256 {
            self.sent = VecDeque::new();
        }
        self.finish();
        if self.room() > 0
            && let Some(writer) = self.writer.take()
        {
            writer.wake();
        }
    }

    /// Close once both sides ended and nothing remains to be said.
    fn finish(&mut self) {
        let sent = self.sent.is_empty() && self.next > self.buffer.end();
        if self.closing && self.finished && sent && !self.acknowledge {
            self.close(None);
        }
    }

    /// Count one segment as arrived.
    fn deliver(&mut self, sent: Sent, newest: &mut Option<(u64, Instant, bool)>, now: Instant) {
        if sent.sacked {
            self.sacked_segments -= 1;
            return;
        }
        if sent.lost {
            self.lost.remove(&sent.start);
        } else {
            self.in_flight -= sent.size();
        }
        self.scratch_acked.push((sent.packet, sent.size()));
        if !sent.retransmitted && sent.end() <= self.highest_delivered {
            self.reordering = true;
        }
        self.highest_delivered = self.highest_delivered.max(sent.end());
        // 重传后极快到达的确认多半属于原报文，不能用来计时。
        let ambiguous = sent.retransmitted && now.saturating_duration_since(sent.at) < self.min_rtt;
        if !ambiguous && newest.is_none_or(|(packet, ..)| sent.packet > packet) {
            *newest = Some((sent.packet, sent.at, sent.retransmitted));
        }
    }

    /// Returns whether a segment given up for lost arrived after all.
    fn on_sack(
        &mut self,
        start: u64,
        end: u64,
        newest: &mut Option<(u64, Instant, bool)>,
        now: Instant,
    ) -> bool {
        let mut untouched = false;
        let mut at = start;
        while at < end {
            // Skip what earlier acknowledgements already reported.
            if let Some((_, known)) = self.sacked.containing(at) {
                at = known;
                continue;
            }
            let index = self.sent.partition_point(|sent| sent.start < at);
            let Some(sent) = self.sent.get_mut(index).filter(|sent| sent.end() <= end) else {
                break;
            };
            at = sent.end();
            if sent.sacked {
                continue;
            }
            let copy = Sent { ..*sent };
            sent.sacked = true;
            sent.lost = false;
            self.sacked.insert(copy.start, copy.end());
            self.sacked_segments += 1;
            untouched |= copy.lost && !copy.retransmitted;
            self.deliver(copy, newest, now);
        }
        untouched
    }

    /// Whether the first SACK block reports data received twice (RFC 2883).
    fn reports_duplicate(&self, start: i64, end: i64, ack: u64, segment: &Segment) -> bool {
        if end <= ack as i64 {
            return true;
        }
        segment.sack_blocks > 1 && {
            let reference = self.seq(self.acknowledged);
            let (from, to) = segment.sack[1];
            Self::place(from, reference, self.acknowledged) <= start
                && Self::place(to, reference, self.acknowledged) >= end
        }
    }

    /// Returns whether every retransmission of this episode was unnecessary.
    fn on_duplicate_report(&mut self) -> bool {
        // 重排比预想的更久，放宽判丢的等待时间。
        self.reordering = true;
        self.reorder_steps = (self.reorder_steps + 1).min(16);
        self.undo.as_mut().is_some_and(|undo| {
            undo.pending = undo.pending.saturating_sub(1);
            undo.retransmitted && undo.pending == 0
        })
    }

    /// Take back losses declared by a timeout that proved premature.
    fn revive(&mut self) {
        for sent in &mut self.sent {
            if sent.lost && !sent.retransmitted {
                sent.lost = false;
                self.lost.remove(&sent.start);
                self.in_flight += sent.size();
                if self.selective {
                    self.order.push_back(Transmission {
                        packet: sent.packet,
                        start: sent.start,
                        at: sent.at,
                    });
                }
            }
        }
        self.order
            .make_contiguous()
            .sort_unstable_by_key(|transmission| transmission.packet);
    }

    fn lose_first(&mut self) {
        if let Some(first) = self.sent.front_mut()
            && !first.lost
        {
            first.lost = true;
            self.in_flight -= first.size();
            self.lost.insert(first.start);
            self.scratch_lost.push((first.packet, first.size()));
        }
    }

    /// How long a segment may trail later ones before it counts as lost.
    fn reorder_window(&self) -> Duration {
        if !self.reordering && (self.recovering() || self.sacked_segments >= 3) {
            return Duration::ZERO;
        }
        let min = if self.min_rtt == Duration::MAX {
            Duration::ZERO
        } else {
            self.min_rtt
        };
        (min / 4 * self.reorder_steps)
            .min(self.smoothed_rtt.unwrap_or_default())
            .max(MS)
    }

    /// Move overdue segments to `lost`, and time the next check.
    fn detect_losses(&mut self, now: Instant) {
        self.scratch_lost.clear();
        self.timers.reorder = None;
        let Some(rack) = self.rack else { return };
        let window = self.reorder_window();
        while let Some(&transmission) = self.order.front() {
            // In order, each transmission either left the queue with the
            // cumulative ACK or is still at the front. A partial ACK can move
            // the start of that segment, so compare against its end.
            let index = if self
                .sent
                .front()
                .is_none_or(|sent| transmission.start < sent.end())
            {
                0
            } else {
                self.sent
                    .partition_point(|sent| sent.end() <= transmission.start)
            };
            let current = self
                .sent
                .get_mut(index)
                .filter(|sent| sent.packet == transmission.packet && !sent.sacked && !sent.lost);
            let Some(sent) = current else {
                self.order.pop_front();
                continue;
            };
            if transmission.packet > rack.packet {
                break;
            }
            let deadline = transmission.at + rack.rtt + window;
            if deadline > now {
                self.timers.reorder = Some(deadline);
                break;
            }
            sent.lost = true;
            self.in_flight -= sent.size();
            self.scratch_lost.push((sent.packet, sent.size()));
            self.lost.insert(sent.start);
            self.order.pop_front();
        }
        if self.order.is_empty() && self.order.capacity() > 256 {
            self.order = VecDeque::new();
        }
    }

    /// Report new losses and arrivals to the congestion controller.
    fn settle(&mut self, now: Instant, prior: u64, rtt: Option<Duration>, acked: bool) {
        if let Some(&(last, _)) = self.scratch_lost.last()
            && last >= self.recovery
        {
            self.undo = self.control.snapshot().map(|window| Undo {
                window,
                pending: 0,
                retransmitted: false,
            });
            self.recovery = self.packet;
            self.recovery_end = self.next;
            self.control.on_congestion(now);
        }
        if acked {
            self.scratch_acked.sort_unstable();
        }
        self.report(now, prior, rtt, false);
    }

    fn report(&mut self, now: Instant, prior: u64, rtt: Option<Duration>, timeout: bool) {
        if self.scratch_acked.is_empty() && self.scratch_lost.is_empty() {
            return;
        }
        let largest = self.scratch_acked.last().map_or(0, |(packet, _)| *packet);
        let settled = Settled {
            now,
            prior_in_flight: prior,
            in_flight: self.pipe(),
            starved: self.lost.is_empty() && self.buffer.end() <= self.next,
            acked: &self.scratch_acked,
            lost: &self.scratch_lost,
            rtt,
            smoothed_rtt: self.smoothed_rtt.unwrap_or(INITIAL_TIMEOUT),
            min_rtt: if self.min_rtt == Duration::MAX {
                Duration::ZERO
            } else {
                self.min_rtt
            },
            window_limited: largest < self.limited || prior * 2 >= self.control.window(),
            recovering: timeout || largest < self.recovery,
            next_packet: self.packet,
        };
        self.control.on_settled(&settled);
        for scratch in [&mut self.scratch_acked, &mut self.scratch_lost] {
            scratch.clear();
            scratch.shrink_to(256);
        }
    }

    fn sample_rtt(&mut self, rtt: Duration, now: Instant) {
        let rtt = rtt.max(Duration::from_micros(1));
        match self.smoothed_rtt {
            None => {
                self.smoothed_rtt = Some(rtt);
                self.rtt_variation = rtt / 2;
            }
            Some(smoothed) => {
                self.rtt_variation = (self.rtt_variation * 3 + smoothed.abs_diff(rtt)) / 4;
                self.smoothed_rtt = Some((smoothed * 7 + rtt) / 8);
            }
        }
        // 路径可能变长，最小值隔一段时间重新取。
        if rtt <= self.min_rtt || now.saturating_duration_since(self.min_rtt_at) > LINGER {
            self.min_rtt = rtt;
            self.min_rtt_at = now;
        }
    }

    // ---- Receive window ----

    /// Offer twice what the application consumed in the last round trip, and
    /// more while that amount is still growing.
    fn tune_window(&mut self, now: Instant) {
        let (start, since, previous) = self.tuning;
        let interval = self
            .min_rtt
            .min(self.smoothed_rtt.unwrap_or(MS * 100))
            .max(MS);
        if now.saturating_duration_since(since) < interval {
            return;
        }
        let copied = self.consumed - start;
        self.tuning = (self.consumed, now, previous.max(copied));
        if copied <= previous {
            return;
        }
        let mut wanted = copied * 2 + 16 * self.mss as u64;
        if previous > 0 {
            wanted += 2
                * (wanted as u128 * u128::from(copied - previous) / u128::from(previous))
                    .min(u128::from(MAX_RECEIVE_WINDOW)) as u64;
        }
        let cap = if self.window_scaled {
            MAX_RECEIVE_WINDOW
        } else {
            0xffff
        };
        self.receive_window = self.receive_window.max(wanted.min(cap));
    }

    fn window_update_due(&self) -> bool {
        let offered = self.advertised.saturating_sub(self.receive_next);
        let possible = (self.consumed + self.receive_window).saturating_sub(self.receive_next);
        let gain = possible.saturating_sub(offered);
        gain >= (self.receive_window / 2).min(2 * self.mss as u64)
            && offered <= self.receive_window / 2
    }

    /// The window field to send, which also becomes the limit to enforce.
    fn offer(&mut self) -> u16 {
        let limit = (self.consumed + self.receive_window).max(self.advertised);
        let window = limit.saturating_sub(self.receive_next);
        let shift = if self.window_scaled { WINDOW_SCALE } else { 0 };
        // Rounded up so that the promised edge never moves back.
        let field = window.div_ceil(1 << shift).min(0xffff);
        self.advertised = self.advertised.max(self.receive_next + (field << shift));
        field as u16
    }

    // ---- Outgoing segments ----

    pub(super) fn transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(seq) = self.refuse.take() {
            return Some(self.segment(seq, 0, RST, 0, &[], None));
        }
        match self.state {
            State::Connecting => return self.transmit_syn(now),
            State::Closed => {
                return std::mem::take(&mut self.reset).then(|| {
                    let (seq, ack) = (self.seq(self.next), self.peer_seq(self.receive_next));
                    self.segment(seq, ack, RST | ACK, 0, &[], None)
                });
            }
            State::Open => {}
        }
        if self.duplicate.is_some() || (self.acknowledge && self.received.has_gap()) {
            return Some(self.transmit_ack(self.next));
        }
        if let Some(packet) = self.transmit_data(now) {
            return Some(packet);
        }
        if std::mem::take(&mut self.persist_probe) {
            // An old sequence number makes the peer repeat its state.
            return Some(self.transmit_ack(self.acknowledged.wrapping_sub(1)));
        }
        if self.acknowledge {
            let packet = self.transmit_ack(self.next);
            self.finish();
            return Some(packet);
        }
        None
    }

    fn transmit_syn(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.timers.retransmit.is_some_and(|at| at > now) {
            return None;
        }
        self.timers.retransmit = Some(now + self.timeout());
        self.attempts += 1;
        self.paced_at = now;
        let mss = (self.mss as u16).to_be_bytes();
        let options = [2, 4, mss[0], mss[1], 1, 3, 3, WINDOW_SCALE, 1, 1, 4, 2];
        let window = self.receive_window.min(0xffff) as u16;
        Some(self.segment(self.initial_seq, 0, SYN, window, &options, None))
    }

    fn transmit_ack(&mut self, offset: u64) -> Vec<u8> {
        let mut options = [1; 4 + 8 * 4];
        let mut blocks = 0;
        if self.selective {
            let mut add = |(start, end): (u32, u32)| {
                let at = 4 + blocks * 8;
                options[at..at + 4].copy_from_slice(&start.to_be_bytes());
                options[at + 4..at + 8].copy_from_slice(&end.to_be_bytes());
                blocks += 1;
            };
            if let Some((start, end)) = self.duplicate {
                add((self.peer_seq(start), self.peer_seq(end)));
            }
            let mut reported = [None; 3];
            for (index, offset) in self.recent.into_iter().enumerate() {
                let island = self.islands.containing(offset).filter(|_| offset != 0);
                if let Some((start, end)) = island
                    && !reported.contains(&island)
                {
                    reported[index] = island;
                    add((self.peer_seq(start), self.peer_seq(end)));
                }
            }
            options[2..4].copy_from_slice(&[5, 2 + 8 * blocks as u8]);
        }
        self.duplicate = None;
        let length = if blocks == 0 { 0 } else { 4 + 8 * blocks };
        let window = self.offer();
        let (seq, ack) = (self.seq(offset), self.peer_seq(self.receive_next));
        self.acknowledgement_sent();
        self.segment(seq, ack, ACK, window, &options[..length], None)
    }

    fn acknowledgement_sent(&mut self) {
        self.acknowledge = false;
        self.unacknowledged = 0;
        self.timers.ack = None;
    }

    fn transmit_data(&mut self, now: Instant) -> Option<Vec<u8>> {
        let window = self.control.window();
        let pipe = self.pipe();
        if let Some(&start) = self.lost.first() {
            let index = self.sent.partition_point(|sent| sent.start < start);
            let length = (self.sent[index].length as usize).min(self.mss);
            if pipe > 0 && pipe + length as u64 > window && !self.probe {
                self.limited = self.packet;
                return None;
            }
            // 零窗口时只重发首段，相当于窗口探测。
            if start >= self.peer_limit && index > 0 {
                return None;
            }
            if !self.pace(length, now) {
                return None;
            }
            self.probe = false;
            return Some(self.retransmit(index, now));
        }
        let end = self.buffer.end();
        let unsent = end.saturating_sub(self.next);
        let fin = self.closing && self.next <= end;
        if unsent == 0 && !fin {
            if std::mem::take(&mut self.probe) {
                return self.retransmit_last(now);
            }
            return None;
        }
        let usable = self.peer_limit.saturating_sub(self.next);
        let length = unsent.min(self.mss as u64).min(usable);
        let whole = length == unsent;
        let small = length < (self.mss as u64).min(self.peer_window_max / 2) && !whole;
        // 对端窗口只剩零头时等它腾出空间，避免产生大量小包。
        if small || (length == 0 && unsent > 0) {
            if self.sent.is_empty() {
                if self.timers.persist.is_none() && !self.persist_probe {
                    self.timers.persist = Some(now + self.timeout());
                } else if self.persist_probe && length > 0 {
                    self.persist_probe = false;
                    return Some(self.send_new(length as usize, false, now));
                }
                return None;
            }
            if std::mem::take(&mut self.probe) {
                return self.retransmit_last(now);
            }
            return None;
        }
        if pipe > 0 && pipe + length > window && !self.probe {
            self.limited = self.packet;
            return None;
        }
        if !self.pace(length as usize, now) {
            return None;
        }
        self.probe = false;
        Some(self.send_new(length as usize, fin && whole, now))
    }

    /// Spend `length` bytes of the pacing allowance, or time the next try.
    fn pace(&mut self, length: usize, now: Instant) -> bool {
        self.timers.pace = None;
        let Some(rate) = self.control.pacing_rate(self.smoothed_rtt) else {
            return true;
        };
        let rate = rate.max(1) as f64;
        // 定时器精度约 1 ms，允许积攒两次唤醒之间的额度。
        let burst = (rate * 0.003).max(10.0 * self.mss as f64);
        let earned = now.saturating_duration_since(self.paced_at).as_secs_f64() * rate;
        self.allowance = (self.allowance + earned).min(burst);
        self.paced_at = now;
        if self.allowance >= length as f64 || self.probe {
            self.allowance -= length as f64;
            return true;
        }
        let missing = (burst.min(rate * 0.001).max(length as f64) - self.allowance) / rate;
        self.timers.pace = Some(now + Duration::from_secs_f64(missing.clamp(1e-5, 1.0)));
        false
    }

    fn send_new(&mut self, length: usize, fin: bool, now: Instant) -> Vec<u8> {
        let start = self.next;
        self.next += length as u64 + u64::from(fin);
        self.sent.push_back(Sent {
            start,
            length: length as u32,
            fin,
            packet: 0,
            at: now,
            retransmitted: false,
            sacked: false,
            lost: true,
        });
        if self.room() > 0
            && let Some(writer) = self.writer.take()
        {
            writer.wake();
        }
        let first = self.sent.len() == 1;
        let packet = self.emit(self.sent.len() - 1, now);
        if first || self.timers.retransmit.is_none() || self.attempts == 0 {
            self.arm_retransmit(now);
        }
        packet
    }

    fn retransmit_last(&mut self, now: Instant) -> Option<Vec<u8>> {
        let index = self.sent.iter().rposition(|sent| !sent.sacked)?;
        let sent = &mut self.sent[index];
        if !sent.lost {
            sent.lost = true;
            self.in_flight -= sent.size();
        }
        Some(self.retransmit(index, now))
    }

    fn retransmit(&mut self, index: usize, now: Instant) -> Vec<u8> {
        let mss = self.mss as u32;
        let sent = &mut self.sent[index];
        // A tail probe or PMTU change replaces the transmission without
        // reporting congestion. No future ACK will name the old packet.
        self.control.on_replaced(sent.packet);
        if sent.length > mss {
            // The path became narrower since this was first sent.
            let rest = Sent {
                start: sent.start + u64::from(mss),
                length: sent.length - mss,
                ..*sent
            };
            sent.length = mss;
            sent.fin = false;
            self.lost.insert(rest.start);
            self.sent.insert(index + 1, rest);
        }
        let sent = &mut self.sent[index];
        sent.retransmitted = true;
        self.lost.remove(&sent.start);
        if let Some(undo) = &mut self.undo {
            undo.pending += 1;
            undo.retransmitted = true;
        }
        let packet = self.emit(index, now);
        if self.timers.retransmit.is_none() {
            self.timers.retransmit = Some(now + self.timeout());
        }
        packet
    }

    /// Send the segment at `index` and account for it as in flight.
    fn emit(&mut self, index: usize, now: Instant) -> Vec<u8> {
        let number = self.packet;
        self.packet += 1;
        let sent = &mut self.sent[index];
        sent.packet = number;
        sent.at = now;
        sent.lost = false;
        let (start, length, fin, size) = (sent.start, sent.length, sent.fin, sent.size());
        // Only RACK consumes this queue. Without SACK we use NewReno
        // and process cumulative acknowledgements directly from sent.
        if self.selective {
            self.order.push_back(Transmission {
                packet: number,
                start,
                at: now,
            });
        }
        self.in_flight += size;
        self.control.on_sent(now, number, size, self.in_flight);
        let mut flags = ACK;
        if fin {
            flags |= FIN;
        }
        if start + u64::from(length) == self.buffer.end() {
            flags |= PSH;
        }
        let window = self.offer();
        let (seq, ack) = (self.seq(start), self.peer_seq(self.receive_next));
        self.acknowledgement_sent();
        self.segment(seq, ack, flags, window, &[], Some((start, length as usize)))
    }

    fn segment(
        &self,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        data: Option<(u64, usize)>,
    ) -> Vec<u8> {
        let (offset, length) = data.unwrap_or_default();
        Header {
            source: self.local,
            destination: self.remote,
            seq,
            ack,
            flags,
            window,
            options,
        }
        .build(length, |packet| {
            if length > 0 {
                self.buffer.copy(offset, length, packet);
            }
        })
    }
}

#[cfg(test)]
mod tests;
