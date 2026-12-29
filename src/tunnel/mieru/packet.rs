//! The UDP underlay: each datagram is one self-contained segment, and every
//! session runs its own acknowledgements and retransmissions.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use portable_atomic::AtomicU64;
use rand::Rng;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split},
    net::UdpSocket,
    sync::mpsc,
    time::sleep_until,
};
use tokio_util::{either::Either, sync::CancellationToken};

use crate::outbound::{Socks5Association, Socks5Datagrams};

use super::{
    Pattern, Session, Users, is_replay,
    stream::Segment,
    wire::{self, Cipher, METADATA, Metadata, NONCE, PACKET_OVERHEAD, TAG},
};

const SEGMENT_QUEUE: usize = 256;
const RECEIVE_CAPACITY: usize = 4096;
const SEND_QUEUE_CAPACITY: usize = 1024;
const MIN_WINDOW: f64 = 16.0;
const MAX_WINDOW: f64 = 4096.0;
const HEARTBEAT: Duration = Duration::from_secs(5);
const IDLE_SESSION: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(10);
const TX_LIMIT: u32 = 20;
const ACK_DELAY: Duration = Duration::from_millis(1);
const CLOSE_WAIT: Duration = Duration::from_secs(1);
const HEADER: usize = NONCE + METADATA + TAG;

struct Entry {
    sender: mpsc::Sender<Segment>,
    remote: SocketAddr,
    cipher: Arc<Mutex<Cipher>>,
}

pub(crate) struct Underlay {
    client: bool,
    socket: Either<UdpSocket, Box<Socks5Datagrams>>,
    /// The server, for client underlays.
    server: Option<SocketAddr>,
    mtu: usize,
    pattern: Pattern,
    /// The client's cipher, used for every session on the underlay.
    cipher: Option<Arc<Mutex<Cipher>>>,
    sessions: Mutex<HashMap<u32, Entry>>,
    pub closed: CancellationToken,
    idle_since: Mutex<Option<Instant>>,
    pub created: Instant,
    pub traffic: AtomicU64,
    padding_bit: bool,
}

impl Underlay {
    pub fn session_count(&self) -> usize {
        self.sessions.lock().expect("sessions").len()
    }

    pub fn idle_for(&self) -> Duration {
        self.idle_since
            .lock()
            .expect("idle")
            .map_or(Duration::ZERO, |since| since.elapsed())
    }

    pub fn close(&self) {
        self.closed.cancel();
    }

    fn unregister(&self, id: u32) {
        let mut sessions = self.sessions.lock().expect("sessions");
        sessions.remove(&id);
        if sessions.is_empty() {
            *self.idle_since.lock().expect("idle") = Some(Instant::now());
        }
    }

    fn max_padding(&self, payload: usize, existing: usize) -> usize {
        let room = self.mtu.saturating_sub(payload + PACKET_OVERHEAD);
        if room <= existing {
            0
        } else {
            (room - existing).min(255)
        }
    }

    fn encode(&self, cipher: &mut Cipher, mut metadata: Metadata, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.mtu);
        if wire::is_session(metadata.protocol) {
            let maximum = self.pattern.max_end.min(self.max_padding(payload.len(), 0));
            let padding =
                wire::session_padding(maximum, PACKET_OVERHEAD + payload.len(), &cipher.user);
            metadata.payload = payload.len() as u16;
            metadata.suffix = padding.len() as u8;
            let nonce = cipher.seal_packet(&mut out, &metadata.marshal());
            if !payload.is_empty() {
                cipher.seal_with(&mut out, &nonce, payload);
            }
            out.extend_from_slice(&padding);
        } else {
            let low = wire::is_low_entropy(metadata.protocol);
            if !low {
                metadata.payload = payload.len() as u16;
            }
            let length = usize::from(metadata.payload);
            let prefix =
                wire::data_padding(self.pattern.max_middle.min(self.max_padding(length, 0)));
            let suffix = wire::data_padding(
                self.pattern
                    .max_end
                    .min(self.max_padding(length, prefix.len())),
            );
            metadata.prefix = prefix.len() as u8;
            metadata.suffix = suffix.len() as u8;
            let nonce = cipher.seal_packet(&mut out, &metadata.marshal());
            out.extend_from_slice(&prefix);
            if !payload.is_empty() {
                let start = out.len();
                cipher.seal_with(&mut out, &nonce, payload);
                if low {
                    let body = out.split_off(start);
                    let split = body.len() - TAG;
                    out.extend(wire::encode_low_entropy(
                        &body[..split],
                        &metadata,
                        self.padding_bit,
                    ));
                    out.extend_from_slice(&body[split..]);
                }
            }
            out.extend_from_slice(&suffix);
        }
        out
    }

    /// Sends a segment without waiting; a full socket buffer drops it like the network might.
    fn send(&self, cipher: &Mutex<Cipher>, metadata: Metadata, payload: &[u8], to: SocketAddr) {
        let packet = {
            let mut cipher = cipher.lock().expect("cipher");
            self.encode(&mut cipher, metadata, payload)
        };
        self.traffic
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        let _ = match &self.socket {
            Either::Left(socket) => socket.try_send_to(&packet, to),
            Either::Right(relay) => relay.try_send(&packet),
        };
    }
}

/// Each client underlay owns its direct UDP socket or its entire SOCKS5 chain.
pub(crate) fn client(
    socket: Either<UdpSocket, Box<Socks5Association>>,
    server: SocketAddr,
    cipher: Cipher,
    pattern: Pattern,
) -> Arc<Underlay> {
    let (socket, control) = match socket {
        Either::Left(socket) => (Either::Left(socket), None),
        Either::Right(association) => {
            let Socks5Association { datagrams, control } = *association;
            (Either::Right(Box::new(datagrams)), Some(control))
        }
    };
    let cipher = cipher.fresh(Some(pattern.nonce.clone()));
    let underlay = Arc::new(Underlay {
        client: true,
        socket,
        server: Some(server),
        mtu: wire::DEFAULT_MTU,
        pattern,
        cipher: Some(Arc::new(Mutex::new(cipher))),
        sessions: Mutex::new(HashMap::new()),
        closed: CancellationToken::new(),
        idle_since: Mutex::new(Some(Instant::now())),
        created: Instant::now(),
        traffic: AtomicU64::new(0),
        padding_bit: wire::low_entropy_padding_bit(),
    });
    let reader = Arc::clone(&underlay);
    tokio::spawn(async move {
        let closed = reader.closed.clone();
        tokio::select! {
            () = closed.cancelled() => {}
            () = read_loop(&reader, None, None) => {}
            () = async {
                match control {
                    Some(mut control) => control.closed().await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        reader.closed.cancel();
        reader.sessions.lock().expect("sessions").clear();
    });
    underlay
}

/// Serves a UDP listener socket until `stop`, handing opened sessions to `accept`.
pub(crate) async fn serve(
    socket: UdpSocket,
    users: Arc<Users>,
    pattern: Pattern,
    accept: mpsc::Sender<Session>,
    stop: CancellationToken,
) {
    let underlay = Arc::new(Underlay {
        client: false,
        socket: Either::Left(socket),
        server: None,
        mtu: wire::DEFAULT_MTU,
        pattern,
        cipher: None,
        sessions: Mutex::new(HashMap::new()),
        closed: stop,
        idle_since: Mutex::new(None),
        created: Instant::now(),
        traffic: AtomicU64::new(0),
        padding_bit: wire::low_entropy_padding_bit(),
    });
    let closed = underlay.closed.clone();
    tokio::select! {
        () = closed.cancelled() => {}
        () = read_loop(&underlay, Some(users), Some(accept)) => {}
    }
    underlay.closed.cancel();
    underlay.sessions.lock().expect("sessions").clear();
}

/// Decrypts one datagram's segment.
fn parse(cipher: &Cipher, nonce: &[u8; NONCE], plaintext: &[u8], rest: &[u8]) -> Option<Segment> {
    let metadata = Metadata::unmarshal(plaintext).ok()?;
    let mut payload = Vec::new();
    if wire::is_session(metadata.protocol) {
        let length = usize::from(metadata.payload);
        if length > 0 {
            if rest.len() != length + TAG + usize::from(metadata.suffix) {
                return None;
            }
            payload = cipher.open_with(nonce, &rest[..length + TAG])?;
        } else if usize::from(metadata.suffix) != rest.len() {
            return None;
        }
    } else {
        let rest = rest.get(usize::from(metadata.prefix)..)?;
        let length = usize::from(metadata.payload);
        if length > 0 {
            if rest.len() != length + TAG + usize::from(metadata.suffix) {
                return None;
            }
            let mut encrypted = rest[..length + TAG].to_vec();
            if wire::is_low_entropy(metadata.protocol) {
                let mut decoded = wire::decode_low_entropy(&encrypted[..length], &metadata)?;
                decoded.extend_from_slice(&encrypted[length..]);
                encrypted = decoded;
            }
            payload = cipher.open_with(nonce, &encrypted)?;
        } else if usize::from(metadata.suffix) != rest.len() {
            return None;
        }
    }
    Some(Segment { metadata, payload })
}

fn from_client(protocol: u8) -> bool {
    matches!(
        protocol,
        wire::OPEN_SESSION_REQUEST
            | wire::CLOSE_SESSION_REQUEST
            | wire::CLOSE_SESSION_RESPONSE
            | wire::DATA_CLIENT_TO_SERVER
            | wire::DATA_CLIENT_TO_SERVER_LOW_ENTROPY
            | wire::ACK_CLIENT_TO_SERVER
    )
}

async fn read_loop(
    underlay: &Arc<Underlay>,
    users: Option<Arc<Users>>,
    accept: Option<mpsc::Sender<Session>>,
) {
    let mut buffer = vec![0; 65536];
    loop {
        let received = match &underlay.socket {
            Either::Left(socket) => socket.recv_from(&mut buffer).await,
            Either::Right(relay) => relay
                .recv(&mut buffer)
                .await
                .map(|size| (size, underlay.server.expect("relay has a fixed peer"))),
        };
        let Ok((length, source)) = received else {
            if underlay.client {
                return;
            }
            continue;
        };
        if underlay.server.is_some_and(|server| server != source) || length < HEADER {
            continue;
        }
        let datagram = &buffer[..length];
        let nonce: [u8; NONCE] = datagram[..NONCE].try_into().expect("nonce");
        let replayed = is_replay(datagram, Some(source));
        // The cipher that opened the metadata, and whether it was found by trying users.
        let (cipher, plaintext, discovered) = if let Some(cipher) = &underlay.cipher {
            let plaintext = cipher
                .lock()
                .expect("cipher")
                .open_with(&nonce, &datagram[NONCE..HEADER]);
            let Some(plaintext) = plaintext else { continue };
            (Arc::clone(cipher), plaintext, false)
        } else {
            let existing = underlay
                .sessions
                .lock()
                .expect("sessions")
                .values()
                .filter(|entry| entry.remote == source)
                .find_map(|entry| {
                    let plaintext = entry
                        .cipher
                        .lock()
                        .expect("cipher")
                        .open_with(&nonce, &datagram[NONCE..HEADER])?;
                    Some((Arc::clone(&entry.cipher), plaintext))
                });
            match existing {
                Some((cipher, plaintext)) => (cipher, plaintext, false),
                None => {
                    let Some(users) = &users else { continue };
                    let Some((cipher, plaintext)) =
                        users.discover(&nonce, &datagram[NONCE..HEADER])
                    else {
                        continue;
                    };
                    if replayed {
                        continue;
                    }
                    let cipher = cipher.fresh(Some(underlay.pattern.nonce.clone()));
                    (Arc::new(Mutex::new(cipher)), plaintext, true)
                }
            }
        };
        let segment = {
            let opener = cipher.lock().expect("cipher");
            parse(&opener, &nonce, &plaintext, &datagram[HEADER..])
        };
        let Some(segment) = segment else { continue };
        let protocol = segment.metadata.protocol;
        if !underlay.client && !from_client(protocol) {
            continue;
        }
        if discovered && protocol == wire::OPEN_SESSION_REQUEST && segment.metadata.session == 0 {
            continue;
        }
        let id = segment.metadata.session;
        let sender = underlay
            .sessions
            .lock()
            .expect("sessions")
            .get(&id)
            .map(|entry| entry.sender.clone());
        match (protocol, sender) {
            (wire::OPEN_SESSION_REQUEST, None) if !underlay.client => {
                let Some(accept) = &accept else { continue };
                let user = cipher.lock().expect("cipher").user.clone();
                let (sender, receiver) = mpsc::channel(SEGMENT_QUEUE);
                underlay.sessions.lock().expect("sessions").insert(
                    id,
                    Entry {
                        sender: sender.clone(),
                        remote: source,
                        cipher: Arc::clone(&cipher),
                    },
                );
                *underlay.idle_since.lock().expect("idle") = None;
                let (session, pump) = Session::pair(user, source);
                spawn_session(Arc::clone(underlay), id, source, cipher, pump, receiver);
                let _ = sender.send(segment).await;
                let _ = accept.send(session).await;
            }
            (_, Some(sender)) => {
                let sent = sender.send(segment).await;
                if sent.is_err() {
                    underlay.unregister(id);
                }
            }
            (protocol, None) if wire::is_data(protocol) || wire::is_ack(protocol) => {
                let close = Metadata {
                    protocol: wire::CLOSE_SESSION_REQUEST,
                    session: id,
                    seq: segment.metadata.unack,
                    ..Metadata::default()
                };
                underlay.send(&cipher, close, &[], source);
            }
            _ => {}
        }
    }
}

/// Opens a client session on the underlay.
pub(crate) fn open(underlay: &Arc<Underlay>, user: String) -> io::Result<Session> {
    if underlay.closed.is_cancelled() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    let server = underlay.server.expect("client underlay");
    let cipher = Arc::clone(underlay.cipher.as_ref().expect("client cipher"));
    let (sender, receiver) = mpsc::channel(SEGMENT_QUEUE);
    let id = loop {
        let id = rand::rng().random_range(1..=u32::MAX);
        let mut sessions = underlay.sessions.lock().expect("sessions");
        if let std::collections::hash_map::Entry::Vacant(slot) = sessions.entry(id) {
            slot.insert(Entry {
                sender: sender.clone(),
                remote: server,
                cipher: Arc::clone(&cipher),
            });
            break id;
        }
    };
    *underlay.idle_since.lock().expect("idle") = None;
    let (session, pump) = Session::pair(user, server);
    spawn_session(Arc::clone(underlay), id, server, cipher, pump, receiver);
    Ok(session)
}

struct Pending {
    metadata: Metadata,
    payload: Vec<u8>,
}

struct InFlight {
    pending: Pending,
    tx_count: u32,
    tx_time: Instant,
    timeout: Duration,
    ack_count: u32,
}

/// One session's reliable delivery state.
struct Arq {
    underlay: Arc<Underlay>,
    cipher: Arc<Mutex<Cipher>>,
    remote: SocketAddr,
    id: u32,
    next_send: u32,
    next_recv: u32,
    send_queue: VecDeque<Pending>,
    send_buffer: BTreeMap<u32, InFlight>,
    receive_buffer: BTreeMap<u32, Segment>,
    /// Payloads handed to the user but not yet written out.
    undelivered: Arc<AtomicUsize>,
    deliver: mpsc::UnboundedSender<Vec<u8>>,
    remote_window: usize,
    window: f64,
    smoothed: Option<Duration>,
    deviation: Duration,
    ack_due: Option<Instant>,
    last_tx: Instant,
    last_rx: Instant,
    heartbeat: Duration,
    /// A client session waits for the server's response before sending data.
    opening: bool,
    opened: bool,
    client_low_entropy: bool,
    /// Set once the user closed: the close request's sequence and the give-up time.
    closing: Option<(u32, Instant)>,
    finished: bool,
}

fn jitter() -> Duration {
    HEARTBEAT + Duration::from_millis(rand::rng().random_range(0..=2000)) - Duration::from_secs(1)
}

impl Arq {
    fn rto(&self) -> Duration {
        let rto = match self.smoothed {
            None => Duration::from_secs(2),
            Some(smoothed) => {
                smoothed + (self.deviation * 4).max(Duration::from_millis(10)) + ACK_DELAY
            }
        };
        rto.mul_f64(1.5)
    }

    fn update_rtt(&mut self, sample: Duration) {
        match self.smoothed {
            None => {
                self.smoothed = Some(sample);
                self.deviation = sample / 2;
            }
            Some(smoothed) => {
                let difference = smoothed.abs_diff(sample);
                self.deviation = self.deviation.mul_f64(0.75) + difference.mul_f64(0.25);
                self.smoothed = Some(smoothed.mul_f64(0.875) + sample.mul_f64(0.125));
            }
        }
    }

    fn receive_window(&self) -> usize {
        RECEIVE_CAPACITY
            .saturating_sub(self.receive_buffer.len() + self.undelivered.load(Ordering::Relaxed))
    }

    fn acknowledge(&mut self, unack: u32, window: u16) {
        let acknowledged: Vec<u32> = self
            .send_buffer
            .range(..unack)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in acknowledged {
            if let Some(entry) = self.send_buffer.remove(&seq) {
                self.update_rtt(entry.tx_time.elapsed());
                self.window = (self.window + 1.0 / self.window.max(1.0) * 4.0).min(MAX_WINDOW);
            }
        }
        self.remote_window = usize::from(window);
    }

    fn input(&mut self, segment: Segment) {
        self.last_rx = Instant::now();
        let protocol = segment.metadata.protocol;
        if protocol == wire::DATA_CLIENT_TO_SERVER_LOW_ENTROPY {
            self.client_low_entropy = true;
        }
        if wire::is_ack(protocol) {
            let unack = segment.metadata.unack;
            self.acknowledge(unack, segment.metadata.window);
            if let Some(entry) = self.send_buffer.get_mut(&unack) {
                entry.ack_count += 1;
            }
            return;
        }
        match protocol {
            wire::CLOSE_SESSION_REQUEST => {
                let response = Metadata {
                    protocol: wire::CLOSE_SESSION_RESPONSE,
                    session: self.id,
                    seq: self.next_send,
                    ..Metadata::default()
                };
                self.next_send += 1;
                self.transmit_now(response, Vec::new());
                self.finished = true;
                return;
            }
            wire::CLOSE_SESSION_RESPONSE => {
                self.finished = true;
                return;
            }
            _ => {}
        }
        if wire::is_data(protocol) {
            self.acknowledge(segment.metadata.unack, segment.metadata.window);
        }
        // Since mieru v3.40 (mihomo v1.19.35) a server data segment also confirms the session.
        if self.opening && (protocol == wire::OPEN_SESSION_RESPONSE || wire::is_data(protocol)) {
            self.opening = false;
        }
        self.request_ack();
        if self.receive_window() == 0 {
            return;
        }
        let seq = segment.metadata.seq;
        if seq >= self.next_recv {
            self.receive_buffer.entry(seq).or_insert(segment);
        }
        while let Some(segment) = self.receive_buffer.remove(&self.next_recv) {
            self.next_recv += 1;
            if wire::is_data(segment.metadata.protocol) {
                self.remote_window = usize::from(segment.metadata.window);
            }
            if !segment.payload.is_empty() {
                self.undelivered.fetch_add(1, Ordering::Relaxed);
                let _ = self.deliver.send(segment.payload);
            }
        }
    }

    fn request_ack(&mut self) {
        if self.ack_due.is_none() {
            self.ack_due = Some(Instant::now() + ACK_DELAY);
        }
    }

    fn data_protocol(&self) -> (u8, Option<(u8, u8)>) {
        let client = self.underlay.client;
        let low = self
            .underlay
            .pattern
            .low_entropy
            .filter(|_| client || self.client_low_entropy);
        let protocol = match (client, low.is_some()) {
            (true, false) => wire::DATA_CLIENT_TO_SERVER,
            (true, true) => wire::DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
            (false, false) => wire::DATA_SERVER_TO_CLIENT,
            (false, true) => wire::DATA_SERVER_TO_CLIENT_LOW_ENTROPY,
        };
        (protocol, low)
    }

    fn fragment(&self) -> usize {
        let (_, low) = self.data_protocol();
        wire::max_fragment(self.underlay.mtu, false, low.map(|(mode, _)| mode))
    }

    fn enqueue(&mut self, mut data: &[u8]) {
        if self.underlay.client && !self.opened {
            self.opened = true;
            let (_, low) = self.data_protocol();
            let carry = low.is_none() && data.len() <= wire::MAX_SESSION_PAYLOAD;
            let request = Metadata {
                protocol: wire::OPEN_SESSION_REQUEST,
                session: self.id,
                seq: self.next_send,
                ..Metadata::default()
            };
            self.next_send += 1;
            self.send_queue.push_back(Pending {
                metadata: request,
                payload: if carry { data.to_vec() } else { Vec::new() },
            });
            if carry {
                return;
            }
        }
        let (protocol, low) = self.data_protocol();
        let fragment = self.fragment().max(1);
        let chunks = data.len().div_ceil(fragment);
        for index in (0..chunks).rev() {
            let (part, rest) = data.split_at(fragment.min(data.len()));
            let mut metadata = Metadata {
                protocol,
                session: self.id,
                seq: self.next_send,
                fragment: index as u8,
                ..Metadata::default()
            };
            if let Some((mode, rotation)) = low {
                metadata.prepare_low_entropy(mode, rotation, part.len());
            }
            self.next_send += 1;
            self.send_queue.push_back(Pending {
                metadata,
                payload: part.to_vec(),
            });
            data = rest;
        }
    }

    fn close(&mut self) {
        if self.closing.is_some() {
            return;
        }
        let seq = self.next_send;
        if self.underlay.client && !self.opened {
            self.finished = true;
            return;
        }
        self.send_queue.push_back(Pending {
            metadata: Metadata {
                protocol: wire::CLOSE_SESSION_REQUEST,
                session: self.id,
                seq,
                ..Metadata::default()
            },
            payload: Vec::new(),
        });
        self.next_send += 1;
        self.closing = Some((seq, Instant::now() + CLOSE_WAIT));
    }

    fn transmit_now(&mut self, mut metadata: Metadata, payload: Vec<u8>) {
        if !wire::is_session(metadata.protocol) {
            metadata.unack = self.next_recv;
            metadata.window = self.receive_window() as u16;
        }
        self.last_tx = Instant::now();
        self.underlay
            .send(&self.cipher, metadata, &payload, self.remote);
    }

    fn flush(&mut self) {
        let now = Instant::now();
        let mut resend = Vec::new();
        let mut timed_out = false;
        let rto = self.rto();
        for (seq, entry) in &mut self.send_buffer {
            if entry.tx_count >= TX_LIMIT {
                self.finished = true;
                return;
            }
            let early = entry.ack_count >= 3 && entry.tx_count <= 1;
            if early || now.duration_since(entry.tx_time) >= entry.timeout {
                timed_out |= !early;
                entry.ack_count = 0;
                entry.tx_count += 1;
                entry.tx_time = now;
                entry.timeout = rto
                    .mul_f64(1.5f64.powi(entry.tx_count as i32))
                    .min(MAX_BACKOFF);
                resend.push(*seq);
            }
        }
        if timed_out {
            self.window = (self.window / 2.0).max(MIN_WINDOW);
        }
        for seq in resend {
            let (metadata, payload) = {
                let entry = &self.send_buffer[&seq];
                (
                    entry.pending.metadata.clone(),
                    entry.pending.payload.clone(),
                )
            };
            self.transmit_now(metadata, payload);
        }
        let mut budget = (self.window as usize)
            .saturating_sub(self.send_buffer.len())
            .min(self.remote_window);
        while budget > 0 && self.send_buffer.len() < RECEIVE_CAPACITY - 1 {
            let Some(next) = self.send_queue.front() else {
                break;
            };
            if self.opening && self.opened && wire::is_data(next.metadata.protocol) {
                break;
            }
            let pending = self.send_queue.pop_front().expect("front");
            let seq = pending.metadata.seq;
            self.transmit_now(pending.metadata.clone(), pending.payload.clone());
            self.send_buffer.insert(
                seq,
                InFlight {
                    pending,
                    tx_count: 1,
                    tx_time: now,
                    timeout: rto.mul_f64(1.5).min(MAX_BACKOFF),
                    ack_count: 0,
                },
            );
            budget -= 1;
            if let Some((close, _)) = self.closing
                && seq == close
            {
                self.finished = true;
                return;
            }
        }
        let opening = self.underlay.client && self.opening;
        let ack_due = self.ack_due.is_some_and(|due| now >= due);
        if !opening && (ack_due || now.duration_since(self.last_tx) > self.heartbeat) {
            self.ack_due = None;
            let protocol = if self.underlay.client {
                wire::ACK_CLIENT_TO_SERVER
            } else {
                wire::ACK_SERVER_TO_CLIENT
            };
            let ack = Metadata {
                protocol,
                session: self.id,
                seq: self.next_send.saturating_sub(1),
                ..Metadata::default()
            };
            self.transmit_now(ack, Vec::new());
            self.heartbeat = jitter();
        }
        if let Some((_, deadline)) = self.closing
            && now >= deadline
        {
            self.finished = true;
        }
    }

    fn next_wake(&self) -> Instant {
        let mut next = self.last_tx + self.heartbeat;
        for entry in self.send_buffer.values() {
            next = next.min(entry.tx_time + entry.timeout);
        }
        if let Some(due) = self.ack_due {
            next = next.min(due);
        }
        if let Some((_, deadline)) = self.closing {
            next = next.min(deadline);
        }
        next.min(self.last_rx + IDLE_SESSION)
    }
}

fn spawn_session(
    underlay: Arc<Underlay>,
    id: u32,
    remote: SocketAddr,
    cipher: Arc<Mutex<Cipher>>,
    pump: DuplexStream,
    mut receiver: mpsc::Receiver<Segment>,
) {
    let (mut from_user, mut to_user) = split(pump);
    let (deliver, mut delivered) = mpsc::unbounded_channel::<Vec<u8>>();
    let undelivered = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&undelivered);
    let writer = tokio::spawn(async move {
        while let Some(payload) = delivered.recv().await {
            writer_count.fetch_sub(1, Ordering::Relaxed);
            if to_user.write_all(&payload).await.is_err() {
                break;
            }
        }
        let _ = to_user.shutdown().await;
    });
    let client = underlay.client;
    let mut arq = Arq {
        underlay,
        cipher,
        remote,
        id,
        next_send: 0,
        next_recv: 0,
        send_queue: VecDeque::new(),
        send_buffer: BTreeMap::new(),
        receive_buffer: BTreeMap::new(),
        undelivered,
        deliver,
        remote_window: MIN_WINDOW as usize,
        window: MIN_WINDOW,
        smoothed: None,
        deviation: Duration::ZERO,
        ack_due: None,
        last_tx: Instant::now(),
        last_rx: Instant::now(),
        heartbeat: jitter(),
        opening: client,
        opened: false,
        client_low_entropy: false,
        closing: None,
        finished: false,
    };
    if !client {
        // The server answers the open request first.
        arq.send_queue.push_back(Pending {
            metadata: Metadata {
                protocol: wire::OPEN_SESSION_RESPONSE,
                session: id,
                seq: 0,
                ..Metadata::default()
            },
            payload: Vec::new(),
        });
        arq.next_send = 1;
    }
    tokio::spawn(async move {
        let mut buffer = vec![0; wire::MAX_SESSION_PAYLOAD.max(arq.fragment())];
        let mut user_open = true;
        while !arq.finished {
            let wake = arq.next_wake();
            let accepting =
                user_open && arq.closing.is_none() && arq.send_queue.len() < SEND_QUEUE_CAPACITY;
            tokio::select! {
                () = arq.underlay.closed.cancelled() => break,
                segment = receiver.recv() => match segment {
                    Some(segment) => arq.input(segment),
                    None => break,
                },
                read = from_user.read(&mut buffer), if accepting => match read {
                    Ok(read) if read > 0 => {
                        let chunk = buffer[..read].to_vec();
                        arq.enqueue(&chunk);
                    }
                    _ => {
                        user_open = false;
                        arq.close();
                    }
                },
                () = sleep_until(wake.into()) => {}
            }
            if arq.last_rx.elapsed() >= IDLE_SESSION {
                break;
            }
            if !arq.finished {
                arq.flush();
            }
        }
        arq.underlay.unregister(arq.id);
        drop(arq);
        let _ = writer.await;
    });
}
