//! The TCP underlay: one encrypted byte stream per direction, carrying the segments
//! of any number of sessions in order.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use portable_atomic::AtomicU64;
use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, split},
    sync::{Mutex as AsyncMutex, mpsc},
    time::{sleep, timeout},
};
use tokio_util::{
    io::{InspectReader, InspectWriter},
    sync::CancellationToken,
};

use super::{
    Pattern, Session, Users, invalid, is_replay,
    wire::{self, Cipher, METADATA, Metadata, NONCE, TAG},
};

const SEGMENT_QUEUE: usize = 256;
const STREAM_OVERHEAD: usize = METADATA + TAG * 2;

type Writer = Box<dyn AsyncWrite + Send + Unpin>;

struct Output {
    io: Writer,
    /// The client's send cipher, or the server's once the client's key is known.
    cipher: Option<Cipher>,
}

/// A segment for a session: its metadata and decrypted payload.
pub(crate) struct Segment {
    pub metadata: Metadata,
    pub payload: Vec<u8>,
}

pub(crate) struct Underlay {
    client: bool,
    pattern: Pattern,
    output: AsyncMutex<Output>,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Segment>>>,
    /// Set when the server learns the client's key; the send cipher starts from it.
    server_key: Mutex<Option<Cipher>>,
    pub closed: CancellationToken,
    remote: SocketAddr,
    idle_since: Mutex<Option<Instant>>,
    pub traffic: AtomicU64,
    padding_bit: bool,
}

impl Underlay {
    pub fn session_count(&self) -> usize {
        self.sessions.lock().expect("sessions").len()
    }

    /// How long the underlay has carried no session.
    pub fn idle_for(&self) -> Duration {
        self.idle_since
            .lock()
            .expect("idle")
            .map_or(Duration::ZERO, |since| since.elapsed())
    }

    fn register(&self, id: u32, sender: mpsc::Sender<Segment>) -> bool {
        let mut sessions = self.sessions.lock().expect("sessions");
        if sessions.contains_key(&id) {
            return false;
        }
        sessions.insert(id, sender);
        *self.idle_since.lock().expect("idle") = None;
        true
    }

    fn unregister(&self, id: u32) {
        let mut sessions = self.sessions.lock().expect("sessions");
        sessions.remove(&id);
        if sessions.is_empty() {
            *self.idle_since.lock().expect("idle") = Some(Instant::now());
        }
    }

    /// Encrypts and writes one segment.
    async fn write(&self, metadata: Metadata, payload: &[u8]) -> io::Result<()> {
        // A blocked socket write holds the output lock needed for shutdown.
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = self.write_segment(metadata,payload) => result,
        }
    }

    async fn write_segment(&self, mut metadata: Metadata, payload: &[u8]) -> io::Result<()> {
        let mut output = self.output.lock().await;
        if output.cipher.is_none() {
            let key = self.server_key.lock().expect("key").clone();
            let key = key.ok_or_else(|| invalid("recv cipher is nil"))?;
            output.cipher = Some(key.fresh(Some(self.pattern.nonce.clone())));
        }
        let cipher = output.cipher.as_mut().expect("send cipher");
        let mut out = Vec::with_capacity(NONCE + STREAM_OVERHEAD + payload.len() + 512);
        if wire::is_session(metadata.protocol) {
            let padding = wire::session_padding(
                self.pattern.max_end,
                STREAM_OVERHEAD + payload.len(),
                &cipher.user,
            );
            metadata.payload = payload.len() as u16;
            metadata.suffix = padding.len() as u8;
            cipher.seal_stream(&mut out, &metadata.marshal());
            if !payload.is_empty() {
                cipher.seal_stream(&mut out, payload);
            }
            out.extend_from_slice(&padding);
        } else {
            let low = wire::is_low_entropy(metadata.protocol);
            if !low {
                metadata.payload = payload.len() as u16;
            }
            let prefix = wire::data_padding(self.pattern.max_middle);
            let suffix = wire::data_padding(self.pattern.max_end);
            metadata.prefix = prefix.len() as u8;
            metadata.suffix = suffix.len() as u8;
            cipher.seal_stream(&mut out, &metadata.marshal());
            out.extend_from_slice(&prefix);
            if !payload.is_empty() {
                let start = out.len();
                cipher.seal_stream(&mut out, payload);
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
        self.traffic.fetch_add(out.len() as u64, Ordering::Relaxed);
        match self.pattern.fragment {
            None => output.io.write_all(&out).await?,
            Some(max_sleep) => {
                let minimum = (out.len() as f64).sqrt() as usize + 1;
                let maximum = minimum.max(out.len() / 2);
                let mut remaining = &out[..];
                while !remaining.is_empty() {
                    let length = rand::rng()
                        .random_range(minimum..=maximum)
                        .min(remaining.len());
                    output.io.write_all(&remaining[..length]).await?;
                    output.io.flush().await?;
                    remaining = &remaining[length..];
                    if max_sleep > 0 && !remaining.is_empty() {
                        let pause = rand::rng().random_range(0..=max_sleep);
                        sleep(Duration::from_millis(pause)).await;
                    }
                }
            }
        }
        output.io.flush().await
    }

    pub fn close(&self) {
        self.closed.cancel();
    }
}

/// What the reader needs to decrypt the other side.
enum Keys {
    Client(Cipher),
    Server(Arc<Users>),
}

/// A client underlay over `io`, keyed for `user` now.
pub(crate) fn client(
    io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    cipher: Cipher,
    pattern: Pattern,
    remote: SocketAddr,
) -> Arc<Underlay> {
    let receive = cipher.fresh(None);
    let send = cipher.fresh(Some(pattern.nonce.clone()));
    let (reader, writer) = split(io);
    let underlay = Arc::new(Underlay {
        client: true,
        pattern,
        output: AsyncMutex::new(Output {
            io: Box::new(writer),
            cipher: Some(send),
        }),
        sessions: Mutex::new(HashMap::new()),
        server_key: Mutex::new(None),
        closed: CancellationToken::new(),
        remote,
        idle_since: Mutex::new(Some(Instant::now())),
        traffic: AtomicU64::new(0),
        padding_bit: wire::low_entropy_padding_bit(),
    });
    tokio::spawn(run(
        Arc::clone(&underlay),
        Box::new(reader),
        Keys::Client(receive),
        None,
    ));
    underlay
}

/// Mieru checks transport activity on the listener's five-second sweep.
/// A pending partial segment counts, even before a session is authenticated.
#[derive(Clone, Copy)]
pub(crate) struct IdleTimeout {
    started: tokio::time::Instant,
    duration: Duration,
}

impl IdleTimeout {
    pub fn new(duration: Duration) -> Self {
        Self {
            started: tokio::time::Instant::now(),
            duration,
        }
    }

    async fn wait(self, activity: Arc<Mutex<tokio::time::Instant>>) {
        const PERIOD: Duration = Duration::from_secs(5);
        let mut sweeps = tokio::time::interval_at(self.started + PERIOD, PERIOD);
        sweeps.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            sweeps.tick().await;
            if activity.lock().expect("TCP activity").elapsed() >= self.duration {
                return;
            }
        }
    }
}

/// Serves one accepted TCP connection, handing each opened session to `accept`.
pub(crate) async fn serve(
    io: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    users: Arc<Users>,
    pattern: Pattern,
    remote: SocketAddr,
    accept: mpsc::Sender<Session>,
    idle: Option<IdleTimeout>,
) {
    let (reader, writer) = split(io);
    let (reader, writer, expiry): (Reader, Writer, _) = if let Some(idle) = idle {
        let last = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let record = {
            let last = last.clone();
            move |data: &[u8]| {
                if !data.is_empty() {
                    *last.lock().expect("TCP activity") = tokio::time::Instant::now();
                }
            }
        };
        (
            Box::new(InspectReader::new(reader, record.clone())),
            Box::new(InspectWriter::new(writer, record)),
            Some(idle.wait(last)),
        )
    } else {
        (Box::new(reader), Box::new(writer), None)
    };
    let underlay = Arc::new(Underlay {
        client: false,
        pattern,
        output: AsyncMutex::new(Output {
            io: writer,
            cipher: None,
        }),
        sessions: Mutex::new(HashMap::new()),
        server_key: Mutex::new(None),
        closed: CancellationToken::new(),
        remote,
        idle_since: Mutex::new(None),
        traffic: AtomicU64::new(0),
        padding_bit: wire::low_entropy_padding_bit(),
    });
    let closed = underlay.closed.clone();
    let serve = run(underlay, reader, Keys::Server(users), Some(accept));
    tokio::pin!(serve);
    if let Some(expiry) = expiry {
        tokio::select! {
            () = &mut serve => return,
            () = expiry => closed.cancel(),
        }
    }
    serve.await;
}

type Reader = Box<dyn AsyncRead + Send + Unpin>;

async fn run(
    underlay: Arc<Underlay>,
    mut reader: Reader,
    keys: Keys,
    accept: Option<mpsc::Sender<Session>>,
) {
    let closed = underlay.closed.clone();
    tokio::select! {
        () = closed.cancelled() => {}
        () = read_loop(&underlay, &mut reader, keys, accept) => {}
    }
    underlay.closed.cancel();
    underlay.sessions.lock().expect("sessions").clear();
    let mut output = underlay.output.lock().await;
    let _ = output.io.shutdown().await;
}

enum Failure {
    /// Bad keys or a replay: read on for a while before closing, like mieru.
    Drain,
    Close,
}

async fn read_loop(
    underlay: &Arc<Underlay>,
    reader: &mut Reader,
    keys: Keys,
    accept: Option<mpsc::Sender<Session>>,
) {
    let (mut receive, users) = match keys {
        Keys::Client(cipher) => (Some(cipher), None),
        Keys::Server(users) => (None, Some(users)),
    };
    let mut first = true;
    let deadline = super::pattern::segment_timeout();
    loop {
        // A completely idle transport can wait for the next deadline. A partial
        // segment must finish before the current one, even if its reads reset the idle timer.
        let mut started = false;
        let result = match timeout(
            deadline,
            read_segment(
                underlay,
                reader,
                &mut receive,
                users.as_deref(),
                first,
                &mut started,
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) if !started => continue,
            Err(_) => return,
        };
        let segment = match result {
            Ok(segment) => segment,
            Err(Failure::Drain) => {
                drain(reader).await;
                return;
            }
            Err(Failure::Close) => return,
        };
        let protocol = segment.metadata.protocol;
        let opens = protocol == wire::OPEN_SESSION_REQUEST;
        if !underlay.client && ((first && !opens) || (opens && segment.metadata.session == 0)) {
            return;
        }
        first = false;
        let id = segment.metadata.session;
        let session = underlay
            .sessions
            .lock()
            .expect("sessions")
            .get(&id)
            .cloned();
        match (protocol, session) {
            (wire::OPEN_SESSION_REQUEST, None) if !underlay.client => {
                let Some(accept) = &accept else { return };
                let user = receive
                    .as_ref()
                    .map(|cipher| cipher.user.clone())
                    .unwrap_or_default();
                let (sender, receiver) = mpsc::channel(SEGMENT_QUEUE);
                if !underlay.register(id, sender.clone()) {
                    continue;
                }
                let response = Metadata {
                    protocol: wire::OPEN_SESSION_RESPONSE,
                    session: id,
                    ..Metadata::default()
                };
                let state = Arc::new(State::new(id, 1));
                if underlay.write(response, &[]).await.is_err() {
                    return;
                }
                let (session, pump) = Session::pair(user, underlay.remote);
                spawn_pump(Arc::clone(underlay), state, pump, receiver);
                let _ = sender.send(segment).await;
                if accept.send(session).await.is_err() {
                    return;
                }
            }
            (_, Some(session)) => {
                let sent = session.send(segment).await;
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
                if underlay.write(close, &[]).await.is_err() {
                    return;
                }
            }
            _ => {}
        }
    }
}

async fn read_segment(
    underlay: &Underlay,
    reader: &mut Reader,
    receive: &mut Option<Cipher>,
    users: Option<&Users>,
    first: bool,
    started: &mut bool,
) -> Result<Segment, Failure> {
    // Each direction's first segment carries the nonce.
    let mut header = vec![0; if first { NONCE } else { 0 } + METADATA + TAG];
    let n = reader.read(&mut header).await.map_err(|_| Failure::Close)?;
    if n == 0 {
        return Err(Failure::Close);
    }
    *started = true;
    reader
        .read_exact(&mut header[n..])
        .await
        .map_err(|_| Failure::Close)?;
    let replayed = is_replay(&header, None) && first;
    let plaintext = match receive {
        Some(cipher) => cipher.open_stream(&header).ok_or(Failure::Drain)?,
        None => {
            let users = users.ok_or(Failure::Close)?;
            let nonce: [u8; NONCE] = header[..NONCE].try_into().expect("nonce");
            let (cipher, _) = users
                .discover(&nonce, &header[NONCE..])
                .ok_or(Failure::Drain)?;
            let mut cipher = cipher.fresh(None);
            let plaintext = cipher.open_stream(&header).ok_or(Failure::Drain)?;
            *underlay.server_key.lock().expect("key") = Some(cipher.clone());
            *receive = Some(cipher);
            plaintext
        }
    };
    if replayed && !underlay.client {
        return Err(Failure::Drain);
    }
    let metadata = Metadata::unmarshal(&plaintext).map_err(|_| Failure::Close)?;
    let cipher = receive.as_mut().expect("receive cipher");
    let mut payload = Vec::new();
    let skip = |length: u8| vec![0; usize::from(length)];
    if wire::is_session(metadata.protocol) {
        if metadata.payload > 0 {
            let mut encrypted = vec![0; usize::from(metadata.payload) + TAG];
            reader
                .read_exact(&mut encrypted)
                .await
                .map_err(|_| Failure::Close)?;
            payload = cipher.open_stream(&encrypted).ok_or(Failure::Drain)?;
        }
        let mut padding = skip(metadata.suffix);
        reader
            .read_exact(&mut padding)
            .await
            .map_err(|_| Failure::Close)?;
    } else {
        let mut padding = skip(metadata.prefix);
        reader
            .read_exact(&mut padding)
            .await
            .map_err(|_| Failure::Close)?;
        if metadata.payload > 0 {
            let mut encrypted = vec![0; usize::from(metadata.payload) + TAG];
            reader
                .read_exact(&mut encrypted)
                .await
                .map_err(|_| Failure::Close)?;
            if wire::is_low_entropy(metadata.protocol) {
                let split = usize::from(metadata.payload);
                let mut decoded = wire::decode_low_entropy(&encrypted[..split], &metadata)
                    .ok_or(Failure::Close)?;
                decoded.extend_from_slice(&encrypted[split..]);
                encrypted = decoded;
            }
            payload = cipher.open_stream(&encrypted).ok_or(Failure::Drain)?;
        }
        let mut padding = skip(metadata.suffix);
        reader
            .read_exact(&mut padding)
            .await
            .map_err(|_| Failure::Close)?;
    }
    Ok(Segment { metadata, payload })
}

/// mieru keeps reading a random amount for up to a minute after a decryption failure.
async fn drain(reader: &mut Reader) {
    let (wait, minimum, size) = {
        let mut random = rand::rng();
        let wait = random.random_range(1000..=10_000) + random.random_range(0..50_000);
        let size = 1usize << (12 + random.random_range(0..4));
        let minimum = random.random_range(0..=size - 254) + random.random_range(0..256);
        (wait, minimum, size)
    };
    let mut buffer = vec![0; size];
    let mut read = 0;
    let _ = timeout(Duration::from_millis(wait), async {
        while read < minimum {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(count) => read += count,
            }
        }
    })
    .await;
}

/// Per-session counters and close state shared by its two pumps.
pub(crate) struct State {
    id: u32,
    next_send: AtomicU32,
    opened: AtomicBool,
    /// Whether the client has sent low entropy data, which lets the server reply so.
    client_low_entropy: AtomicBool,
    closed: CancellationToken,
}

impl State {
    fn new(id: u32, next_send: u32) -> Self {
        Self {
            id,
            next_send: AtomicU32::new(next_send),
            opened: AtomicBool::new(false),
            client_low_entropy: AtomicBool::new(false),
            closed: CancellationToken::new(),
        }
    }

    fn seq(&self) -> u32 {
        self.next_send.fetch_add(1, Ordering::Relaxed)
    }
}

/// Opens a client session on the underlay.
pub(crate) fn open(underlay: &Arc<Underlay>, user: String) -> io::Result<Session> {
    if underlay.closed.is_cancelled() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    let (sender, receiver) = mpsc::channel(SEGMENT_QUEUE);
    let id = loop {
        let id = rand::rng().random_range(1..=u32::MAX);
        if underlay.register(id, sender.clone()) {
            break id;
        }
    };
    let (session, pump) = Session::pair(user, underlay.remote);
    spawn_pump(
        Arc::clone(underlay),
        Arc::new(State::new(id, 0)),
        pump,
        receiver,
    );
    Ok(session)
}

fn spawn_pump(
    underlay: Arc<Underlay>,
    state: Arc<State>,
    pump: DuplexStream,
    mut receiver: mpsc::Receiver<Segment>,
) {
    let (mut from_user, mut to_user) = split(pump);
    let up_underlay = Arc::clone(&underlay);
    let up_state = Arc::clone(&state);
    tokio::spawn(async move {
        let underlay = up_underlay;
        let state = up_state;
        let mut buffer = vec![0; wire::MAX_PDU];
        loop {
            let read = tokio::select! {
                () = state.closed.cancelled() => return,
                () = underlay.closed.cancelled() => return,
                read = from_user.read(&mut buffer) => read,
            };
            let Ok(read) = read
                .map_err(drop)
                .and_then(|read| if read == 0 { Err(()) } else { Ok(read) })
            else {
                break;
            };
            if send_data(&underlay, &state, &buffer[..read]).await.is_err() {
                state.closed.cancel();
                return;
            }
        }
        if !state.closed.is_cancelled() {
            let close = Metadata {
                protocol: wire::CLOSE_SESSION_REQUEST,
                session: state.id,
                seq: state.seq(),
                ..Metadata::default()
            };
            let _ = underlay.write(close, &[]).await;
            state.closed.cancel();
        }
    });
    tokio::spawn(async move {
        loop {
            let segment = tokio::select! {
                () = state.closed.cancelled() => break,
                () = underlay.closed.cancelled() => break,
                segment = receiver.recv() => segment,
            };
            let Some(segment) = segment else { break };
            let protocol = segment.metadata.protocol;
            match protocol {
                wire::CLOSE_SESSION_REQUEST => {
                    let response = Metadata {
                        protocol: wire::CLOSE_SESSION_RESPONSE,
                        session: state.id,
                        seq: state.seq(),
                        ..Metadata::default()
                    };
                    state.closed.cancel();
                    let _ = underlay.write(response, &[]).await;
                    break;
                }
                wire::CLOSE_SESSION_RESPONSE => {
                    state.closed.cancel();
                    break;
                }
                _ if wire::is_ack(protocol) => {}
                _ => {
                    if protocol == wire::DATA_CLIENT_TO_SERVER_LOW_ENTROPY {
                        state.client_low_entropy.store(true, Ordering::Relaxed);
                    }
                    if !segment.payload.is_empty()
                        && to_user.write_all(&segment.payload).await.is_err()
                    {
                        break;
                    }
                }
            }
        }
        state.closed.cancel();
        underlay.unregister(state.id);
        let _ = to_user.shutdown().await;
    });
}

/// Writes user data, opening the client session with the first chunk.
async fn send_data(underlay: &Underlay, state: &State, mut data: &[u8]) -> io::Result<()> {
    let low = underlay
        .pattern
        .low_entropy
        .filter(|_| underlay.client || state.client_low_entropy.load(Ordering::Relaxed));
    if underlay.client && !state.opened.swap(true, Ordering::Relaxed) {
        let carry = low.is_none() && data.len() <= wire::MAX_SESSION_PAYLOAD;
        let request = Metadata {
            protocol: wire::OPEN_SESSION_REQUEST,
            session: state.id,
            seq: state.seq(),
            ..Metadata::default()
        };
        underlay
            .write(request, if carry { data } else { &[] })
            .await?;
        if carry {
            return Ok(());
        }
    }
    let fragment = wire::max_fragment(0, true, low.map(|(mode, _)| mode));
    let chunks = data.len().div_ceil(fragment);
    for index in (0..chunks).rev() {
        let length = fragment.min(data.len());
        let (part, rest) = data.split_at(length);
        let mut metadata = Metadata {
            protocol: match (underlay.client, low.is_some()) {
                (true, false) => wire::DATA_CLIENT_TO_SERVER,
                (true, true) => wire::DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
                (false, false) => wire::DATA_SERVER_TO_CLIENT,
                (false, true) => wire::DATA_SERVER_TO_CLIENT_LOW_ENTROPY,
            },
            session: state.id,
            seq: state.seq(),
            window: 4096,
            fragment: index as u8,
            ..Metadata::default()
        };
        if let Some((mode, rotation)) = low {
            metadata.prepare_low_entropy(mode, rotation, part.len());
        }
        underlay.write(metadata, part).await?;
        data = rest;
    }
    Ok(())
}
