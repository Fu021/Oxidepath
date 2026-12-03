mod padding;

use std::{
    collections::BTreeMap,
    future::{Future, pending},
    io,
    net::IpAddr,
    ops::Range,
    sync::{
        Arc, Mutex, Once, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split},
    sync::{mpsc, oneshot},
    time::{Instant, sleep, sleep_until, timeout},
};
use tokio_util::{either::Either, sync::CancellationToken};

use self::padding::{Scheme, write_record};
use super::{shadowtls, shaped_tls};

const WASTE: u8 = 0;
const SYN: u8 = 1;
const PUSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING: u8 = 6;
const SYN_ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const HEADER_LEN: usize = 7;
const BUFFER_LEN: usize = 16 * 1024;
const STREAM_BUFFER_LEN: usize = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Client {
    pool: Arc<Pool>,
    metadata: String,
}

pub(crate) type Stream = Either<
    crate::outbound::Stream,
    Either<Box<shadowtls::V2Stream>, Either<Box<shadowtls::v3::Stream>, Box<shaped_tls::Stream>>>,
>;

type Padding = Arc<RwLock<Arc<Scheme>>>;

struct Pool {
    padding: Padding,
    sequence: AtomicU64,
    idle: Mutex<BTreeMap<u64, Idle>>,
    reaper: Once,
    check_interval: Duration,
    idle_timeout: Duration,
    min_idle: usize,
    disable_reuse: bool,
}

struct Idle {
    peer: IpAddr,
    expires: Instant,
    request: oneshot::Sender<Open>,
}

struct Open {
    destination: Vec<u8>,
    local: DuplexStream,
    ready: oneshot::Sender<io::Result<()>>,
}

impl Client {
    pub(crate) fn new(
        metadata: String,
        check_interval: Duration,
        idle_timeout: Duration,
        min_idle: usize,
        disable_reuse: bool,
    ) -> io::Result<Self> {
        if metadata.len() > usize::from(u16::MAX) - 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS client metadata is too long",
            ));
        }
        Ok(Self {
            pool: Arc::new(Pool {
                padding: Arc::new(RwLock::new(Arc::new(Scheme::default()))),
                sequence: AtomicU64::new(0),
                idle: Mutex::default(),
                reaper: Once::new(),
                check_interval,
                idle_timeout,
                min_idle,
                disable_reuse,
            }),
            metadata,
        })
    }

    pub(crate) async fn open(
        &self,
        destination: Vec<u8>,
        password: &[u8; 32],
        connect: impl Future<Output = io::Result<(Stream, IpAddr)>>,
    ) -> io::Result<(DuplexStream, IpAddr)> {
        let (client, local) = duplex(STREAM_BUFFER_LEN);
        let (ready, opened) = oneshot::channel();
        let mut open = Open {
            destination,
            local,
            ready,
        };
        loop {
            let idle = self.pool.idle.lock().unwrap().pop_last();
            let Some((_, idle)) = idle else {
                break;
            };
            match idle.request.send(open) {
                Ok(()) => {
                    return Ok((wait_open(client, opened).await?, idle.peer));
                }
                Err(returned) => open = returned,
            }
        }
        let (mut stream, peer) = connect.await?;
        let scheme = self.pool.padding.read().unwrap().clone();
        let padding = scheme.auth_len();
        let mut auth = Vec::with_capacity(password.len() + 2 + padding);
        auth.extend_from_slice(password);
        auth.extend_from_slice(&(padding as u16).to_be_bytes());
        auth.resize(auth.len() + padding, 0);
        timeout(CONTROL_TIMEOUT, write_record(&mut stream, &auth)).await??;
        let settings = format!(
            "v=2\nclient={}\npadding-md5={}",
            self.metadata, scheme.checksum
        );
        let sequence = self.pool.sequence.fetch_add(1, Ordering::Relaxed);
        self.pool.reap();
        let (reader, writer) = split(stream);
        let session = Session {
            incoming: Incoming {
                reader,
                buffered: Vec::with_capacity(BUFFER_LEN),
                offset: 0,
                version: 0,
                padding: Arc::clone(&self.pool.padding),
            },
            outgoing: Outgoing {
                writer,
                packet: 0,
                padding: Arc::clone(&self.pool.padding),
            },
            pool: Arc::downgrade(&self.pool),
            sequence,
            peer,
        };
        tokio::spawn(session.run(open, settings));
        Ok((wait_open(client, opened).await?, peer))
    }
}

async fn wait_open(
    client: DuplexStream,
    opened: oneshot::Receiver<io::Result<()>>,
) -> io::Result<DuplexStream> {
    opened.await.map_err(|_| io::ErrorKind::BrokenPipe)??;
    Ok(client)
}

impl Pool {
    fn reap(self: &Arc<Self>) {
        if self.disable_reuse {
            return;
        }
        self.reaper.call_once(|| {
            let pool = Arc::downgrade(self);
            let interval = self.check_interval;
            tokio::spawn(async move {
                loop {
                    sleep(interval).await;
                    let Some(pool) = pool.upgrade() else {
                        return;
                    };
                    pool.expire();
                }
            });
        });
    }

    fn expire(&self) {
        let now = Instant::now();
        let mut idle = self.idle.lock().unwrap();
        let mut retained = 0;
        let mut expired = Vec::new();
        for (id, session) in idle.iter_mut().rev() {
            if session.expires > now {
                retained += 1;
            } else if retained < self.min_idle {
                session.expires = now + self.idle_timeout;
                retained += 1;
            } else {
                expired.push(*id);
            }
        }
        for id in expired {
            idle.remove(&id);
        }
    }
}

struct Session {
    incoming: Incoming,
    outgoing: Outgoing,
    pool: Weak<Pool>,
    sequence: u64,
    peer: IpAddr,
}

impl Session {
    async fn run(mut self, mut open: Open, settings: String) {
        let mut id = 1_u32;
        let mut packet = Vec::new();
        append_frame(&mut packet, SETTINGS, 0, settings.as_bytes());
        loop {
            let deadline = (id > 1 && self.incoming.version >= 2)
                .then(|| Instant::now() + Duration::from_secs(3));
            append_frame(&mut packet, SYN, id, &[]);
            append_frame(&mut packet, PUSH, id, &open.destination);
            let result = self.outgoing.control(&mut packet).await;
            let written = result.is_ok();
            if open.ready.send(result).is_err() || !written {
                return;
            }
            let finished = CancellationToken::new();
            let (read, write) = split(open.local);
            let (heartbeat, responses) = mpsc::channel(4);
            if tokio::try_join!(
                self.incoming
                    .relay(id, write, &finished, heartbeat, deadline),
                self.outgoing.relay(id, read, &finished, responses)
            )
            .is_err()
            {
                return;
            }
            match self.wait_idle().await {
                Ok(Some(next)) => open = next,
                _ => return,
            }
            let Some(next_id) = id.checked_add(1) else {
                return;
            };
            id = next_id;
            packet.clear();
        }
    }

    async fn wait_idle(&mut self) -> io::Result<Option<Open>> {
        let Some(pool) = self.pool.upgrade() else {
            return Ok(None);
        };
        if pool.disable_reuse {
            return Ok(None);
        }
        let (request, mut opened) = oneshot::channel();
        pool.idle.lock().unwrap().insert(
            self.sequence,
            Idle {
                peer: self.peer,
                expires: Instant::now() + pool.idle_timeout,
                request,
            },
        );
        drop(pool);
        let result = loop {
            tokio::select! {
                request = &mut opened => break Ok(request.ok()),
                frame = self.incoming.read() => {
                    let effect = async {
                        let frame = frame?;
                        self.incoming.control(&frame)?;
                        if frame.command == HEART_REQUEST {
                            self.outgoing.send_control(HEART_RESPONSE, frame.id).await?;
                        }
                        Ok(())
                    }.await;
                    if let Err(error) = effect {
                        break Err(error);
                    }
                }
            }
        };
        if let Some(pool) = self.pool.upgrade() {
            pool.idle.lock().unwrap().remove(&self.sequence);
        }
        result
    }
}

struct Incoming {
    reader: ReadHalf<Stream>,
    buffered: Vec<u8>,
    offset: usize,
    version: u8,
    padding: Padding,
}

struct Frame {
    command: u8,
    id: u32,
    payload: Range<usize>,
}

impl Incoming {
    async fn read(&mut self) -> io::Result<Frame> {
        loop {
            let data = &self.buffered[self.offset..];
            let reserve = if data.len() >= HEADER_LEN {
                let length = usize::from(u16::from_be_bytes([data[5], data[6]]));
                let frame_len = HEADER_LEN + length;
                if data.len() >= frame_len {
                    let start = self.offset + HEADER_LEN;
                    self.offset += frame_len;
                    return Ok(Frame {
                        command: data[0],
                        id: u32::from_be_bytes(data[1..5].try_into().unwrap()),
                        payload: start..self.offset,
                    });
                }
                (frame_len - data.len()).min(BUFFER_LEN)
            } else {
                BUFFER_LEN
            };
            self.buffered.drain(..self.offset);
            self.offset = 0;
            self.buffered.reserve(reserve);
            if self.reader.read_buf(&mut self.buffered).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    fn control(&mut self, frame: &Frame) -> io::Result<()> {
        let data = &self.buffered[frame.payload.clone()];
        match frame.command {
            ALERT if !data.is_empty() => {
                return Err(remote_error(data));
            }
            UPDATE_PADDING => {
                if let Some(scheme) = Scheme::parse(data) {
                    *self.padding.write().unwrap() = Arc::new(scheme);
                }
            }
            SERVER_SETTINGS => {
                if let Ok(settings) = std::str::from_utf8(data)
                    && let Some(version) = settings.lines().find_map(|line| line.strip_prefix("v="))
                    && let Ok(version) = version.parse()
                {
                    self.version = version;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn relay(
        &mut self,
        id: u32,
        local: WriteHalf<DuplexStream>,
        finished: &CancellationToken,
        heartbeat: mpsc::Sender<u32>,
        mut deadline: Option<Instant>,
    ) -> io::Result<()> {
        let mut local = Some(local);
        loop {
            let frame = tokio::select! {
                biased;
                _ = finished.cancelled() => return Ok(()),
                _ = wait_deadline(deadline) => return Err(io::ErrorKind::TimedOut.into()),
                frame = self.read() => frame?,
            };
            self.control(&frame)?;
            match frame.command {
                PUSH if frame.id == id => {
                    let Some(writer) = &mut local else {
                        continue;
                    };
                    tokio::select! {
                        _ = finished.cancelled() => return Ok(()),
                        result = writer.write_all(&self.buffered[frame.payload]) => {
                            match result {
                                Ok(()) => {}
                                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                                    local = None;
                                    tokio::task::yield_now().await;
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    }
                }
                FIN if frame.id == id => {
                    finished.cancel();
                    return Ok(());
                }
                SYN_ACK if frame.id == id => {
                    deadline = None;
                    if !frame.payload.is_empty() {
                        return Err(remote_error(&self.buffered[frame.payload]));
                    }
                }
                HEART_REQUEST => {
                    tokio::select! {
                        _ = finished.cancelled() => return Ok(()),
                        _ = heartbeat.send(frame.id) => {}
                    }
                }
                _ => {}
            }
        }
    }
}

struct Outgoing {
    writer: WriteHalf<Stream>,
    packet: u32,
    padding: Padding,
}

impl Outgoing {
    async fn relay(
        &mut self,
        id: u32,
        local: ReadHalf<DuplexStream>,
        finished: &CancellationToken,
        mut heartbeats: mpsc::Receiver<u32>,
    ) -> io::Result<()> {
        let mut packet = Vec::with_capacity(HEADER_LEN + BUFFER_LEN);
        let mut local = local.take(BUFFER_LEN as u64);
        loop {
            packet.resize(HEADER_LEN, 0);
            local.set_limit(BUFFER_LEN as u64);
            tokio::select! {
                biased;
                _ = finished.cancelled() => return Ok(()),
                Some(heartbeat) = heartbeats.recv() => {
                    self.send_control(HEART_RESPONSE, heartbeat).await?;
                }
                read = local.read_buf(&mut packet) => {
                    let count = read?;
                    if count == 0 {
                        self.send_control(FIN, id).await?;
                        finished.cancel();
                        return Ok(());
                    }
                    packet[..HEADER_LEN].copy_from_slice(&frame_header(PUSH, id, count));
                    tokio::select! {
                        biased;
                        _ = finished.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                        result = self.write(&mut packet) => result?,
                    }
                }
            }
        }
    }

    async fn send_control(&mut self, command: u8, id: u32) -> io::Result<()> {
        let mut packet = Vec::with_capacity(HEADER_LEN);
        append_frame(&mut packet, command, id, &[]);
        self.control(&mut packet).await
    }

    async fn control(&mut self, packet: &mut Vec<u8>) -> io::Result<()> {
        timeout(CONTROL_TIMEOUT, self.write(packet)).await?
    }

    async fn write(&mut self, packet: &mut Vec<u8>) -> io::Result<()> {
        self.packet = self.packet.saturating_add(1);
        let scheme = self.padding.read().unwrap().clone();
        scheme.write(&mut self.writer, self.packet, packet).await
    }
}

async fn wait_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

fn append_frame(output: &mut Vec<u8>, command: u8, id: u32, data: &[u8]) {
    output.extend_from_slice(&frame_header(command, id, data.len()));
    output.extend_from_slice(data);
}

fn frame_header(command: u8, id: u32, length: usize) -> [u8; HEADER_LEN] {
    let mut header = [command; HEADER_LEN];
    header[1..5].copy_from_slice(&id.to_be_bytes());
    header[5..].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

fn remote_error(data: &[u8]) -> io::Error {
    io::Error::other(format!(
        "AnyTLS upstream: {}",
        String::from_utf8_lossy(data)
    ))
}
