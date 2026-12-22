mod padding;
mod server;

pub(crate) use server::Server;

use std::{
    collections::BTreeMap,
    future::{Future, pending, poll_fn},
    io, mem,
    net::IpAddr,
    ops::Range,
    pin::Pin,
    sync::{
        Arc, Mutex, Once, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{
        AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf, duplex,
        split,
    },
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout},
};
use tokio_util::{either::Either, sync::CancellationToken};

use self::padding::{Scheme, write_record};
use super::{BoxedProxyStream, buffer, shadowtls, shaped_tls, statistics::Guard};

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
const BUFFER_LEN: usize = buffer::LARGE;
/// mihomo copies uploads in 32 KiB reads, each sent as one PUSH frame.
const UPLOAD_BUFFER_LEN: usize = buffer::LARGE;
const STREAM_BUFFER_LEN: usize = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Client {
    pool: Arc<Pool>,
    metadata: String,
}

pub(crate) type SecureStream<Io> = Either<
    crate::outbound::Stream<Io>,
    Either<
        Box<shadowtls::V2Stream<Io>>,
        Either<
            Box<shadowtls::v3::Stream<Io>>,
            Either<Box<shaped_tls::Stream<Io>>, super::WrappedStream<Io>>,
        >,
    >,
>;

pub(crate) type Stream = Either<SecureStream<TcpStream>, BoxedProxyStream>;

/// An opened stream. The session learns with its first use how it exchanges data, so that a
/// relayed connection needs no pipe.
pub(crate) enum ClientStream {
    Opened(oneshot::Sender<Local>),
    Piped(DuplexStream),
}

impl ClientStream {
    pub(crate) async fn relay_tcp(
        self,
        mut client: BoxedProxyStream,
        guard: Guard,
        download_buffer: usize,
    ) -> io::Result<()> {
        match self {
            Self::Opened(session) if !cfg!(feature = "bench-anytls-relay") => {
                let (complete, done) = oneshot::channel();
                session
                    .send(Local::Direct(Direct {
                        client,
                        guard,
                        complete,
                    }))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                done.await.unwrap_or(Ok(()))
            }
            stream => {
                let mut origin = super::statistics::Metered { stream, guard };
                buffer::relay_sized(&mut client, &mut origin, download_buffer).await
            }
        }
    }

    fn pipe(&mut self) -> Pin<&mut DuplexStream> {
        if let Self::Opened(_) = self {
            let (pipe, local) = duplex(STREAM_BUFFER_LEN);
            if let Self::Opened(session) = mem::replace(self, Self::Piped(pipe)) {
                // A closed session drops its end, which this pipe reports as closed.
                let _ = session.send(Local::Pipe(local));
            }
        }
        match self {
            Self::Piped(pipe) => Pin::new(pipe),
            Self::Opened(_) => unreachable!(),
        }
    }

    pub(crate) fn into_pipe(mut self) -> DuplexStream {
        self.pipe();
        match self {
            Self::Piped(pipe) => pipe,
            Self::Opened(_) => unreachable!(),
        }
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.pipe().poll_read(context, output)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pipe().poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pipe().poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pipe().poll_shutdown(context)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.pipe().poll_write_vectored(context, input)
    }

    fn is_write_vectored(&self) -> bool {
        // The pipe supports it, whether or not it exists yet.
        true
    }
}

/// The local end of a stream.
pub(crate) enum Local {
    Direct(Direct),
    Pipe(DuplexStream),
}

pub(crate) struct Direct {
    client: BoxedProxyStream,
    guard: Guard,
    complete: oneshot::Sender<io::Result<()>>,
}

type Padding = Arc<RwLock<Arc<Scheme>>>;

struct Pool {
    padding: Padding,
    sequence: AtomicU64,
    idle: Mutex<BTreeMap<u64, Idle>>,
    reaper: Once,
    first_check: Instant,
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
    ready: oneshot::Sender<io::Result<()>>,
    local: oneshot::Receiver<Local>,
}

impl Client {
    pub(crate) fn new(
        metadata: String,
        check_interval: Duration,
        idle_timeout: Duration,
        min_idle: usize,
        disable_reuse: bool,
    ) -> Self {
        Self {
            pool: Arc::new(Pool {
                padding: Arc::new(RwLock::new(Arc::new(Scheme::default()))),
                sequence: AtomicU64::new(0),
                idle: Mutex::default(),
                reaper: Once::new(),
                first_check: Instant::now() + check_interval,
                check_interval,
                idle_timeout,
                min_idle,
                disable_reuse,
            }),
            metadata,
        }
    }

    pub(crate) async fn open(
        &self,
        destination: Vec<u8>,
        password: &[u8; 32],
        connect: impl Future<Output = io::Result<(Stream, IpAddr)>>,
    ) -> io::Result<(ClientStream, IpAddr)> {
        let (session, local) = oneshot::channel();
        let (ready, opened) = oneshot::channel();
        let client = ClientStream::Opened(session);
        let mut open = Open {
            destination,
            ready,
            local,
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
        let settings = format!(
            "v=2\nclient={}\npadding-md5={}",
            self.metadata, scheme.checksum
        );
        if settings.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS client settings exceed the frame length",
            ));
        }
        let padding = scheme.auth_len();
        let mut auth = Vec::with_capacity(password.len() + 2 + padding);
        auth.extend_from_slice(password);
        auth.extend_from_slice(&(padding as u16).to_be_bytes());
        auth.resize(auth.len() + padding, 0);
        timeout(CONTROL_TIMEOUT, write_record(&mut stream, &auth)).await??;
        let sequence = self.pool.sequence.fetch_add(1, Ordering::Relaxed);
        self.pool.reap();
        let (reader, writer) = split(stream);
        let session = Session {
            incoming: Incoming {
                reader,
                buffered: Vec::new(),
                offset: 0,
                version: 0,
                deadline: None,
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
    client: ClientStream,
    opened: oneshot::Receiver<io::Result<()>>,
) -> io::Result<ClientStream> {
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
            // Node creation can precede the runtime. Keep its schedule even
            // when the first handshake happens several intervals later.
            let mut checks = interval_at(self.first_check, self.check_interval);
            checks.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tokio::spawn(async move {
                loop {
                    checks.tick().await;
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
            if session.expires >= now {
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
    async fn run(mut self, open: Open, settings: String) {
        self.serve(open, settings).await;
        // Closing a session sends the TLS close_notify alert.
        let _ = timeout(CONTROL_TIMEOUT, self.outgoing.writer.shutdown()).await;
    }

    async fn serve(&mut self, mut open: Open, settings: String) {
        let mut id = 1_u32;
        let mut packet = Vec::new();
        append_frame(&mut packet, SETTINGS, 0, settings.as_bytes());
        loop {
            // The acknowledgement timer belongs to the session. A stream
            // can finish before the server acknowledges it.
            if id > 1 && self.incoming.version >= 2 {
                self.incoming.deadline = Some(Instant::now() + Duration::from_secs(3));
            }
            append_frame(&mut packet, SYN, id, &[]);
            append_frame(&mut packet, PUSH, id, &open.destination);
            let result = self.outgoing.control(&mut packet).await;
            let written = result.is_ok();
            if open.ready.send(result).is_err() || !written {
                return;
            }
            let reusable = match open.local.await {
                Ok(Local::Direct(Direct {
                    client,
                    guard,
                    mut complete,
                })) => {
                    let mut cancelled = guard.cancelled.clone();
                    let result = tokio::select! {
                        biased;
                        _ = cancelled.changed() => return,
                        _ = complete.closed() => return,
                        result = self.relay(id, client, Some(&guard)) => result,
                    };
                    let reusable = result.is_ok();
                    let _ = complete.send(result);
                    reusable
                }
                Ok(Local::Pipe(local)) => self.relay(id, local, None).await.is_ok(),
                // Dropped without use.
                Err(_) => self.relay(id, tokio::io::empty(), None).await.is_ok(),
            };
            if !reusable {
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

    async fn relay(
        &mut self,
        id: u32,
        local: impl AsyncRead + AsyncWrite + Unpin,
        guard: Option<&Guard>,
    ) -> io::Result<()> {
        let finished = CancellationToken::new();
        let (read, write) = split(local);
        let (controls, responses) = mpsc::channel(4);
        tokio::try_join!(
            self.incoming.relay(id, write, &finished, controls, guard),
            self.outgoing.relay(id, read, &finished, responses, guard)
        )?;
        Ok(())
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
                _ = wait_deadline(self.incoming.deadline) => break Err(io::ErrorKind::TimedOut.into()),
                request = &mut opened => break Ok(request.ok()),
                frame = self.incoming.read() => {
                    let effect = async {
                        let frame = frame?;
                        if let Some(reply) = self.incoming.control(&frame, None)? {
                            self.outgoing.send_control(reply, frame.id).await?;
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
    deadline: Option<Instant>,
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
            if data.len() >= HEADER_LEN {
                let length = usize::from(u16::from_be_bytes([data[5], data[6]]));
                if data.len() >= HEADER_LEN + length {
                    let start = self.offset + HEADER_LEN;
                    self.offset += HEADER_LEN + length;
                    return Ok(Frame {
                        command: data[0],
                        id: u32::from_be_bytes(data[1..5].try_into().unwrap()),
                        payload: start..self.offset,
                    });
                }
            }
            self.buffered.drain(..self.offset);
            self.offset = 0;
            let count = poll_fn(|context| {
                buffer::poll_fill(context, &mut self.reader, &mut self.buffered, BUFFER_LEN)
            })
            .await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    fn control(&mut self, frame: &Frame, active: Option<u32>) -> io::Result<Option<u8>> {
        let data = &self.buffered[frame.payload.clone()];
        match frame.command {
            ALERT if !data.is_empty() => {
                crate::logging::log(crate::config::LogLevel::Error, || {
                    format!("[Alert from server] {}", String::from_utf8_lossy(data))
                });
                return Err(remote_error(data));
            }
            UPDATE_PADDING if !data.is_empty() => {
                // mihomo 的格式串末尾带换行，日志正文保留它。
                let checksum = md5::compute(data);
                if let Some(scheme) = Scheme::parse(data) {
                    *self.padding.write().unwrap() = Arc::new(scheme);
                    crate::logging::log(crate::config::LogLevel::Debug, || {
                        format!("[Update padding succeed] {checksum:x}\n")
                    });
                } else {
                    crate::logging::print(
                        crate::config::LogLevel::Warning,
                        &format!("[Update padding failed] {checksum:x}\n"),
                    );
                }
            }
            SERVER_SETTINGS => {
                if let Some(version) = settings_version(data) {
                    self.version = version as u8;
                }
            }
            HEART_REQUEST => return Ok(Some(HEART_RESPONSE)),
            SYN if active != Some(frame.id) => return Ok(Some(FIN)),
            SYN_ACK => {
                // Any acknowledgement clears the session timer. Only the
                // addressed stream is closed by a non-empty error response.
                self.deadline = None;
                if !data.is_empty() && active == Some(frame.id) {
                    return Ok(Some(FIN));
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn relay(
        &mut self,
        id: u32,
        local: impl AsyncWrite + Unpin,
        finished: &CancellationToken,
        controls: mpsc::Sender<(u8, u32)>,
        guard: Option<&Guard>,
    ) -> io::Result<()> {
        let mut local = Some(local);
        loop {
            let frame = tokio::select! {
                biased;
                _ = finished.cancelled() => return Ok(()),
                _ = wait_deadline(self.deadline) => return Err(io::ErrorKind::TimedOut.into()),
                frame = self.read() => frame?,
            };
            if let Some(reply) = self.control(&frame, Some(id))? {
                tokio::select! {
                    _ = finished.cancelled() => return Ok(()),
                    _ = controls.send((reply, frame.id)) => {}
                }
                if reply == FIN && frame.id == id {
                    return Ok(());
                }
                continue;
            }
            match frame.command {
                PUSH if frame.id == id => {
                    let Some(writer) = &mut local else {
                        continue;
                    };
                    let mut payload = &self.buffered[frame.payload];
                    tokio::select! {
                        _ = finished.cancelled() => return Ok(()),
                        result = async {
                            if let Some(guard) = guard {
                                while !payload.is_empty() {
                                    let count = writer.write(payload).await?;
                                    if count == 0 {
                                        return Err(io::ErrorKind::WriteZero.into());
                                    }
                                    guard.downloaded(count);
                                    payload = &payload[count..];
                                }
                                Ok(())
                            } else {
                                writer.write_all(payload).await
                            }
                        } => {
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
        mut local: impl AsyncRead + Unpin,
        finished: &CancellationToken,
        mut controls: mpsc::Receiver<(u8, u32)>,
        guard: Option<&Guard>,
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                biased;
                _ = finished.cancelled() => return Ok(()),
                Some((command, stream)) = controls.recv() => {
                    self.send_control(command, stream).await?;
                    if command == FIN && stream == id {
                        return Ok(());
                    }
                }
                read = read_push(&mut local, id) => {
                    let (count, mut packet) = read?;
                    if count == 0 {
                        self.send_control(FIN, id).await?;
                        finished.cancel();
                        return Ok(());
                    }
                    if let Some(guard) = guard {
                        guard.uploaded(count);
                    }
                    tokio::select! {
                        biased;
                        _ = finished.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                        result = self.write(&mut packet) => result?,
                    }
                    buffer::put(&mut packet);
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

/// Reads the next upload and returns its length with the PUSH frame that carries it. Nothing is
/// allocated while `local` has no data.
async fn read_push(local: &mut (impl AsyncRead + Unpin), id: u32) -> io::Result<(usize, Vec<u8>)> {
    poll_fn(|context| {
        let mut packet = buffer::take(HEADER_LEN + UPLOAD_BUFFER_LEN);
        packet.resize(HEADER_LEN, 0);
        let result = buffer::poll_fill(context, local, &mut packet, UPLOAD_BUFFER_LEN);
        if let Poll::Ready(Ok(count)) = result
            && count > 0
        {
            packet[..HEADER_LEN].copy_from_slice(&frame_header(PUSH, id, count));
            return Poll::Ready(Ok((count, packet)));
        }
        buffer::put(&mut packet);
        result.map_ok(|count| (count, Vec::new()))
    })
    .await
}

fn setting<'a>(data: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    data.rsplit(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(b"="))
}

fn settings_version(data: &[u8]) -> Option<i64> {
    std::str::from_utf8(setting(data, b"v")?).ok()?.parse().ok()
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

#[cfg(test)]
mod tests {
    use super::{setting, settings_version};

    #[test]
    fn settings_use_last_exact_key_and_preserve_raw_values() {
        let settings = b"v=1\nclient=\xff\nv=258\nv\nversion=3\npadding-md5=a=b";
        assert_eq!(settings_version(settings), Some(258));
        assert_eq!(setting(settings, b"padding-md5"), Some(&b"a=b"[..]));
        assert_eq!(settings_version(b"v=2\nv="), None);
        assert_eq!(settings_version(b"v=2\r\n"), None);
        assert_eq!(settings_version(b"version=2"), None);
    }
}
