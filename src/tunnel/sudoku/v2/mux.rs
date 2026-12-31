//! tsumux。数据流分别控制读写窗口，慢读端不会阻塞其他流。所有出站帧
//! 都送进同一个有界写队列，确保 FIN、RESET 不会越过先前排队的数据。

use hyper::body::{Buf, Bytes};
use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};
use tokio_util::sync::{CancellationToken, PollSemaphore};

use super::{
    codec::{Direction, Packed},
    handshake::{Accepted, Client, Hello, Keys},
    invalid,
};

const DATA: u8 = 0;
const OPEN: u8 = 1;
const FIN: u8 = 2;
const RESET: u8 = 3;
const WINDOW: u8 = 4;
const DGRAM: u8 = 5;
const PING: u8 = 6;
const PONG: u8 = 7;
const HEADER: usize = 7;
pub(super) const MAX_PAYLOAD: usize = 16 << 10;
const INITIAL_WINDOW: usize = 256 << 10;
const MAX_WINDOW: usize = 16 << 20;
const CONTROL_BUDGET: usize = 1 << 20;
const RETIRE: Duration = Duration::from_secs(60);

fn closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

struct Frame {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
impl Frame {
    fn new(kind: u8, id: u32, payload: &[u8], permit: OwnedSemaphorePermit) -> Self {
        let mut bytes = Vec::with_capacity(HEADER + payload.len());
        bytes.push(kind);
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(payload);
        Self {
            bytes,
            _permit: permit,
        }
    }
}

struct Inbox {
    data: VecDeque<Bytes>,
    buffered: usize,
    read: Option<Waker>,
    write: Option<Waker>,
    credit: usize,
    consumed: usize,
    window: usize,
    epoch: Instant,
    fin: bool,
    reset: bool,
    datagram: bool,
}
impl Inbox {
    fn new(datagram: bool) -> Self {
        Self {
            data: VecDeque::new(),
            buffered: 0,
            read: None,
            write: None,
            credit: INITIAL_WINDOW,
            consumed: 0,
            window: INITIAL_WINDOW,
            epoch: Instant::now(),
            fin: false,
            reset: false,
            datagram,
        }
    }
    fn wake_read(&mut self) {
        if let Some(w) = self.read.take() {
            w.wake();
        }
    }
    fn wake_write(&mut self) {
        if let Some(w) = self.write.take() {
            w.wake();
        }
    }
    fn reset(&mut self) {
        self.reset = true;
        self.wake_read();
        self.wake_write();
    }

    fn receive(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        if self.reset {
            return Ok(());
        }
        match kind {
            DATA if !self.datagram => {
                if self.fin || self.buffered + payload.len() > self.window {
                    return Err(invalid("sudoku v2: invalid receive window"));
                }
                if !payload.is_empty() {
                    self.data.push_back(Bytes::copy_from_slice(payload));
                    self.buffered += payload.len();
                    self.wake_read();
                }
            }
            DGRAM if self.datagram && self.data.len() < 128 => {
                self.data.push_back(Bytes::copy_from_slice(payload));
                self.wake_read();
            }
            WINDOW => {
                let delta = u32::from_be_bytes(
                    payload
                        .try_into()
                        .map_err(|_| invalid("sudoku v2: invalid window increment"))?,
                );
                self.credit = self.credit.saturating_add(delta as usize).min(MAX_WINDOW);
                self.wake_write();
            }
            FIN => {
                self.fin = true;
                self.wake_read();
            }
            RESET => self.reset(),
            _ => {}
        }
        Ok(())
    }

    fn acknowledge(&mut self, n: usize, rtt: Duration) -> Option<u32> {
        self.buffered -= n;
        self.consumed += n;
        if self.consumed < self.window / 4 {
            return None;
        }
        let mut delta = std::mem::take(&mut self.consumed);
        let now = Instant::now();
        if self.window < MAX_WINDOW
            && now.duration_since(self.epoch).as_nanos() * (self.window as u128)
                < rtt.as_nanos() * 2 * (delta as u128)
        {
            delta += self.window;
            self.window *= 2;
        }
        self.epoch = now;
        Some(delta as u32)
    }
}

struct State {
    streams: HashMap<u32, Inbox>,
    empty: Instant,
    received: Instant,
    ping: Option<([u8; 8], Instant)>,
    rtt: Duration,
    active: bool,
    retired: bool,
}

struct Shared {
    state: Mutex<State>,
    sender: mpsc::UnboundedSender<Frame>,
    data: Arc<Semaphore>,
    control: Arc<Semaphore>,
    stop: CancellationToken,
}

pub(crate) struct Incoming {
    pub kind: u8,
    pub address: Vec<u8>,
    pub channel: Channel,
}

impl Shared {
    fn attach(self: &Arc<Self>, id: u32, datagram: bool) -> io::Result<Channel> {
        let mut state = self.state.lock().unwrap();
        if self.stop.is_cancelled() || state.retired || state.streams.contains_key(&id) {
            return Err(closed());
        }
        state.streams.insert(id, Inbox::new(datagram));
        Ok(Channel {
            id,
            shared: Arc::clone(self),
            writer: PollSemaphore::new(Arc::clone(&self.data)),
            sent_fin: false,
        })
    }

    fn send(&self, frame: Frame) -> io::Result<()> {
        self.sender.send(frame).map_err(|_| closed())
    }
    fn control(&self, kind: u8, id: u32, payload: &[u8]) -> io::Result<()> {
        // 每帧也计入队列开销，防止空控制帧堆积。拥塞时只丢弃数据报。
        if kind == DGRAM && self.control.available_permits() < CONTROL_BUDGET - (64 << 10) {
            return Ok(());
        }
        let permit = Arc::clone(&self.control)
            .try_acquire_many_owned((payload.len() + HEADER + 32) as u32)
            .map_err(|_| {
                self.stop.cancel();
                closed()
            })?;
        self.send(Frame::new(kind, id, payload, permit))
    }

    fn handle(
        self: &Arc<Self>,
        kind: u8,
        id: u32,
        payload: &[u8],
        accept: Option<&mpsc::Sender<Incoming>>,
    ) -> io::Result<()> {
        let now = Instant::now();
        {
            let mut state = self.state.lock().unwrap();
            state.received = now;
            if kind != PING && kind != PONG {
                state.active = true;
            }
            if kind == PONG
                && let Some((tag, sent)) = state.ping
                && payload == tag
            {
                state.rtt = now.duration_since(sent);
                state.ping = None;
            }
        }
        match kind {
            OPEN => {
                let Some((&kind, address)) = payload.split_first() else {
                    return Err(invalid("sudoku v2: empty OPEN"));
                };
                let Some(accept) = accept.filter(|_| id & 1 == 1) else {
                    return Err(invalid("sudoku v2: unexpected OPEN"));
                };
                let channel = self.attach(id, kind == 1)?;
                // 队列满时只释放当前流。Channel::drop 向对方发送 RESET。
                let _ = accept.try_send(Incoming {
                    kind,
                    address: address.to_vec(),
                    channel,
                });
            }
            PING => self.control(PONG, 0, payload)?,
            PONG | 0x80..=0xff => {}
            DATA | FIN | RESET | WINDOW | DGRAM => {
                if let Some(stream) = self.state.lock().unwrap().streams.get_mut(&id) {
                    stream.receive(kind, payload)?;
                }
            }
            _ => return Err(invalid("sudoku v2: unknown frame")),
        }
        Ok(())
    }

    async fn receive(
        self: &Arc<Self>,
        mut io: impl AsyncRead + Unpin,
        mut codec: Box<Packed>,
        accept: Option<mpsc::Sender<Incoming>>,
    ) -> io::Result<()> {
        let mut wire = vec![0; 16 * 1024];
        let mut plain = Vec::new();
        let mut carried = 0;
        loop {
            let n = io.read(&mut wire[carried..]).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let whole = (n + carried) / 5 * 5;
            codec.decode(&wire[..whole], &mut plain)?;
            wire.copy_within(whole..carried + n, 0);
            carried = carried + n - whole;
            let mut pos = 0;
            while let Some(header) = plain[pos..].first_chunk::<HEADER>() {
                let kind = header[0];
                let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                let len = u16::from_be_bytes([header[5], header[6]]) as usize;
                if len > MAX_PAYLOAD {
                    return Err(invalid("sudoku v2: oversized frame"));
                }
                let end = pos + HEADER + len;
                if plain.len() < end {
                    break;
                }
                self.handle(kind, id, &plain[pos + HEADER..end], accept.as_ref())?;
                pos = end;
            }
            plain.drain(..pos);
        }
    }

    async fn transmit(
        &self,
        mut io: impl AsyncWrite + Unpin,
        mut codec: Box<Packed>,
        mut wire: Vec<u8>,
        mut frames: mpsc::UnboundedReceiver<Frame>,
    ) -> io::Result<()> {
        let mut batch = Vec::new();
        if !wire.is_empty() && frames.is_empty() {
            io.write_all(&wire).await?;
            io.flush().await?;
            wire.clear();
        }
        while let Some(frame) = frames.recv().await {
            batch.clear();
            batch.extend_from_slice(&frame.bytes);
            drop(frame);
            while batch.len() < 64 << 10 {
                let Ok(next) = frames.try_recv() else { break };
                batch.extend_from_slice(&next.bytes);
            }
            for piece in batch.chunks(32 << 10) {
                codec.encode(piece, batch.len() <= 32 << 10, &mut wire);
                io.write_all(&wire).await?;
                wire.clear();
            }
            io.flush().await?;
        }
        Ok(())
    }

    async fn keepalive(&self, client: bool) -> io::Result<()> {
        loop {
            let delay = Duration::from_millis(10_000 + u64::from(rand::random::<u16>()) % 10_000);
            tokio::time::sleep(delay).await;
            let mut state = self.state.lock().unwrap();
            if client && state.streams.is_empty() && state.empty.elapsed() > RETIRE {
                return Ok(());
            }
            if let Some((_, sent)) = state.ping {
                if state.received < sent && sent.elapsed() > Duration::from_secs(30) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if state.received < sent {
                    continue;
                }
            }
            if std::mem::take(&mut state.active)
                || state.received.elapsed() > Duration::from_secs(120)
            {
                let tag = rand::random();
                state.ping = Some((tag, Instant::now()));
                self.control(PING, 0, &tag)?;
            }
        }
    }

    fn terminate(&self) {
        self.stop.cancel();
        self.data.close();
        for stream in self.state.lock().unwrap().streams.values_mut() {
            stream.reset();
        }
    }
}

enum Handshake {
    Client(Arc<Client>, Box<Hello>),
    Server(Box<Keys>),
}

pub(crate) struct Session {
    shared: Arc<Shared>,
    next: u32,
}

impl Session {
    pub(crate) fn client(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        client: Arc<Client>,
    ) -> io::Result<Self> {
        let mut hello = Box::new(client.hello(255)?);
        let encoder = Box::new(Packed::new(
            &hello.up,
            &hello.up,
            Direction::Up,
            client.layout,
            client.rate,
        ));
        let prefix = std::mem::take(&mut hello.bytes);
        Ok(Self::start(
            io,
            Handshake::Client(client, hello),
            encoder,
            prefix,
            None,
        ))
    }

    pub(super) fn server(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        accepted: Accepted,
        rate: f64,
        accept: mpsc::Sender<Incoming>,
    ) -> Self {
        let keys = accepted.keys;
        let encoder = Box::new(Packed::new(
            &keys.up,
            &keys.down,
            Direction::Down,
            keys.layout,
            rate,
        ));
        Self::start(
            io,
            Handshake::Server(Box::new(keys)),
            encoder,
            accepted.reply,
            Some(accept),
        )
    }

    fn start(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        handshake: Handshake,
        encoder: Box<Packed>,
        prefix: Vec<u8>,
        accept: Option<mpsc::Sender<Incoming>>,
    ) -> Self {
        let now = Instant::now();
        let (sender, frames) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                streams: HashMap::new(),
                empty: now,
                received: now,
                ping: None,
                rtt: Duration::ZERO,
                active: false,
                retired: false,
            }),
            sender,
            data: Arc::new(Semaphore::new(64)),
            control: Arc::new(Semaphore::new(CONTROL_BUDGET)),
            stop: CancellationToken::new(),
        });
        let driver = Arc::clone(&shared);
        tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(io);
            let client = accept.is_none();
            let read = async {
                let mut reader = BufReader::new(reader);
                let decoder = match handshake {
                    Handshake::Client(client, hello) => {
                        let keys = client.finish(&hello, &mut reader).await?;
                        Box::new(Packed::new(
                            &keys.up,
                            &keys.down,
                            Direction::Down,
                            keys.layout,
                            0.,
                        ))
                    }
                    Handshake::Server(keys) => Box::new(Packed::new(
                        &keys.up,
                        &keys.up,
                        Direction::Up,
                        keys.layout,
                        0.,
                    )),
                };
                driver.receive(reader, decoder, accept).await
            };
            tokio::select! {
                _ = read => (),
                _ = driver.transmit(writer, encoder, prefix, frames) => (),
                _ = driver.keepalive(client) => (),
                () = driver.stop.cancelled() => (),
            };
            driver.terminate();
        });
        Self { shared, next: 1 }
    }

    pub(crate) fn open(&mut self, address: Option<&[u8]>) -> io::Result<Channel> {
        let mut payload = vec![u8::from(address.is_none())];
        if let Some(address) = address {
            payload.extend_from_slice(address);
        }
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid("sudoku v2: target too long"));
        }
        {
            let mut state = self.shared.state.lock().unwrap();
            if state.received.elapsed() > RETIRE
                || state.streams.is_empty() && state.empty.elapsed() > RETIRE
            {
                state.retired = true;
                return Err(closed());
            }
        }
        let id = self.next;
        self.next = self.next.checked_add(2).ok_or_else(closed)?;
        let channel = self.shared.attach(id, address.is_none())?;
        self.shared.control(OPEN, id, &payload)?;
        Ok(channel)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        state.retired = true;
        if state.streams.is_empty() {
            self.shared.stop.cancel();
        }
    }
}

pub(crate) struct Channel {
    id: u32,
    shared: Arc<Shared>,
    writer: PollSemaphore,
    sent_fin: bool,
}

impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.shared.state.lock().unwrap();
        let rtt = state.rtt;
        let stream = state.streams.get_mut(&self.id).ok_or_else(closed)?;
        if stream.data.is_empty() {
            if stream.fin {
                return Poll::Ready(Ok(()));
            }
            if stream.reset {
                return Poll::Ready(Err(closed()));
            }
            stream.read = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let before = buf.remaining();
        while buf.remaining() > 0
            && let Some(chunk) = stream.data.front_mut()
        {
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            chunk.advance(n);
            if chunk.is_empty() {
                stream.data.pop_front();
            }
        }
        if let Some(delta) = stream.acknowledge(before - buf.remaining(), rtt) {
            let _ = self.shared.control(WINDOW, self.id, &delta.to_be_bytes());
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = this.shared.state.lock().unwrap();
        let stream = state.streams.get_mut(&this.id).ok_or_else(closed)?;
        if this.sent_fin || stream.reset {
            return Poll::Ready(Err(closed()));
        }
        if stream.credit == 0 {
            stream.write = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let permit = ready!(this.writer.poll_acquire(cx)).ok_or_else(closed)?;
        let n = data.len().min(MAX_PAYLOAD).min(stream.credit);
        stream.credit -= n;
        this.shared
            .send(Frame::new(DATA, this.id, &data[..n], permit))?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_fin {
            self.sent_fin = true;
            self.shared.control(FIN, self.id, &[])?;
        }
        Poll::Ready(Ok(()))
    }
}

impl Channel {
    pub(super) fn send(&self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Ok(());
        }
        let state = self.shared.state.lock().unwrap();
        if state.streams.get(&self.id).is_none_or(|s| s.reset || s.fin) {
            return Err(closed());
        }
        self.shared.control(DGRAM, self.id, payload)
    }
    pub(super) async fn receive(&self) -> io::Result<Bytes> {
        poll_fn(|cx| {
            let mut state = self.shared.state.lock().unwrap();
            let stream = state.streams.get_mut(&self.id).ok_or_else(closed)?;
            if let Some(packet) = stream.data.pop_front() {
                return Poll::Ready(Ok(packet));
            }
            if stream.reset || stream.fin {
                return Poll::Ready(Err(closed()));
            }
            stream.read = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        if let Some(stream) = state.streams.remove(&self.id)
            && !stream.reset
        {
            if !stream.fin {
                let _ = self.shared.control(RESET, self.id, &[]);
            } else if !self.sent_fin {
                let _ = self.shared.control(FIN, self.id, &[]);
            }
        }
        if state.streams.is_empty() {
            state.empty = Instant::now();
            if state.retired {
                self.shared.stop.cancel();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{codec::Layout, handshake::Server};
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
    use sha2::{Digest, Sha256};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn blocked_reader_half_close_and_datagrams() {
        let user = StaticSecret::from(rand::random::<[u8; 32]>());
        let server = StaticSecret::from(rand::random::<[u8; 32]>());
        let uid = Sha256::digest(user.as_bytes());
        let credential = URL.encode([&uid[..8], PublicKey::from(&user).as_bytes()].concat());
        let srv = Server::new(
            &URL.encode(server.as_bytes()),
            &[(credential, "alice".into())],
            0.05,
        )
        .unwrap();
        let cli = Client::new(
            &URL.encode(PublicKey::from(&server).as_bytes()),
            &URL.encode(user.as_bytes()),
            Layout::Dense,
            0.,
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(15), async {
            let (a, b) = tokio::io::duplex(1031);
            let mut client = Session::client(a, Arc::new(cli)).unwrap();
            let mut stream = client.open(Some(b"target")).unwrap();
            let udp = client.open(None).unwrap();
            let payload = vec![42u8; INITIAL_WINDOW * 4 + 99];
            let task = tokio::spawn(async move {
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"ack");
            });
            let mut reader = BufReader::new(b);
            let accepted = srv.accept(&mut reader, 255).await.unwrap();
            let (tx, mut rx) = mpsc::channel(4);
            let _session = Session::server(reader, accepted, 0., tx);
            let incoming = rx.recv().await.unwrap();
            assert_eq!((incoming.kind, incoming.address), (0, b"target".to_vec()));
            let mut upstream = incoming.channel;
            let side = rx.recv().await.unwrap().channel;
            udp.send(b"alongside").unwrap();
            assert_eq!(&side.receive().await.unwrap()[..], b"alongside");
            side.send(b"").unwrap();
            assert!(udp.receive().await.unwrap().is_empty());
            let mut got = Vec::new();
            upstream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, vec![42; INITIAL_WINDOW * 4 + 99]);
            upstream.write_all(b"ack").await.unwrap();
            upstream.shutdown().await.unwrap();
            task.await.unwrap();
            drop(side);
            assert!(udp.receive().await.is_err());
        })
        .await
        .unwrap();
    }
}
