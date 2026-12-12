//! Sudoku KIP multiplexing. One reader demultiplexes the session without
//! waiting for a consumer. Each direction of a logical stream closes separately.
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};
use tokio_util::sync::{CancellationToken, PollSender};

use super::{Target, decode_address, invalid_data};

const OPEN: u8 = 1;
const DATA: u8 = 2;
const CLOSE: u8 = 3;
const RESET: u8 = 4;
const PING: u8 = 5;
const PONG: u8 = 6;
const MAX_FRAME: usize = 256 * 1024;
const MAX_DATA: usize = 128 * 1024;
const MAX_QUEUED: usize = 4 * 1024 * 1024;

fn frame(kind: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(9 + data.len());
    bytes.push(kind);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

#[derive(Default)]
struct Inbox {
    data: VecDeque<u8>,
    reader: Option<Waker>,
    eof: bool,
    reset: bool,
}

impl Inbox {
    fn wake(&mut self) {
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }

    fn receive(&mut self, kind: u8, data: &[u8]) -> bool {
        if self.reset {
            return false;
        }
        let overflow = kind == DATA && !self.eof && self.data.len() + data.len() > MAX_QUEUED;
        match kind {
            CLOSE => self.eof = true,
            RESET => self.reset = true,
            DATA if overflow => self.reset = true,
            DATA if !self.eof => self.data.extend(data),
            _ => return false,
        }
        self.wake();
        overflow
    }
}

struct Shared {
    streams: Mutex<HashMap<u32, Arc<Mutex<Inbox>>>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    done: CancellationToken,
}

impl Shared {
    fn attach(self: &Arc<Self>, id: u32) -> Option<Channel> {
        let mut streams = self.streams.lock().expect("mux streams");
        if self.done.is_cancelled() || streams.contains_key(&id) {
            return None;
        }
        let inbox = Arc::new(Mutex::new(Inbox::default()));
        streams.insert(id, Arc::clone(&inbox));
        Some(Channel {
            id,
            shared: Arc::clone(self),
            inbox,
            writer: PollSender::new(self.outgoing.clone()),
            sent_close: false,
        })
    }

    async fn send(&self, data: Vec<u8>) -> io::Result<()> {
        self.outgoing.send(data).await.map_err(|_| closed())
    }

    async fn reset(&self, id: u32, reason: &str) -> io::Result<()> {
        self.send(frame(RESET, id, reason.as_bytes())).await?;
        self.send(frame(CLOSE, id, &[])).await
    }

    async fn read_loop(
        self: &Arc<Self>,
        mut reader: impl AsyncRead + Unpin,
        accept: Option<mpsc::Sender<(Target, Channel)>>,
    ) -> io::Result<()> {
        loop {
            let kind = reader.read_u8().await?;
            let id = reader.read_u32().await?;
            let length = reader.read_u32().await? as usize;
            if length > MAX_FRAME {
                return Err(invalid_data("invalid mux frame length"));
            }
            let mut data = vec![0; length];
            reader.read_exact(&mut data).await?;
            match kind {
                PING | PONG if id != 0 || length != 0 => {
                    return Err(invalid_data("invalid mux ping/pong"));
                }
                PING => self.send(frame(PONG, 0, &[])).await?,
                PONG => (),
                OPEN => {
                    let Some(accept) = &accept else {
                        self.reset(id, "unexpected open").await?;
                        continue;
                    };
                    if id == 0 {
                        self.reset(id, "invalid stream id").await?;
                        continue;
                    }
                    let Some(channel) = self.attach(id) else {
                        self.reset(id, "stream already exists").await?;
                        continue;
                    };
                    let (target, _) = decode_address(&data)
                        .ok_or_else(|| invalid_data("invalid mux target address"))?;
                    accept.send((target, channel)).await.map_err(|_| closed())?;
                }
                DATA | CLOSE | RESET => {
                    let inbox = self.streams.lock().expect("mux streams").get(&id).cloned();
                    if let Some(inbox) = inbox {
                        let overflow = inbox.lock().expect("mux inbox").receive(kind, &data);
                        if overflow {
                            self.reset(id, "mux receive queue full").await?;
                        }
                    }
                }
                _ => return Err(invalid_data("unknown mux frame type")),
            }
        }
    }
}

async fn write_loop(
    mut writer: impl AsyncWrite + Unpin,
    mut frames: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let mut ticks = tokio::time::interval(Duration::from_secs(15));
    ticks.tick().await;
    let mut active = false;
    loop {
        let data = tokio::select! {
            Some(data) = frames.recv() => {
                active = true;
                data
            }
            _ = ticks.tick() => {
                if std::mem::take(&mut active) {
                    continue;
                }
                frame(DATA, 0, &[])
            }
        };
        writer.write_all(&data).await?;
        writer.flush().await?;
    }
}

pub(crate) struct Session {
    shared: Arc<Shared>,
    next_id: u32,
}

impl Session {
    pub fn new(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        accept: Option<mpsc::Sender<(Target, Channel)>>,
    ) -> Self {
        let (outgoing, frames) = mpsc::channel(64);
        let shared = Arc::new(Shared {
            streams: Mutex::new(HashMap::new()),
            outgoing,
            done: CancellationToken::new(),
        });
        let driver = Arc::clone(&shared);
        tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(stream);
            tokio::select! {
                _ = driver.read_loop(reader, accept) => (),
                _ = write_loop(writer, frames) => (),
                () = driver.done.cancelled() => (),
            }
            driver.done.cancel();
            for (_, inbox) in driver.streams.lock().expect("mux streams").drain() {
                inbox.lock().expect("mux inbox").receive(RESET, &[]);
            }
        });
        Self { shared, next_id: 0 }
    }

    pub fn done(&self) -> CancellationToken {
        self.shared.done.clone()
    }

    pub async fn open(&mut self, address: &[u8]) -> io::Result<Channel> {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let channel = self.shared.attach(self.next_id).ok_or_else(closed)?;
        self.shared.send(frame(OPEN, self.next_id, address)).await?;
        Ok(channel)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.done.cancel();
    }
}

pub(crate) struct Channel {
    id: u32,
    shared: Arc<Shared>,
    inbox: Arc<Mutex<Inbox>>,
    writer: PollSender<Vec<u8>>,
    sent_close: bool,
}

impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut inbox = self.inbox.lock().expect("mux inbox");
        if !inbox.data.is_empty() {
            let chunk = inbox.data.as_slices().0;
            let size = buf.remaining().min(chunk.len());
            buf.put_slice(&chunk[..size]);
            inbox.data.drain(..size);
        } else if inbox.reset {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        } else if !inbox.eof && buf.remaining() != 0 {
            inbox.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.sent_close || self.inbox.lock().expect("mux inbox").reset {
            return Poll::Ready(Err(closed()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.writer.poll_reserve(cx)).map_err(|_| closed())?;
        let n = buf.len().min(MAX_DATA);
        let packet = frame(DATA, self.id, &buf[..n]);
        self.writer.send_item(packet).map_err(|_| closed())?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_close {
            ready!(self.writer.poll_reserve(cx)).map_err(|_| closed())?;
            let packet = frame(CLOSE, self.id, &[]);
            self.writer.send_item(packet).map_err(|_| closed())?;
            self.sent_close = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.shared
            .streams
            .lock()
            .expect("mux streams")
            .remove(&self.id);
        if !self.sent_close && !self.inbox.lock().expect("mux inbox").reset {
            let close = frame(CLOSE, self.id, &[]);
            if let Err(mpsc::error::TrySendError::Full(packet)) =
                self.shared.outgoing.try_send(close)
                && let Ok(runtime) = tokio::runtime::Handle::try_current()
            {
                let sender = self.shared.outgoing.clone();
                runtime.spawn(async move {
                    let _ = sender.send(packet).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::duplex, time::timeout};

    const ADDRESS: &[u8] = &[1, 127, 0, 0, 1, 0, 80];

    async fn expect_frame(peer: &mut tokio::io::DuplexStream, kind: u8, id: u32, payload: &[u8]) {
        let expected = frame(kind, id, payload);
        let mut actual = vec![0; expected.len()];
        timeout(Duration::from_secs(3), peer.read_exact(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn half_close_preserves_return_path_and_sibling() {
        let (wire, mut peer) = duplex(256);
        let mut session = Session::new(wire, None);
        let mut first = session.open(ADDRESS).await.unwrap();
        let mut second = session.open(ADDRESS).await.unwrap();
        expect_frame(&mut peer, OPEN, 1, ADDRESS).await;
        expect_frame(&mut peer, OPEN, 2, ADDRESS).await;
        first.shutdown().await.unwrap();
        expect_frame(&mut peer, CLOSE, 1, &[]).await;
        peer.write_all(&frame(DATA, 1, b"reply")).await.unwrap();
        peer.write_all(&frame(CLOSE, 1, &[])).await.unwrap();
        peer.write_all(&frame(DATA, 2, b"x")).await.unwrap();
        let mut reply = Vec::new();
        timeout(Duration::from_secs(3), first.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"reply");
        assert_eq!(second.read_u8().await.unwrap(), b'x');
        second.write_all(b"y").await.unwrap();
        expect_frame(&mut peer, DATA, 2, b"y").await;
    }

    #[tokio::test]
    async fn stalled_reader_only_resets_its_own_channel() {
        let (wire, mut peer) = duplex(MAX_FRAME * 2);
        let (accept, mut requests) = mpsc::channel(2);
        let _session = Session::new(wire, Some(accept));
        peer.write_all(&frame(OPEN, 7, ADDRESS)).await.unwrap();
        let (target, mut stalled) = requests.recv().await.unwrap();
        assert_eq!(target.port, 80);
        let packet = frame(DATA, 7, &vec![1; MAX_FRAME]);
        for _ in 0..MAX_QUEUED / MAX_FRAME {
            peer.write_all(&packet).await.unwrap();
        }
        peer.write_all(&frame(PING, 0, &[])).await.unwrap();
        expect_frame(&mut peer, PONG, 0, &[]).await;
        peer.write_all(&frame(DATA, 7, b"+")).await.unwrap();
        expect_frame(&mut peer, RESET, 7, b"mux receive queue full").await;
        expect_frame(&mut peer, CLOSE, 7, &[]).await;
        assert!(stalled.write_all(b"x").await.is_err());
        peer.write_all(&frame(OPEN, 8, ADDRESS)).await.unwrap();
        let (_, mut other) = requests.recv().await.unwrap();
        other.write_all(b"ok").await.unwrap();
        expect_frame(&mut peer, DATA, 8, b"ok").await;
    }

    #[tokio::test]
    async fn invalid_control_or_length_ends_session_without_waiting_for_payload() {
        let mut oversized = frame(DATA, 1, &[]);
        oversized[5..].copy_from_slice(&((MAX_FRAME + 1) as u32).to_be_bytes());
        for bad in [
            frame(PING, 1, &[]),
            frame(PONG, 0, b"x"),
            frame(99, 0, &[]),
            oversized,
        ] {
            let (wire, mut peer) = duplex(64);
            let mut session = Session::new(wire, None);
            let mut stream = session.open(ADDRESS).await.unwrap();
            peer.write_all(&bad).await.unwrap();
            timeout(Duration::from_secs(3), session.done().cancelled())
                .await
                .unwrap();
            assert!(stream.read_u8().await.is_err());
            assert!(session.open(ADDRESS).await.is_err());
        }
    }
}
