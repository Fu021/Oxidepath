//! KcpTun runs smux directly on KCP, optionally inside a Snappy framed stream.
//! Unlike the sing-mux wrapper, there is no leading protocol selector.
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use snap::{read::FrameDecoder, write::FrameEncoder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::mpsc,
    time,
};
use tokio_util::bytes::{Buf, BytesMut};

use super::Options;

const SYN: u8 = 0;
const FIN: u8 = 1;
const PUSH: u8 = 2;
const NOP: u8 = 3;
const UPDATE: u8 = 4;
const BAD: io::ErrorKind = io::ErrorKind::InvalidData;
const CLOSED: io::ErrorKind = io::ErrorKind::BrokenPipe;
const MAGIC: &[u8] = b"\xff\x06\0\0sNaPpY";

pub(super) enum Side {
    Client(mpsc::Receiver<DuplexStream>),
    Server(SocketAddr, mpsc::Sender<(SocketAddr, DuplexStream)>),
}

struct Frame {
    id: u32,
    command: u8,
    payload: Vec<u8>,
}

struct Writer {
    pipe: WriteHalf<DuplexStream>,
    encoder: Option<FrameEncoder<Vec<u8>>>,
    version: u8,
}

impl Writer {
    async fn send(&mut self, id: u32, command: u8, payload: &[u8]) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&[self.version, command]);
        bytes.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&id.to_le_bytes());
        bytes.extend_from_slice(payload);
        if let Some(encoder) = &mut self.encoder {
            encoder.write_all(&bytes)?;
            encoder.flush()?;
            self.pipe.write_all(encoder.get_ref()).await?;
            encoder.get_mut().clear();
        } else {
            self.pipe.write_all(&bytes).await?;
        }
        Ok(())
    }
}

async fn incoming(
    mut pipe: ReadHalf<DuplexStream>,
    cfg: &Options,
    tx: mpsc::Sender<Frame>,
) -> io::Result<()> {
    let mut buffer = BytesMut::new();
    let mut header_seen = false;
    loop {
        if cfg.nocomp {
            if pipe.read_buf(&mut buffer).await? == 0 {
                return Ok(());
            }
        } else {
            let mut header = [0; 4];
            pipe.read_exact(&mut header).await?;
            let length = (u32::from_le_bytes(header) >> 8) as usize;
            if length > 80 * 1024 {
                return Err(BAD.into());
            }
            let mut body = vec![0; length];
            pipe.read_exact(&mut body).await?;
            if header[0] == 0xff && body == b"sNaPpY" {
                header_seen = true;
                continue;
            }
            if !header_seen {
                return Err(BAD.into());
            }
            let chunk = Read::chain(MAGIC, &header[..]).chain(body.as_slice());
            let mut decoded = Vec::new();
            FrameDecoder::new(chunk)
                .take(65537)
                .read_to_end(&mut decoded)?;
            if decoded.len() > 65536 {
                return Err(BAD.into());
            }
            buffer.extend_from_slice(&decoded);
        }
        while buffer.len() >= 8 {
            if buffer[0] != cfg.version() {
                return Err(BAD.into());
            }
            let size = usize::from(u16::from_le_bytes([buffer[2], buffer[3]]));
            if buffer.len() < 8 + size {
                break;
            }
            let command = buffer[1];
            let id = u32::from_le_bytes(buffer[4..8].try_into().unwrap());
            buffer.advance(8);
            let payload = buffer.split_to(size).to_vec();
            tx.send(Frame {
                id,
                command,
                payload,
            })
            .await
            .map_err(|_| CLOSED)?;
        }
    }
}

struct Channel {
    write: WriteHalf<DuplexStream>,
    window: tokio::sync::watch::Sender<(u32, u32)>,
    received: u32,
}

fn channel(id: u32, stream: DuplexStream, cfg: &Options, outgoing: mpsc::Sender<Frame>) -> Channel {
    let (mut read, write) = tokio::io::split(stream);
    let (window, mut updates) = tokio::sync::watch::channel((0u32, 262144u32));
    let size = cfg.frame_size();
    let flow = cfg.version() == 2;
    tokio::spawn(async move {
        let mut sent = 0u32;
        let mut data = vec![0; size];
        loop {
            let (ack, limit) = *updates.borrow_and_update();
            let credit = if flow {
                limit.saturating_sub(sent.wrapping_sub(ack)) as usize
            } else {
                size
            };
            tokio::select! {
                result = updates.changed() => if result.is_err() { return },
                result = read.read(&mut data[..credit.min(size)]), if credit > 0 => {
                    let n = result.unwrap_or(0);
                    let frame = Frame {
                        id,
                        command: if n == 0 { FIN } else { PUSH },
                        payload: data[..n].to_vec(),
                    };
                    if outgoing.send(frame).await.is_err() || n == 0 {
                        return;
                    }
                    sent = sent.wrapping_add(n as u32);
                }
            }
        }
    });
    Channel {
        write,
        window,
        received: 0,
    }
}

async fn opened(side: &mut Side) -> Option<DuplexStream> {
    match side {
        Side::Client(rx) => rx.recv().await,
        Side::Server(..) => std::future::pending().await,
    }
}

pub(super) async fn run(pipe: DuplexStream, mut side: Side, cfg: Arc<Options>) -> io::Result<()> {
    let version = cfg.version();
    let (read, write) = tokio::io::split(pipe);
    let (tx, mut input) = mpsc::channel(32);
    let (outgoing, mut output) = mpsc::channel::<Frame>(32);
    let mut writer = Writer {
        pipe: write,
        encoder: (!cfg.nocomp).then(|| FrameEncoder::new(Vec::new())),
        version,
    };
    let mut channels = HashMap::new();
    let mut next = 1u32;
    let period = Duration::from_secs(cfg.keepalive.max(1) as u64);
    let timeout = if period >= Duration::from_secs(30) {
        period * 3
    } else {
        Duration::from_secs(30)
    };
    let mut last = time::Instant::now();
    let mut ping = time::interval_at(last + period, period);
    let reader = incoming(read, &cfg, tx);
    tokio::pin!(reader);
    loop {
        tokio::select! {
            result = &mut reader => return result,
            _ = ping.tick() => {
                if last.elapsed() > timeout {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                writer.send(0, NOP, &[]).await?;
            }
            opened = opened(&mut side) => {
                let stream = opened.ok_or(CLOSED)?;
                next = next.checked_add(2).ok_or(CLOSED)?;
                writer.send(next, SYN, &[]).await?;
                channels.insert(next, channel(next, stream, &cfg, outgoing.clone()));
            }
            Some(Frame { id, command, payload }) = input.recv() => {
                last = time::Instant::now();
                match command {
                    NOP => {}
                    SYN => {
                        if let Side::Server(remote, accept) = &side
                            && !channels.contains_key(&id)
                            && channels.len() < 1024
                        {
                            let (app, stream) = tokio::io::duplex(65536);
                            if accept.try_send((*remote, app)).is_ok() {
                                channels.insert(id, channel(id, stream, &cfg, outgoing.clone()));
                            } else {
                                writer.send(id, FIN, &[]).await?;
                            }
                        }
                    }
                    FIN => { channels.remove(&id); }
                    PUSH => {
                        if let Some(stream) = channels.get_mut(&id) {
                            if stream.write.write_all(&payload).await.is_err() {
                                channels.remove(&id);
                                writer.send(id, FIN, &[]).await?;
                            } else if version == 2 {
                                stream.received = stream.received.wrapping_add(payload.len() as u32);
                                let mut update = [0; 8];
                                update[..4].copy_from_slice(&stream.received.to_le_bytes());
                                update[4..].copy_from_slice(&cfg.stream_window().to_le_bytes());
                                writer.send(id, UPDATE, &update).await?;
                            }
                        }
                    }
                    UPDATE if version == 2 && payload.len() == 8 => {
                        if let Some(stream) = channels.get(&id) {
                            let consumed = u32::from_le_bytes(payload[..4].try_into().unwrap());
                            let limit = u32::from_le_bytes(payload[4..].try_into().unwrap());
                            let _ = stream.window.send((consumed, limit));
                        }
                    }
                    _ => return Err(BAD.into()),
                }
            }
            Some(Frame { id, command, payload }) = output.recv() => {
                if channels.contains_key(&id) {
                    writer.send(id, command, &payload).await?;
                    if command == FIN {
                        channels.remove(&id);
                    }
                }
            }
        }
    }
}
