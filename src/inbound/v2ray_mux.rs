use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use axum::body::Bytes;
use futures_util::{StreamExt, stream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, join, split},
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use tokio_util::{io::StreamReader, sync::PollSender};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target,
        statistics::Manager,
        vless::{encode_ip, read_target},
    },
};

use super::{
    Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEPALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;
const QUEUE_SIZE: usize = 16;

pub(super) async fn relay(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    (inbound_type, user): (&'static str, &str),
) -> io::Result<()> {
    let (reader, mut writer) = split(stream);
    let (output, mut messages) = mpsc::channel::<Vec<u8>>(QUEUE_SIZE);
    let relay = Relay {
        peer: peer.clone(),
        snapshot: Arc::clone(snapshot),
        manager: Arc::clone(manager),
        inbound_type,
        user: Arc::from(user),
        output,
    };
    let write = async {
        while let Some(frame) = messages.recv().await {
            writer.write_all(&frame).await?;
            writer.flush().await?;
        }
        Ok(())
    };
    tokio::select! {
        result = relay.receive(reader) => result,
        result = write => result,
    }
}

#[derive(Clone)]
struct Relay {
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    inbound_type: &'static str,
    user: Arc<str>,
    output: mpsc::Sender<Vec<u8>>,
}

struct Session {
    generation: u64,
    input: Input,
}

enum Input {
    Tcp(mpsc::Sender<Bytes>),
    Udp(mpsc::Sender<Packet>, Target),
}

impl Relay {
    async fn receive(self, mut reader: impl AsyncRead + Unpin) -> io::Result<()> {
        let mut sessions: HashMap<u16, Session> = HashMap::new();
        let mut tasks = JoinSet::new();
        let mut generation = 0u64;
        loop {
            let read = Frame::read(&mut reader);
            tokio::pin!(read);
            let Frame {
                session,
                status,
                mut target,
                payload,
            } = loop {
                tokio::select! {
                    result = &mut read => break result?,
                    Some(Ok((session, completed))) = tasks.join_next(), if !tasks.is_empty() => {
                        if sessions.get(&session).is_some_and(|current| current.generation == completed) {
                            sessions.remove(&session);
                            self.output.send(closed(session, false)).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                        }
                    }
                }
            };
            match status {
                NEW => {
                    let (network, target) =
                        target.take().ok_or_else(|| invalid("missing Mux target"))?;
                    let input = self.start(session, generation, network, target, &mut tasks)?;
                    sessions.insert(session, Session { generation, input });
                    generation = generation.wrapping_add(1);
                }
                KEEP if !sessions.contains_key(&session) => {
                    self.output
                        .send(closed(session, true))
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    continue;
                }
                KEEP => {}
                END => {
                    sessions.remove(&session);
                    continue;
                }
                KEEPALIVE => continue,
                _ => return Err(invalid("unsupported Mux session status")),
            }
            if !payload.is_empty()
                && let Some(state) = sessions.get(&session)
            {
                state
                    .input
                    .receive(target.map(|(_, target)| target), payload)
                    .await;
            }
        }
    }

    fn start(
        &self,
        session: u16,
        generation: u64,
        network: u8,
        target: Target,
        tasks: &mut JoinSet<(u16, u64)>,
    ) -> io::Result<Input> {
        let relay = self.clone();
        match network {
            TCP => {
                let (input, receiver) = mpsc::channel(QUEUE_SIZE);
                let (closed, finish) = oneshot::channel();
                let output = TcpOutput {
                    session,
                    sender: PollSender::new(self.output.clone()),
                    closed: Some(closed),
                };
                let chunks =
                    stream::unfold(receiver, |mut receiver: mpsc::Receiver<Bytes>| async move {
                        receiver
                            .recv()
                            .await
                            .map(|data| (Ok::<_, io::Error>(data), receiver))
                    });
                let transport = join(StreamReader::new(chunks.boxed()), output);
                tasks.spawn(async move {
                    let connection = relay.peer.relay_framed(
                        BufReader::new(transport),
                        target,
                        &relay.snapshot,
                        &relay.manager,
                        (relay.inbound_type, &relay.user),
                    );
                    tokio::select! {
                        _ = connection => {}
                        _ = finish => {}
                    }
                    (session, generation)
                });
                Ok(Input::Tcp(input))
            }
            UDP => {
                let (input, receiver) = mpsc::channel(QUEUE_SIZE);
                let output = UdpOutput {
                    session,
                    sender: self.output.clone(),
                };
                tasks.spawn(async move {
                    run_session(
                        receiver,
                        output,
                        &relay.snapshot,
                        &relay.peer,
                        &relay.manager,
                        (relay.inbound_type, &relay.user),
                    )
                    .await;
                    (session, generation)
                });
                Ok(Input::Udp(input, target))
            }
            _ => Err(invalid("unsupported Mux network")),
        }
    }
}

impl Input {
    async fn receive(&self, target: Option<Target>, payload: Vec<u8>) {
        match self {
            Self::Tcp(sender) => {
                let _ = sender.send(Bytes::from(payload)).await;
            }
            Self::Udp(sender, default) => {
                let _ = sender
                    .send(Packet {
                        target: target.unwrap_or_else(|| default.clone()),
                        payload,
                    })
                    .await;
            }
        }
    }
}

struct Frame {
    session: u16,
    status: u8,
    target: Option<(u8, Target)>,
    payload: Vec<u8>,
}

impl Frame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let header = read_chunk(reader).await?;
        let [first, second, status, flags, address @ ..] = header.as_slice() else {
            return Err(invalid("short Mux frame header"));
        };
        let target = match address.split_first() {
            Some((&network, mut address)) => Some((network, read_target(&mut address).await?)),
            None => None,
        };
        let payload = if flags & DATA != 0 {
            read_chunk(reader).await?
        } else {
            Vec::new()
        };
        Ok(Self {
            session: u16::from_be_bytes([*first, *second]),
            status: *status,
            target,
            payload,
        })
    }
}

async fn read_chunk(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut chunk = vec![0; usize::from(reader.read_u16().await?)];
    reader.read_exact(&mut chunk).await?;
    Ok(chunk)
}

struct TcpOutput {
    session: u16,
    sender: PollSender<Vec<u8>>,
    closed: Option<oneshot::Sender<()>>,
}

impl AsyncWrite for TcpOutput {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.sender.poll_reserve(context)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let size = input.len().min(usize::from(u16::MAX));
        let mut frame = Vec::with_capacity(8 + size);
        encode_data(&mut frame, self.session, None, &input[..size]);
        self.sender
            .send_item(frame)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(closed) = self.closed.take() {
            let _ = closed.send(());
        }
        Poll::Ready(Ok(()))
    }
}

struct UdpOutput {
    session: u16,
    sender: mpsc::Sender<Vec<u8>>,
}

impl DatagramReply for UdpOutput {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        if u16::try_from(payload.len()).is_ok() {
            encode_data(buffer, self.session, Some(source), payload);
            let _ = self.sender.send(std::mem::take(buffer)).await;
        }
    }
}

fn encode_data(buffer: &mut Vec<u8>, session: u16, source: Option<SocketAddr>, payload: &[u8]) {
    buffer.clear();
    buffer.extend_from_slice(&[0, 0]);
    buffer.extend_from_slice(&session.to_be_bytes());
    buffer.extend_from_slice(&[KEEP, DATA]);
    if let Some(source) = source {
        buffer.push(UDP);
        buffer.extend_from_slice(&source.port().to_be_bytes());
        encode_ip(source.ip(), buffer);
    }
    let header_length = (buffer.len() - 2) as u16;
    buffer[..2].copy_from_slice(&header_length.to_be_bytes());
    buffer.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buffer.extend_from_slice(payload);
}

fn closed(session: u16, error: bool) -> Vec<u8> {
    let [first, second] = session.to_be_bytes();
    vec![0, 4, first, second, END, if error { ERROR } else { 0 }]
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
