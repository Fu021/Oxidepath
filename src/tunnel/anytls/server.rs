use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    future::Future,
    io,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use aws_lc_rs::digest::{SHA256, digest};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
        DuplexStream, WriteHalf, duplex, split,
    },
    sync::{mpsc, oneshot},
    task::{Id, JoinSet},
    time::timeout,
};

use super::{
    ALERT, BUFFER_LEN, CONTROL_TIMEOUT, FIN, HEADER_LEN, HEART_REQUEST, HEART_RESPONSE, PUSH,
    SERVER_SETTINGS, SETTINGS, STREAM_BUFFER_LEN, SYN, SYN_ACK, UPDATE_PADDING, WASTE,
    frame_header, padding::Scheme,
};

struct Frame {
    command: u8,
    id: u32,
    data: Vec<u8>,
}

struct Connection {
    writer: WriteHalf<DuplexStream>,
    relay: Id,
    finish: oneshot::Sender<()>,
}

type Outgoing = mpsc::Sender<Frame>;

pub(crate) struct Server {
    users: HashMap<[u8; 32], Arc<str>>,
    padding: Vec<u8>,
    checksum: String,
}

impl Server {
    pub(crate) fn new(users: BTreeMap<String, String>, padding: Option<&str>) -> io::Result<Self> {
        let padding = padding
            .filter(|padding| !padding.is_empty())
            .unwrap_or(super::padding::DEFAULT)
            .as_bytes();
        let scheme = Scheme::parse(padding).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "incorrect AnyTLS padding scheme format",
            )
        })?;
        Ok(Self {
            users: users
                .into_iter()
                .map(|(name, password)| {
                    let hash = digest(&SHA256, password.as_bytes());
                    (hash.as_ref().try_into().unwrap(), Arc::from(name))
                })
                .collect(),
            padding: padding.to_vec(),
            checksum: scheme.checksum,
        })
    }

    pub(crate) async fn authenticate<S: AsyncRead + Unpin>(
        &self,
        connection: &mut BufReader<S>,
    ) -> io::Result<Arc<str>> {
        let authentication = connection.fill_buf().await?;
        let header = authentication
            .get(..34)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let key: [u8; 32] = header[..32].try_into().unwrap();
        let user = self
            .users
            .get(&key)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let consumed = 34 + usize::from(u16::from_be_bytes(header[32..34].try_into().unwrap()));
        if authentication.len() < consumed {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        connection.consume(consumed);
        Ok(user.clone())
    }

    pub(crate) async fn serve<S, F, Relay>(&self, connection: S, relay: F) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: Fn(Stream) -> Relay,
        Relay: Future<Output = io::Result<()>> + Send + 'static,
    {
        let (reader, writer) = split(connection);
        let (outgoing, queued) = mpsc::channel(64);
        tokio::try_join!(
            self.read(reader, outgoing, relay),
            Self::write(writer, queued)
        )?;
        Ok(())
    }

    async fn read<F, Relay>(
        &self,
        mut reader: impl AsyncRead + Unpin,
        outgoing: Outgoing,
        relay: F,
    ) -> io::Result<()>
    where
        F: Fn(Stream) -> Relay,
        Relay: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut streams = HashMap::<u32, Connection>::new();
        let mut relays = JoinSet::new();
        let mut peer_version = None;
        loop {
            let frame = {
                let mut frame = pin!(receive(&mut reader));
                loop {
                    tokio::select! {
                        biased;
                        Some(Ok((task, id))) = relays.join_next_with_id() => {
                            if let Entry::Occupied(active) = streams.entry(id)
                                && active.get().relay == task
                            {
                                active.remove();
                            }
                        }
                        result = &mut frame => break result?,
                    }
                }
            };
            let Frame { command, id, data } = frame;
            match command {
                SETTINGS if !data.is_empty() => {
                    let settings: HashMap<_, _> = data
                        .split(|byte| *byte == b'\n')
                        .filter_map(|line| {
                            let equals = line.iter().position(|byte| *byte == b'=')?;
                            Some((&line[..equals], &line[equals + 1..]))
                        })
                        .collect();
                    if settings.get(b"padding-md5".as_slice()).copied()
                        != Some(self.checksum.as_bytes())
                    {
                        queue(&outgoing, UPDATE_PADDING, 0, self.padding.clone()).await?;
                    }
                    let peer = settings
                        .get(b"v".as_slice())
                        .and_then(|version| std::str::from_utf8(version).ok()?.parse::<i64>().ok());
                    let version = peer_version.get_or_insert_with(|| Arc::new(AtomicU8::new(1)));
                    if let Some(peer) = peer.filter(|version| *version >= 2) {
                        version.store(peer as u8, Ordering::Relaxed);
                        queue(&outgoing, SERVER_SETTINGS, 0, b"v=2".to_vec()).await?;
                    }
                }
                SYN => {
                    let Some(version) = &peer_version else {
                        queue(
                            &outgoing,
                            ALERT,
                            0,
                            b"client did not send its settings".to_vec(),
                        )
                        .await?;
                        return Ok(());
                    };
                    if let Entry::Vacant(entry) = streams.entry(id) {
                        let (pipe, server) = duplex(STREAM_BUFFER_LEN);
                        let (read, writer) = split(server);
                        let (finish, finished) = oneshot::channel();
                        let send = outgoing.clone();
                        let forward = relay(Stream {
                            id,
                            pipe,
                            peer_version: version.clone(),
                            outgoing: send.clone(),
                        });
                        let task = relays.spawn(async move {
                            let mut forward = pin!(forward);
                            {
                                let mut replies = pin!(send_replies(read, &send, id));
                                tokio::select! {
                                    biased;
                                    _ = finished => {}
                                    _ = &mut forward => {
                                        let _ = replies.await;
                                        return id;
                                    }
                                    _ = &mut replies => return id,
                                }
                            }
                            // Peer FIN closes both halves of the pipe. Let the relay
                            // consume preceding PUSH frames without replying on a
                            // retired stream ID or waiting forever for the origin.
                            let _ = timeout(CONTROL_TIMEOUT, forward).await;
                            id
                        });
                        entry.insert(Connection {
                            writer,
                            relay: task.id(),
                            finish,
                        });
                    }
                }
                PUSH if !data.is_empty() => {
                    if let Some(stream) = streams.get_mut(&id) {
                        let _ = stream.writer.write_all(&data).await;
                    }
                }
                FIN | SYN_ACK if command == FIN || !data.is_empty() => {
                    if let Some(stream) = streams.remove(&id) {
                        let _ = stream.finish.send(());
                        // A handshake error closes this stream locally. Only a
                        // peer FIN suppresses the corresponding close frame.
                        if command == SYN_ACK {
                            queue(&outgoing, FIN, id, Vec::new()).await?;
                        }
                    }
                }
                HEART_REQUEST => queue(&outgoing, HEART_RESPONSE, id, Vec::new()).await?,
                ALERT if !data.is_empty() => return Ok(()),
                _ => {}
            }
        }
    }

    async fn write(
        mut writer: impl AsyncWrite + Unpin,
        mut queued: mpsc::Receiver<Frame>,
    ) -> io::Result<()> {
        let mut record = Vec::new();
        while let Some(Frame { command, id, data }) = queued.recv().await {
            record.clear();
            record.extend_from_slice(&frame_header(command, id, data.len()));
            record.extend_from_slice(&data);
            writer.write_all(&record).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}

pub(crate) struct Stream {
    id: u32,
    pub(crate) pipe: DuplexStream,
    peer_version: Arc<AtomicU8>,
    outgoing: Outgoing,
}

impl Stream {
    pub(crate) async fn accept(self) -> io::Result<DuplexStream> {
        // SETTINGS can change between SYN and the last byte of the address.
        if self.peer_version.load(Ordering::Relaxed) >= 2 {
            queue(&self.outgoing, SYN_ACK, self.id, Vec::new()).await?;
        }
        Ok(self.pipe)
    }
}

async fn receive(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Frame> {
    let mut header = [0; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let command = header[0];
    let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
    let length = if matches!(
        command,
        WASTE | PUSH | SETTINGS | ALERT | UPDATE_PADDING | SYN_ACK | SERVER_SETTINGS
    ) {
        u16::from_be_bytes(header[5..].try_into().unwrap())
    } else {
        0
    };
    let mut data = vec![0; usize::from(length)];
    reader.read_exact(&mut data).await?;
    Ok(Frame { command, id, data })
}

async fn send_replies(
    mut reader: impl AsyncRead + Unpin,
    outgoing: &Outgoing,
    id: u32,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER_LEN];
    loop {
        let length = reader.read(&mut buffer).await?;
        if length == 0 {
            return queue(outgoing, FIN, id, Vec::new()).await;
        }
        queue(outgoing, PUSH, id, buffer[..length].to_vec()).await?;
    }
}

async fn queue(outgoing: &Outgoing, command: u8, id: u32, data: Vec<u8>) -> io::Result<()> {
    outgoing
        .send(Frame { command, id, data })
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}
