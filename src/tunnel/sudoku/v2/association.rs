//! 每个 UDP 关联独占一个双向流，包括它的发送预算和未读数据。
//! 在 QUIC 上以长度区分数据报，在 tsumux 上由 DGRAM 直接提供边界。

use crate::tunnel::{
    Target,
    sudoku::{decode_address, encode_address},
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    io::AsyncReadExt,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};

use super::{Channel, invalid, mux::MAX_PAYLOAD, native};

pub(crate) struct Datagrams {
    pub reader: Reader,
    pub writer: Writer,
}

pub(crate) enum Reader {
    Mux(Arc<Channel>),
    Native {
        stream: quinn::RecvStream,
        queued: Vec<u8>,
        _session: Option<Arc<native::Session>>,
    },
}
type Message = (Vec<u8>, OwnedSemaphorePermit);
pub(crate) enum Writer {
    Mux(Arc<Channel>),
    Native {
        tx: mpsc::UnboundedSender<Message>,
        budget: Arc<Semaphore>,
    },
}
impl Datagrams {
    pub(crate) fn multiplexed(channel: Channel) -> Self {
        let channel = Arc::new(channel);
        Self {
            reader: Reader::Mux(channel.clone()),
            writer: Writer::Mux(channel),
        }
    }
    pub(crate) fn native(
        mut send: quinn::SendStream,
        stream: quinn::RecvStream,
        session: Option<Arc<native::Session>>,
    ) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        tokio::spawn(async move {
            while let Some((packet, _permit)) = rx.recv().await {
                if send.write_all(&packet).await.is_err() {
                    break;
                }
            }
        });
        Self {
            reader: Reader::Native {
                stream,
                queued: Vec::new(),
                _session: session,
            },
            writer: Writer::Native {
                tx,
                budget: Arc::new(Semaphore::new(64 << 10)),
            },
        }
    }
}

impl Writer {
    pub(crate) fn send(&self, source: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Ok(());
        }
        let mut message = Vec::with_capacity(21 + payload.len());
        let native = matches!(self, Self::Native { .. });
        if native {
            message.extend_from_slice(&[0; 2]);
        }
        encode_address(
            &Target {
                host: source.ip().to_string(),
                port: source.port(),
            },
            &mut message,
        )?;
        let len = message.len() - 2 * usize::from(native) + payload.len();
        if len > MAX_PAYLOAD {
            return Ok(());
        }
        message.extend_from_slice(payload);
        match self {
            Self::Mux(channel) => channel.send(&message),
            Self::Native { tx, budget } => {
                message[..2].copy_from_slice(&(len as u16).to_be_bytes());
                let Ok(permit) = Arc::clone(budget).try_acquire_many_owned(message.len() as u32)
                else {
                    return Ok(());
                };
                tx.send((message, permit))
                    .map_err(|_| io::ErrorKind::BrokenPipe.into())
            }
        }
    }
}

impl Reader {
    pub(crate) async fn receive(&mut self) -> io::Result<(Target, Vec<u8>)> {
        loop {
            match self {
                Self::Mux(channel) => {
                    let msg = channel.receive().await?;
                    if let Some((target, len)) = decode_address(&msg) {
                        return Ok((target, msg[len..].to_vec()));
                    }
                }
                Self::Native { stream, queued, .. } => {
                    // 调用方可能在任意 await 取消接收，长度和部分负载必须保留到下次。
                    if let Some(header) = queued.first_chunk::<2>() {
                        let n = u16::from_be_bytes(*header) as usize;
                        if n > MAX_PAYLOAD {
                            return Err(invalid("sudoku v2: oversized QUIC datagram"));
                        }
                        if queued.len() >= 2 + n {
                            let msg = &queued[2..2 + n];
                            let decoded = decode_address(msg)
                                .map(|(target, len)| (target, msg[len..].to_vec()));
                            queued.drain(..2 + n);
                            if let Some(decoded) = decoded {
                                return Ok(decoded);
                            }
                            continue;
                        }
                    }
                    if queued.is_empty() {
                        queued.reserve(4096);
                    }
                    if stream.read_buf(queued).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
            }
        }
    }
}
