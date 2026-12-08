use std::{
    collections::{HashMap, hash_map::Entry},
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, mpsc},
};

use super::{Metadata, punch, stun};

const QUEUE_SIZE: usize = 32;
const MAX_ATTEMPTS: usize = 16;

type Attempt = (Metadata, mpsc::Sender<(u8, SocketAddr)>);
type Attempts = Mutex<HashMap<[u8; 16], Attempt>>;

pub(crate) struct ServerSocket {
    udp: Arc<UdpSocket>,
    stun_send: mpsc::Sender<stun::Observation>,
    stun_recv: AsyncMutex<mpsc::Receiver<stun::Observation>>,
    attempts: Attempts,
}

impl ServerSocket {
    pub fn new(udp: UdpSocket) -> Self {
        let (stun_send, stun_recv) = mpsc::channel(QUEUE_SIZE);
        Self {
            udp: Arc::new(udp),
            stun_send,
            stun_recv: AsyncMutex::new(stun_recv),
            attempts: Mutex::default(),
        }
    }

    pub async fn discover(&self, servers: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
        let mut inbox = self.stun_recv.lock().await;
        stun::discover(&self.udp, servers, Some(&mut inbox)).await
    }

    pub async fn respond(
        &self,
        addresses: Vec<SocketAddr>,
        metadata: Metadata,
    ) -> io::Result<SocketAddr> {
        let (send, recv) = mpsc::channel(QUEUE_SIZE);
        {
            let mut attempts = self.attempts.lock().unwrap();
            if attempts.len() >= MAX_ATTEMPTS {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let Entry::Vacant(attempt) = attempts.entry(metadata.nonce) else {
                return Err(io::ErrorKind::AlreadyExists.into());
            };
            attempt.insert((metadata, send));
        }
        let _registered = Registered {
            attempts: &self.attempts,
            nonce: metadata.nonce,
        };
        punch(&self.udp, addresses, metadata, Some(recv)).await
    }

    fn dispatch(&self, packet: &[u8], source: SocketAddr) -> bool {
        if let Some(reply) = stun::Observation::parse(packet) {
            let _ = self.stun_send.try_send(reply);
            return true;
        }
        let attempts = self.attempts.lock().unwrap();
        for (metadata, sender) in attempts.values() {
            if let Some(kind) = metadata.decode(packet) {
                let _ = sender.try_send((kind, source));
                return true;
            }
        }
        false
    }
}

struct Registered<'a> {
    attempts: &'a Attempts,
    nonce: [u8; 16],
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        self.attempts.lock().unwrap().remove(&self.nonce);
    }
}

impl std::fmt::Debug for ServerSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmServerSocket")
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Writable(Arc<UdpSocket>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ServerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(Arc::clone(&self.udp)))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.udp
            .try_send_to(transmit.contents, transmit.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..QUEUE_SIZE {
            let mut buffer = ReadBuf::new(&mut buffers[0]);
            let source = ready!(self.udp.poll_recv_from(cx, &mut buffer))?;
            if !self.dispatch(buffer.filled(), source) {
                metadata[0] = RecvMeta {
                    addr: source,
                    len: buffer.filled().len(),
                    stride: buffer.filled().len(),
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}
