use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::PollSemaphore;

use super::{Dialer, Udp, datagram::Datagram};
use crate::{
    egress,
    tunnel::{Target, quic},
};

const QUEUE_SIZE: usize = 32;

impl Dialer<'_> {
    pub(in crate::dns::upstream) async fn quic(
        &self,
        config: &ClientConfig,
        target: &Target,
    ) -> io::Result<(Endpoint, Connection)> {
        let mut error = io::ErrorKind::AddrNotAvailable.into();
        for address in self.addresses(target).await? {
            let result = match self.udp(target, address).await? {
                Udp::Direct(interface) => {
                    let endpoint = quic::client_endpoint(address, interface)?;
                    quic::connect_endpoint(endpoint, config, address, &target.host).await
                }
                Udp::Proxy(entry) => {
                    async {
                        let datagram = Box::pin(Datagram::open(self, &entry, address)).await?;
                        let endpoint = Endpoint::new_with_abstract_socket(
                            EndpointConfig::default(),
                            None,
                            Arc::new(Socket::new(address, datagram)),
                            Arc::new(TokioRuntime),
                        )?;
                        quic::connect_endpoint(endpoint, config, address, &target.host).await
                    }
                    .await
                }
            };
            match result {
                Ok(connected) => return Ok(connected),
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }
}

struct QueuedPacket {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

#[derive(Debug)]
struct Socket {
    remote: SocketAddr,
    send: mpsc::UnboundedSender<QueuedPacket>,
    receive: Mutex<mpsc::Receiver<Vec<u8>>>,
    capacity: Arc<Semaphore>,
    worker: JoinHandle<()>,
}

impl Socket {
    fn new(remote: SocketAddr, mut datagram: Datagram) -> Self {
        let (send, mut outgoing) = mpsc::unbounded_channel::<QueuedPacket>();
        let (incoming, receive) = mpsc::channel(QUEUE_SIZE);
        let capacity = Arc::new(Semaphore::new(QUEUE_SIZE));
        let worker_capacity = Arc::clone(&capacity);
        let worker = tokio::spawn(async move {
            loop {
                tokio::select! {
                    packet = outgoing.recv() => {
                        let Some(packet) = packet else { break };
                        if datagram.send(&packet.data).await.is_err() {
                            break;
                        }
                    }
                    packet = datagram.receive() => {
                        let Ok(packet) = packet else { break };
                        if !packet.is_empty()
                            && let Err(mpsc::error::TrySendError::Closed(_)) = incoming.try_send(packet)
                        {
                            break;
                        }
                    }
                }
            }
            worker_capacity.close();
        });
        Self {
            remote,
            send,
            receive: Mutex::new(receive),
            capacity,
            worker,
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.worker.abort();
        self.capacity.close();
    }
}

#[derive(Debug)]
struct Writable(PollSemaphore);

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let permit = ready!(self.0.poll_acquire(context)).ok_or(io::ErrorKind::BrokenPipe)?;
        drop(permit);
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(PollSemaphore::new(Arc::clone(&self.capacity))))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let permit =
            Arc::clone(&self.capacity)
                .try_acquire_owned()
                .map_err(|error| match error {
                    TryAcquireError::NoPermits => io::ErrorKind::WouldBlock,
                    TryAcquireError::Closed => io::ErrorKind::BrokenPipe,
                })?;
        self.send
            .send(QueuedPacket {
                data: transmit.contents.to_vec(),
                _permit: permit,
            })
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut receiver = self.receive.lock().unwrap();
        loop {
            let packet = ready!(receiver.poll_recv(context)).ok_or(io::ErrorKind::BrokenPipe)?;
            let Some(buffer) = buffers[0].get_mut(..packet.len()) else {
                continue;
            };
            buffer.copy_from_slice(&packet);
            metadata[0] = RecvMeta {
                addr: self.remote,
                len: packet.len(),
                stride: packet.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(egress::udp_address(self.remote))
    }
}
