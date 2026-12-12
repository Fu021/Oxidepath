//! Adapts the existing proxy datagram relay to the JLS QUIC runtime.

use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use quinn_jls::{
    AsyncUdpSocket, UdpSender,
    udp::{RecvMeta, Transmit},
};

#[derive(Debug)]
pub(super) struct Relay(pub(super) Arc<dyn quinn::AsyncUdpSocket>);

impl AsyncUdpSocket for Relay {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(RelaySender {
            socket: Arc::clone(&self.0),
            poller: Arc::clone(&self.0).create_io_poller(),
        })
    }

    fn poll_recv(
        &mut self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if buffers.is_empty() || metadata.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut translated = [quinn::udp::RecvMeta::default()];
        let count = ready!(
            self.0
                .poll_recv(context, &mut buffers[..1], &mut translated)
        )?;
        if count != 0 {
            let meta = translated[0];
            let output = &mut metadata[0];
            *output = RecvMeta::default();
            output.addr = meta.addr;
            output.len = meta.len;
            output.stride = meta.stride;
            output.dst_ip = meta.dst_ip;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

#[derive(Debug)]
struct RelaySender {
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    poller: Pin<Box<dyn quinn::UdpPoller>>,
}

impl UdpSender for RelaySender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let packet = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        loop {
            match self.socket.try_send(&packet) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.poller.as_mut().poll_writable(context))?;
                }
                result => return Poll::Ready(result),
            }
        }
    }
}
