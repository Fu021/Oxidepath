use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{Sink, Stream};
use ipnet::IpNet;
use tokio::sync::{mpsc, oneshot};
use tokio_smoltcp::{
    BufferSize, Net, NetConfig,
    device::{AsyncDevice, DEFAULT_MAX_BURST_SIZE, DeviceCapabilities, Packet},
    smoltcp::{
        iface::Config,
        phy::Medium,
        wire::{HardwareAddress, IpAddress, IpCidr},
    },
};
use tokio_util::sync::PollSender;

const QUEUE_SIZE: usize = 128;

pub(crate) async fn stack(
    local: IpNet,
    mtu: usize,
    buffers: BufferSize,
) -> io::Result<(Net, mpsc::Sender<Packet>, mpsc::Receiver<Packet>)> {
    let address = IpAddress::from(local.addr());
    let (incoming, receive) = mpsc::channel(QUEUE_SIZE);
    let (send, outgoing) = mpsc::channel(QUEUE_SIZE);
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = mtu;
    let (ready, started) = oneshot::channel();
    let device = Device {
        ready: Some(ready),
        receive,
        received: 0,
        send: PollSender::new(send),
        capabilities,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    // A raw-IP interface can pass every destination to its tunnel directly.
    let mut config = NetConfig::new(
        config,
        IpCidr::new(address, local.prefix_len()),
        vec![address],
    );
    config.buffer_size = buffers;
    let net = Net::new(device, config);
    // tokio-smoltcp 0.5.2 uses notify_waiters for socket writes. Between
    // computing its first idle deadline and creating the notification future
    // the reactor can miss a connect. Its first receive poll is inside select!,
    // when both the socket and shutdown notifications are already subscribed.
    started.await.map_err(io::Error::other)?;
    Ok((net, incoming, outgoing))
}

struct Device {
    ready: Option<oneshot::Sender<()>>,
    receive: mpsc::Receiver<Packet>,
    received: usize,
    send: PollSender<Packet>,
    capabilities: DeviceCapabilities,
}

impl AsyncDevice for Device {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.capabilities
    }
}

impl Stream for Device {
    type Item = io::Result<Packet>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(ready) = self.ready.take()
            && ready.send(()).is_err()
        {
            // The caller cancelled startup before the reactor subscribed to shutdown.
            return Poll::Ready(Some(Err(io::ErrorKind::Interrupted.into())));
        }
        // tokio-smoltcp 0.5.2 polls next() even when the batch is full:
        // its tuple pattern discards that extra packet. Yield at the
        // boundary without dequeuing, then start a fresh batch.
        let limit = self
            .capabilities
            .max_burst_size
            .unwrap_or(DEFAULT_MAX_BURST_SIZE);
        if self.received == limit {
            self.received = 0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let packet = self.receive.poll_recv(cx);
        if packet.is_ready() {
            self.received += 1;
        } else {
            self.received = 0;
        }
        packet.map(|packet| packet.map(Ok))
    }
}

impl Sink<Packet> for Device {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send
            .poll_reserve(cx)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Packet) -> io::Result<()> {
        self.send
            .send_item(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::stack;
    use futures_util::FutureExt;
    use std::{pin::pin, time::Duration};
    use tokio::time::timeout;
    use tokio_smoltcp::smoltcp::wire::{Ipv4Packet, TcpPacket};

    #[tokio::test]
    async fn full_device_batch_preserves_the_next_udp_packet() {
        use tokio_smoltcp::{BufferSize, smoltcp::wire::IpProtocol};

        let buffers = BufferSize {
            udp_rx_meta_size: super::QUEUE_SIZE,
            ..Default::default()
        };
        let (net, input, _output) = stack("10.88.0.2/32".parse().unwrap(), 1380, buffers)
            .await
            .unwrap();
        let socket = net
            .udp_bind("10.88.0.2:2345".parse().unwrap())
            .await
            .unwrap();
        // Queue the entire burst before yielding to the single-threaded reactor.
        let mut bytes = vec![0; 29];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(29);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr("10.88.0.1".parse().unwrap());
        ip.set_dst_addr("10.88.0.2".parse().unwrap());
        ip.fill_checksum();
        bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&2345u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&9u16.to_be_bytes());
        for index in 0..super::QUEUE_SIZE {
            bytes[28] = index as u8;
            input.try_send(bytes.clone()).unwrap();
        }
        for index in 0..super::QUEUE_SIZE {
            let mut data = [0];
            let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!((n, data[0]), (1, index as u8));
        }
    }

    #[tokio::test]
    async fn first_connect_waits_for_reactor_and_emits_syn_without_input() {
        let mut startup = pin!(stack(
            "10.88.0.2/32".parse().unwrap(),
            1380,
            Default::default()
        ));
        // On a single-thread runtime the spawned reactor has not run yet.
        assert!(startup.as_mut().now_or_never().is_none());
        let (net, _input, mut output) = timeout(Duration::from_secs(1), startup)
            .await
            .unwrap()
            .unwrap();
        let mut connect = pin!(net.tcp_connect("10.88.0.1:8080".parse().unwrap()));
        assert!(connect.as_mut().now_or_never().is_none());
        let packet = timeout(Duration::from_secs(1), output.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn());
        assert_eq!(tcp.dst_port(), 8080);
    }
}
