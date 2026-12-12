use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{Sink, Stream};
use ipnet::IpNet;
use tokio::sync::{mpsc, oneshot};
use tokio_smoltcp::{
    Net, NetConfig,
    device::{AsyncDevice, DeviceCapabilities, Packet},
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
        send: PollSender::new(send),
        capabilities,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    // A raw-IP interface can pass every destination to its tunnel directly.
    let config = NetConfig::new(
        config,
        IpCidr::new(address, local.prefix_len()),
        vec![address],
    );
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
        self.receive.poll_recv(cx).map(|packet| packet.map(Ok))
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
    async fn first_connect_waits_for_reactor_and_emits_syn_without_input() {
        let mut startup = pin!(stack("10.88.0.2/32".parse().unwrap(), 1380));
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
