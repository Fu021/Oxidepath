//! tokio-smoltcp 的虚拟网卡：从通道读入 IP 包，并把要发出的 IP 包写入通道。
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

/// 在 `local` 上建立协议栈，等它开始工作后返回。
pub(crate) async fn start(
    local: IpNet,
    mtu: usize,
    buffers: BufferSize,
    receive: mpsc::Receiver<Packet>,
    send: mpsc::Sender<Packet>,
) -> io::Result<Net> {
    let address = IpAddress::from(local.addr());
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
    Ok(net)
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
