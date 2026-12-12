use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{Sink, Stream};
use ipnet::IpNet;
use tokio::sync::mpsc;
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

pub(crate) fn stack(
    local: IpNet,
    mtu: usize,
) -> (Net, mpsc::Sender<Packet>, mpsc::Receiver<Packet>) {
    let address = IpAddress::from(local.addr());
    let (incoming, receive) = mpsc::channel(QUEUE_SIZE);
    let (send, outgoing) = mpsc::channel(QUEUE_SIZE);
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = mtu;
    let device = Device {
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
    (Net::new(device, config), incoming, outgoing)
}

struct Device {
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
