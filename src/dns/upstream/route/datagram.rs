use std::{io, net::SocketAddr, sync::Arc};

use hickory_proto::op::Message;
use tokio::net::UdpSocket;

use super::Dialer;
use crate::{
    config::Config,
    dns::Resolver,
    dns::upstream::{MAX_DNS_PACKET, parse_datagram},
    egress,
    outbound::{Entry, LocalKind, PacketTransport, Socks5Outbound, encode_socks_address},
    tunnel::{Target, quic},
};

pub(in crate::dns::upstream) struct Datagram {
    address: SocketAddr,
    transport: Transport,
}

impl quic::Datagram for Datagram {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        Self::send(self, packet).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        Self::receive(self).await
    }
}

enum Transport {
    Direct(UdpSocket),
    Socks5(Box<Socks>),
    Proxy(PacketTransport),
}

struct Socks {
    association: Socks5Outbound,
    header: Vec<u8>,
    buffer: Vec<u8>,
}

impl Datagram {
    pub(in crate::dns::upstream) async fn open(
        dialer: &Dialer<'_>,
        entry: &Entry,
        address: SocketAddr,
    ) -> io::Result<Self> {
        Self::open_with(
            &dialer.resolver.config,
            Some(dialer.resolver),
            entry,
            address,
        )
        .await
    }

    /// Opens a datagram path through `entry`. The resolver is optional so
    /// callers outside DNS, such as NTP, can use it without a DNS section.
    pub(in crate::dns::upstream) async fn open_with(
        config: &Arc<Config>,
        routed: Option<&Arc<Resolver>>,
        entry: &Entry,
        address: SocketAddr,
    ) -> io::Result<Self> {
        let transport = match entry.udp_adapter() {
            Entry::Local(node) if node.kind == LocalKind::Direct => {
                Transport::Direct(egress::udp_with(address, node.dialing.socket_options()).await?)
            }
            Entry::Socks5(proxy) => {
                let association = Box::pin(proxy.associate_outbound(config, routed)).await?;
                let mut header = vec![0, 0, 0];
                encode_socks_address(
                    &Target {
                        host: address.ip().to_string(),
                        port: address.port(),
                    },
                    &mut header,
                )?;
                Transport::Socks5(Box::new(Socks {
                    association,
                    header,
                    buffer: vec![0; MAX_DNS_PACKET],
                }))
            }
            adapter => {
                Transport::Proxy(PacketTransport::open(config, routed, adapter, address).await?)
            }
        };
        Ok(Self { address, transport })
    }

    pub(in crate::dns::upstream) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let address = self.address;
        match &mut self.transport {
            Transport::Direct(socket) => socket.send_to(packet, address).await.map(|_| ()),
            Transport::Socks5(proxy) => proxy.send(packet).await,
            Transport::Proxy(proxy) => proxy.send(address, packet).await,
        }
    }

    pub(in crate::dns::upstream) async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (source, data) = match &mut self.transport {
                Transport::Direct(socket) => {
                    let mut data = vec![0; MAX_DNS_PACKET];
                    let (size, source) = socket.recv_from(&mut data).await?;
                    data.truncate(size);
                    (source, data)
                }
                Transport::Socks5(proxy) => return proxy.receive().await,
                Transport::Proxy(proxy) => proxy.receive().await?,
            };
            if source == self.address {
                return Ok(data);
            }
        }
    }

    pub(in crate::dns::upstream) async fn exchange(
        mut self,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        self.send(packet).await?;
        loop {
            if let Some(response) = parse_datagram(&self.receive().await?, request)? {
                return Ok(response);
            }
        }
    }
}

impl Socks {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(self.header.len() + packet.len());
        frame.extend_from_slice(&self.header);
        frame.extend_from_slice(packet);
        self.association.datagrams.send(&frame).await?;
        Ok(())
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let size = tokio::select! {
                result = self.association.datagrams.recv(&mut self.buffer) => result?,
                () = self.association.control.closed() => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
            };
            if let Some(data) = self.buffer[..size].strip_prefix(self.header.as_slice()) {
                return Ok(data.to_vec());
            }
        }
    }
}
