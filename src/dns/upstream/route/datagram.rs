use std::{io, net::SocketAddr, sync::Arc};

use hickory_proto::op::Message;
use tokio::net::UdpSocket;

use super::Dialer;
use crate::{
    config::Config,
    dns::Resolver,
    dns::upstream::{MAX_DNS_PACKET, parse_datagram},
    egress,
    outbound::{
        AnyTlsAssociation, EasyTierAssociation, Entry, GostRelayAssociation, IpAssociation,
        LocalKind, MieruAssociation, MuxAssociation, ShadowQuicAssociation, ShadowsocksAssociation,
        Socks5Association, SsrAssociation, SudokuAssociation, TrojanAssociation,
        TrustTunnelAssociation, TuicAssociation, VlessAssociation, VmessAssociation,
        WireGuardAssociation, encode_socks_address,
    },
    tunnel::{Target, hysteria, hysteria2, quic, snell},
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
    AnyTls(Box<AnyTlsAssociation>),
    Hysteria(Box<hysteria::Association>),
    Hysteria2(Box<hysteria2::Association>),
    Mux(Box<MuxAssociation>),
    Shadowsocks(Box<ShadowsocksAssociation>),
    Snell(Box<snell::Association>),
    Socks5(Box<Socks>),
    Trojan(Box<TrojanAssociation>),
    Mieru(Box<MieruAssociation>),
    Sudoku(Box<SudokuAssociation>),
    Ssr(Box<SsrAssociation>),
    GostRelay(Box<GostRelayAssociation>),
    Ip(Box<IpAssociation>),
    ShadowQuic(Box<ShadowQuicAssociation>),
    TrustTunnel(Box<TrustTunnelAssociation>),
    Tuic(Box<TuicAssociation>),
    Vless(Box<VlessAssociation>),
    Vmess(Box<VmessAssociation>),
    WireGuard(Box<WireGuardAssociation>),
    EasyTier(Box<EasyTierAssociation>),
}

struct Socks {
    association: Socks5Association,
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
        let resolver = routed.map(Arc::as_ref);
        let transport = match entry.udp_adapter() {
            Entry::Local(node) if node.kind == LocalKind::Direct => {
                Transport::Direct(egress::udp_with(address, node.dialing.socket_options()).await?)
            }
            Entry::AnyTls(proxy) => Transport::AnyTls(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Hysteria(proxy) => {
                Transport::Hysteria(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Hysteria2(proxy) => Transport::Hysteria2(Box::new(
                Box::pin(hysteria2::retry_handshake(|| {
                    proxy.associate(config, routed)
                }))
                .await?,
            )),
            Entry::Mux(proxy) => Transport::Mux(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Shadowsocks(proxy) => {
                let association = if let Some(version) = proxy.uot {
                    proxy
                        .associate_uot(version, address, config, routed)
                        .await?
                } else {
                    let relay = proxy.datagram_endpoint(config, resolver).await?;
                    Box::pin(proxy.associate(relay, config, routed)).await?
                };
                Transport::Shadowsocks(Box::new(association))
            }
            Entry::Snell(proxy) => {
                Transport::Snell(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Socks5(proxy) => {
                let association = Box::pin(proxy.associate(config, routed)).await?;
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
            Entry::Trojan(proxy) => Transport::Trojan(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Tuic(proxy) => Transport::Tuic(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Vless(proxy) => Transport::Vless(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Vmess(proxy) => Transport::Vmess(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::WireGuard(proxy) => {
                Transport::WireGuard(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::EasyTier(proxy) => {
                Transport::EasyTier(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Mieru(proxy) => {
                Transport::Mieru(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::GostRelay(proxy) => Transport::GostRelay(Box::new(
                Box::pin(proxy.associate(address, config, routed, None)).await?,
            )),
            Entry::Masque(proxy) => {
                Transport::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::OpenVpn(proxy) => {
                Transport::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::ZeroTier(proxy) => {
                Transport::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Tailscale(proxy) => {
                Transport::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::ShadowQuic(proxy) => {
                Transport::ShadowQuic(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Ssr(proxy) => {
                Transport::Ssr(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Sudoku(proxy) => {
                Transport::Sudoku(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::TrustTunnel(proxy) => {
                Transport::TrustTunnel(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Http(_) | Entry::Ssh(_) | Entry::Rematch(_) | Entry::Local(_) => {
                return Err(io::ErrorKind::Unsupported.into());
            }
        };
        Ok(Self { address, transport })
    }

    pub(in crate::dns::upstream) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let address = self.address;
        match &mut self.transport {
            Transport::Direct(socket) => socket.send_to(packet, address).await.map(|_| ()),
            Transport::AnyTls(proxy) => proxy.send(address, packet).await,
            Transport::Hysteria(proxy) => proxy.send(address, packet).await,
            Transport::Hysteria2(proxy) => proxy.send(address, packet).await,
            Transport::Mux(proxy) => proxy.send(address, packet).await,
            Transport::Shadowsocks(proxy) => proxy.send(address, packet).await,
            Transport::Snell(proxy) => proxy.send(address, packet).await,
            Transport::Socks5(proxy) => proxy.send(packet).await,
            Transport::Trojan(proxy) => proxy.send(address, packet).await,
            Transport::Mieru(proxy) => proxy.send(address, packet).await,
            Transport::Ssr(proxy) => proxy.send(address, packet).await,
            Transport::GostRelay(proxy) => proxy.send(address, packet).await,
            Transport::Ip(proxy) => proxy.send(address, packet).await,
            Transport::ShadowQuic(proxy) => proxy.send(address, packet).await,
            Transport::Sudoku(proxy) => proxy.send(address, packet).await,
            Transport::TrustTunnel(proxy) => proxy.send(address, packet).await,
            Transport::Tuic(proxy) => proxy.send(address, packet).await,
            Transport::Vless(proxy) => proxy.send(address, packet).await,
            Transport::Vmess(proxy) => proxy.send(address, packet).await,
            Transport::WireGuard(proxy) => proxy.send(address, packet).await,
            Transport::EasyTier(proxy) => proxy.send(address, packet).await,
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
                Transport::AnyTls(proxy) => proxy.receive().await?,
                Transport::Hysteria(proxy) => proxy.receive().await?,
                Transport::Hysteria2(proxy) => proxy.receive().await?,
                Transport::Mux(proxy) => proxy.receive().await?,
                Transport::Shadowsocks(proxy) => proxy.receive().await?,
                Transport::Snell(proxy) => proxy.receive().await?,
                Transport::Socks5(proxy) => return proxy.receive().await,
                Transport::Trojan(proxy) => proxy.receive().await?,
                Transport::Mieru(proxy) => proxy.receive().await?,
                Transport::Ssr(proxy) => proxy.receive().await?,
                Transport::GostRelay(proxy) => proxy.receive().await?,
                Transport::Ip(proxy) => proxy.receive().await?,
                Transport::ShadowQuic(proxy) => proxy.receive().await?,
                Transport::Sudoku(proxy) => proxy.receive().await?,
                Transport::TrustTunnel(proxy) => proxy.receive().await?,
                Transport::Tuic(proxy) => proxy.receive().await?,
                Transport::Vless(proxy) => proxy.receive().await?,
                Transport::Vmess(proxy) => proxy.receive().await?,
                Transport::WireGuard(proxy) => proxy.receive().await?,
                Transport::EasyTier(proxy) => proxy.receive().await?,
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
