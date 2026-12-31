//! UDP 节点的报文收发。调用方按各自的中继协议校验回包来源。

use std::{io, net::SocketAddr, sync::Arc};

use futures_util::future::BoxFuture;

use super::{
    AnyTlsAssociation, EasyTierAssociation, Entry, GostRelayAssociation, IpAssociation,
    MieruAssociation, MuxAssociation, NaiveAssociation, ShadowQuicAssociation,
    ShadowsocksAssociation, SsrAssociation, SudokuAssociation, TrojanAssociation,
    TrustTunnelAssociation, TuicAssociation, VlessAssociation, VmessAssociation,
    WireGuardAssociation,
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{hysteria, hysteria2, snell},
};

pub(crate) enum PacketTransport {
    AnyTls(Box<AnyTlsAssociation>),
    Hysteria(Box<hysteria::Association>),
    Hysteria2(Box<hysteria2::Association>),
    Mux(Box<MuxAssociation>),
    Shadowsocks(Box<ShadowsocksAssociation>),
    Snell(Box<snell::Association>),
    Trojan(Box<TrojanAssociation>),
    Mieru(Box<MieruAssociation>),
    Sudoku(Box<SudokuAssociation>),
    Ssr(Box<SsrAssociation>),
    GostRelay(Box<GostRelayAssociation>),
    Ip(Box<IpAssociation>),
    ShadowQuic(Box<ShadowQuicAssociation>),
    Naive(Box<NaiveAssociation>),
    TrustTunnel(Box<TrustTunnelAssociation>),
    Tuic(Box<TuicAssociation>),
    Vless(Box<VlessAssociation>),
    Vmess(Box<VmessAssociation>),
    WireGuard(Box<WireGuardAssociation>),
    EasyTier(Box<EasyTierAssociation>),
}

impl PacketTransport {
    // 经前置节点打开的报文通道还可继续拨号。只在递归边界把 future 装箱，
    // 让需要在新任务中完成握手的出站也能独立确定 Send 约束。
    pub(super) fn relay<'a>(
        config: &'a Arc<Config>,
        routed: Option<&'a Arc<Resolver>>,
        entry: &'a Entry,
        address: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Self>> {
        Box::pin(Self::open(config, routed, entry, address))
    }

    pub(crate) async fn open(
        config: &Arc<Config>,
        routed: Option<&Arc<Resolver>>,
        entry: &Entry,
        address: SocketAddr,
    ) -> io::Result<Self> {
        let resolver = routed.map(Arc::as_ref);
        Ok(match entry {
            Entry::AnyTls(proxy) => Self::AnyTls(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Hysteria(proxy) => {
                Self::Hysteria(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Hysteria2(proxy) => Self::Hysteria2(Box::new(
                Box::pin(hysteria2::retry_handshake(|| {
                    proxy.associate(config, routed)
                }))
                .await?,
            )),
            Entry::Mux(proxy) => Self::Mux(Box::new(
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
                Self::Shadowsocks(Box::new(association))
            }
            Entry::Snell(proxy) => {
                Self::Snell(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Trojan(proxy) => Self::Trojan(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Tuic(proxy) => Self::Tuic(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Vless(proxy) => Self::Vless(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Vmess(proxy) => Self::Vmess(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::WireGuard(proxy) => {
                Self::WireGuard(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::EasyTier(proxy) => {
                Self::EasyTier(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Mieru(proxy) => {
                Self::Mieru(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::GostRelay(proxy) => Self::GostRelay(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::Masque(proxy) => {
                Self::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::OpenVpn(proxy) => {
                Self::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::ZeroTier(proxy) => {
                Self::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Tailscale(proxy) => {
                Self::Ip(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::ShadowQuic(proxy) => {
                Self::ShadowQuic(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Ssr(proxy) => {
                Self::Ssr(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Sudoku(proxy) => {
                Self::Sudoku(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Naive(proxy) => Self::Naive(Box::new(
                Box::pin(proxy.associate(address, config, routed)).await?,
            )),
            Entry::TrustTunnel(proxy) => {
                Self::TrustTunnel(Box::new(Box::pin(proxy.associate(config, routed)).await?))
            }
            Entry::Socks5(_)
            | Entry::Http(_)
            | Entry::Ssh(_)
            | Entry::Rematch(_)
            | Entry::Local(_) => {
                return Err(io::ErrorKind::Unsupported.into());
            }
        })
    }

    pub(crate) async fn send(&mut self, address: SocketAddr, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::AnyTls(proxy) => proxy.send(address, packet).await,
            Self::Hysteria(proxy) => proxy.send(address, packet).await,
            Self::Hysteria2(proxy) => proxy.send(address, packet).await,
            Self::Mux(proxy) => proxy.send(address, packet).await,
            Self::Shadowsocks(proxy) => proxy.send(address, packet).await,
            Self::Snell(proxy) => proxy.send(address, packet).await,
            Self::Trojan(proxy) => proxy.send(address, packet).await,
            Self::Mieru(proxy) => proxy.send(address, packet).await,
            Self::Ssr(proxy) => proxy.send(address, packet).await,
            Self::GostRelay(proxy) => proxy.send(address, packet).await,
            Self::Ip(proxy) => proxy.send(address, packet).await,
            Self::ShadowQuic(proxy) => proxy.send(address, packet).await,
            Self::Sudoku(proxy) => proxy.send(address, packet).await,
            Self::Naive(proxy) => proxy.send(address, packet).await,
            Self::TrustTunnel(proxy) => proxy.send(address, packet).await,
            Self::Tuic(proxy) => proxy.send(address, packet).await,
            Self::Vless(proxy) => proxy.send(address, packet, None).await,
            Self::Vmess(proxy) => proxy.send(address, packet, None).await,
            Self::WireGuard(proxy) => proxy.send(address, packet).await,
            Self::EasyTier(proxy) => proxy.send(address, packet).await,
        }
    }

    pub(crate) async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        match self {
            Self::AnyTls(proxy) => proxy.receive().await,
            Self::Hysteria(proxy) => proxy.receive().await,
            Self::Hysteria2(proxy) => proxy.receive().await,
            Self::Mux(proxy) => proxy.receive().await,
            Self::Shadowsocks(proxy) => proxy.receive().await,
            Self::Snell(proxy) => proxy.receive().await,
            Self::Trojan(proxy) => proxy.receive().await,
            Self::Mieru(proxy) => proxy.receive().await,
            Self::Ssr(proxy) => proxy.receive().await,
            Self::GostRelay(proxy) => proxy.receive().await,
            Self::Ip(proxy) => proxy.receive().await,
            Self::ShadowQuic(proxy) => proxy.receive().await,
            Self::Sudoku(proxy) => proxy.receive().await,
            Self::Naive(proxy) => proxy.receive().await,
            Self::TrustTunnel(proxy) => proxy.receive().await,
            Self::Tuic(proxy) => proxy.receive().await,
            Self::Vless(proxy) => proxy.receive().await,
            Self::Vmess(proxy) => proxy.receive().await,
            Self::WireGuard(proxy) => proxy.receive().await,
            Self::EasyTier(proxy) => proxy.receive().await,
        }
    }
}
