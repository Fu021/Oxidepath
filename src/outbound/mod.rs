mod anytls;
mod datagram;
mod dialing;
mod disguise;
mod easytier;
mod gost_relay;
mod group;
mod grpc;
mod health;
mod http;
mod http3_connect;
mod hysteria;
pub(crate) mod hysteria2;
mod ip_dns;
mod ip_session;
mod ip_udp;
mod jls;
mod load_balance;
mod local;
pub(crate) mod loopback;
mod masque;
mod mieru;
pub(crate) mod mux;
mod openvpn;
mod packet;
mod provider;
pub(crate) use provider::subscription_info_json;
mod naive;
mod reality;
mod restls;
mod scalar;
mod shadowquic;
mod shadowsocks;
mod shadowsocks2022;
pub(crate) mod shadowtls;
mod snell;
mod socks5;
mod ssh;
mod ssr;
mod subscription;
mod sudoku;
mod tailscale;
mod tls;
mod tls_fingerprint;
mod trojan;
mod trusttunnel;
mod tuic;
pub(crate) mod v2ray_h2;
mod v2ray_http;
pub(crate) mod v2ray_plugin;
mod vless;
mod vmess;
pub(crate) mod websocket;
mod wireguard;
pub(crate) mod xhttp;
mod zerotier;

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use serde::Deserialize;
use tokio::net::TcpStream;
use tokio_util::either::Either;

pub(crate) use dialing::Dialing;
pub(crate) use local::LocalKind;
pub(crate) use packet::PacketTransport;
pub(crate) use websocket::split_next_frame;

type V2rayTransport<Io = TcpStream> = Either<
    tls::Stream<Io>,
    Either<
        Box<websocket::Opened<tls::Stream<Io>>>,
        Either<Box<crate::tunnel::grpc::Stream>, V2rayHttpTransport<Io>>,
    >,
>;
type V2rayHttpTransport<Io> =
    Either<Box<v2ray_http::Stream<tls::Stream<Io>>>, Box<v2ray_h2::Dedicated>>;

pub(crate) use anytls::AnyTlsAssociation;
use anytls::{AnyTls, AnyTlsOptions};
pub(crate) use easytier::{Association as EasyTierAssociation, exchange_dns as easytier_dns};
use easytier::{EasyTier, EasyTierOptions};
pub(crate) use gost_relay::Association as GostRelayAssociation;
use gost_relay::{GostRelay, GostRelayOptions};
use group::{DEFAULT_TEST_URL, invalid};
pub(crate) use group::{Group, GroupOptions, GroupType};
pub(crate) use health::{ExpectedStatus, HealthHistory, Probe, ProbeError};
use http::{Http, HttpOptions};
use hysteria::{Hysteria, HysteriaOptions};
use hysteria2::{Hysteria2, Hysteria2Options};
pub(crate) use ip_session::Association as IpAssociation;
use masque::{Masque, MasqueOptions};
pub(crate) use mieru::Association as MieruAssociation;
use mieru::{Mieru, MieruOptions};
pub(crate) use mux::Association as MuxAssociation;
pub(crate) use naive::Association as NaiveAssociation;
use naive::{Naive, NaiveOptions};
use openvpn::{OpenVpn, OpenVpnOptions};
pub(crate) use provider::{ProxyProvider, RawProvider};
pub(crate) use shadowquic::{
    Association as ShadowQuicAssociation, versions as shadowquic_versions,
};
use shadowquic::{Options as ShadowQuicOptions, ShadowQuic};
use shadowsocks::{Shadowsocks, ShadowsocksOptions};
pub(crate) use shadowsocks::{ShadowsocksAssociation, ShadowsocksStream};
use snell::{Snell, SnellOptions};
use socks5::Socks5Options;
pub(crate) use socks5::{
    Socks5, Socks5Association, Socks5Controls, Socks5Datagrams, Socks5Outbound, Socks5Relay,
};
use ssh::{Ssh, SshOptions};
pub(crate) use ssr::Association as SsrAssociation;
use ssr::{Ssr, SsrOptions};
pub(crate) use sudoku::Association as SudokuAssociation;
use sudoku::{Sudoku, SudokuOptions};
pub(crate) use tailscale::exchange_dns as tailscale_dns;
use tailscale::{Tailscale, TailscaleOptions};
pub(crate) use tls::material as tls_material;
pub(crate) use tls::{
    CertificateCheck, Client as TlsClient, ClientCredentials, SecuredStream, Stream,
    connect_origin, connect_zero_trust_origin, https_dns_client, https_dns_config,
    parse_custom_certificates, quic_dns_config, set_custom_roots, tls_dns_client,
};
use trojan::{Trojan, TrojanOptions};
pub(crate) use trojan::{
    TrojanAssociation, TrojanTransport, UDP_FRAME_LIMIT, password_key as trojan_password_key,
};
pub(crate) use trusttunnel::Association as TrustTunnelAssociation;
use trusttunnel::{TrustTunnel, TrustTunnelOptions};
pub(crate) use tuic::TuicAssociation;
use tuic::{Tuic, TuicOptions};
pub(crate) use v2ray_h2::Stream as H2Stream;
use vless::{Vless, VlessOptions};
pub(crate) use vless::{VlessAssociation, VlessStream};
use vmess::{Vmess, VmessOptions};
pub(crate) use vmess::{VmessAssociation, VmessStream};
pub(crate) use wireguard::Association as WireGuardAssociation;
use wireguard::{WireGuard, WireGuardOptions};
use zerotier::{ZeroTier, ZeroTierOptions};

use crate::tunnel::{Network, Target, statistics::make_id};

const RESERVED: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
];

#[derive(Deserialize)]
pub(crate) struct RawOutbound {
    #[serde(flatten)]
    adapter: RawAdapter,
    #[serde(default)]
    smux: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum RawAdapter {
    Direct(local::Options),
    Dns(local::Options),
    Reject(local::Options),
    #[serde(rename = "anytls")]
    AnyTls(AnyTlsOptions),
    Socks5(Socks5Options),
    Http(HttpOptions),
    #[serde(rename = "gost-relay")]
    GostRelay(GostRelayOptions),
    Hysteria(HysteriaOptions),
    Hysteria2(Hysteria2Options),
    Trojan(TrojanOptions),
    Tuic(TuicOptions),
    #[serde(rename = "ss")]
    Shadowsocks(ShadowsocksOptions),
    Snell(SnellOptions),
    Ssh(SshOptions),
    Ssr(SsrOptions),
    Masque(MasqueOptions),
    #[serde(rename = "openvpn")]
    OpenVpn(Box<OpenVpnOptions>),
    ShadowQuic(ShadowQuicOptions),
    Mieru(MieruOptions),
    Sudoku(SudokuOptions),
    #[serde(rename = "naive")]
    Naive(NaiveOptions),
    #[serde(rename = "trusttunnel")]
    TrustTunnel(TrustTunnelOptions),
    Vless(VlessOptions),
    Vmess(Box<VmessOptions>),
    WireGuard(WireGuardOptions),
    #[serde(rename = "easytier")]
    EasyTier(Box<EasyTierOptions>),
    #[serde(rename = "zerotier")]
    ZeroTier(Box<ZeroTierOptions>),
    #[serde(rename = "tailscale")]
    Tailscale(Box<TailscaleOptions>),
    Rematch(RematchOptions),
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RematchOptions {
    name: String,
    target_rematch_name: Option<String>,
    target_sub_rule: Option<String>,
}

pub(crate) struct Rematch {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub target_rematch_name: Option<String>,
    pub target_sub_rule: Option<String>,
}

impl Rematch {
    pub fn apply(&self, name: &mut String, rule: &mut String) {
        if let Some(target) = &self.target_rematch_name {
            name.clone_from(target);
        }
        if let Some(target) = &self.target_sub_rule {
            rule.clone_from(target);
        }
    }
}

pub(crate) enum Entry {
    Local(local::Local),
    AnyTls(AnyTls),
    Socks5(Socks5),
    Http(Http),
    GostRelay(Box<GostRelay>),
    Hysteria(Box<Hysteria>),
    Hysteria2(Box<Hysteria2>),
    Trojan(Trojan),
    Tuic(Tuic),
    Shadowsocks(Shadowsocks),
    Snell(Snell),
    Ssh(Ssh),
    Ssr(Box<Ssr>),
    Masque(Box<Masque>),
    OpenVpn(Box<OpenVpn>),
    ShadowQuic(Box<ShadowQuic>),
    Mieru(Box<Mieru>),
    Sudoku(Arc<Sudoku>),
    Naive(Box<Naive>),
    TrustTunnel(TrustTunnel),
    Vless(Vless),
    Vmess(Box<Vmess>),
    WireGuard(Box<WireGuard>),
    EasyTier(Box<EasyTier>),
    ZeroTier(Box<ZeroTier>),
    Tailscale(Box<Tailscale>),
    Rematch(Rematch),
    Mux(Box<mux::Mux>),
}

impl Entry {
    fn should_prepare_random_source(&self) -> bool {
        match self {
            Self::Mux(proxy) => proxy.inner.should_prepare_random_source(),
            Self::Http(proxy) => proxy.uses_tls(),
            Self::Socks5(proxy) => proxy.uses_tls(),
            Self::Vless(proxy) => proxy.uses_tls(),
            Self::Shadowsocks(proxy) => proxy.should_prepare_random_source(),
            Self::AnyTls(_)
            | Self::Hysteria(_)
            | Self::Hysteria2(_)
            | Self::Masque(_)
            | Self::OpenVpn(_)
            | Self::ShadowQuic(_)
            | Self::Snell(_)
            | Self::Sudoku(_)
            | Self::Trojan(_)
            | Self::Naive(_)
            | Self::TrustTunnel(_)
            | Self::Tuic(_)
            | Self::Vmess(_) => true,
            _ => false,
        }
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Local(proxy) => &proxy.name,
            Self::AnyTls(proxy) => &proxy.name,
            Self::Socks5(proxy) => &proxy.name,
            Self::Http(proxy) => &proxy.name,
            Self::Hysteria(proxy) => &proxy.name,
            Self::Hysteria2(proxy) => &proxy.name,
            Self::Trojan(proxy) => &proxy.name,
            Self::Tuic(proxy) => &proxy.name,
            Self::Shadowsocks(proxy) => &proxy.name,
            Self::Ssr(proxy) => &proxy.name,
            Self::GostRelay(proxy) => &proxy.name,
            Self::Masque(proxy) => &proxy.name,
            Self::OpenVpn(proxy) => &proxy.name,
            Self::ShadowQuic(proxy) => &proxy.name,
            Self::Snell(proxy) => &proxy.name,
            Self::Ssh(proxy) => &proxy.name,
            Self::Mieru(proxy) => &proxy.name,
            Self::Sudoku(proxy) => &proxy.name,
            Self::Naive(proxy) => &proxy.name,
            Self::TrustTunnel(proxy) => &proxy.name,
            Self::Vless(proxy) => &proxy.name,
            Self::Vmess(proxy) => &proxy.name,
            Self::WireGuard(proxy) => &proxy.name,
            Self::EasyTier(proxy) => &proxy.name,
            Self::ZeroTier(proxy) => &proxy.name,
            Self::Tailscale(proxy) => &proxy.name,
            Self::Rematch(proxy) => &proxy.name,
            Self::Mux(proxy) => proxy.inner.name(),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Local(proxy) => proxy.kind.label(),
            Self::AnyTls(_) => "AnyTLS",
            Self::Socks5(_) => "Socks5",
            Self::Http(_) => "Http",
            Self::Hysteria(_) => "Hysteria",
            Self::Hysteria2(_) => "Hysteria2",
            Self::Trojan(_) => "Trojan",
            Self::Tuic(_) => "Tuic",
            Self::Shadowsocks(_) => "Shadowsocks",
            Self::Ssr(_) => "ShadowsocksR",
            Self::GostRelay(_) => "GostRelay",
            Self::Masque(_) => "Masque",
            Self::OpenVpn(_) => "OpenVPN",
            Self::ShadowQuic(_) => "ShadowQuic",
            Self::Snell(_) => "Snell",
            Self::Ssh(_) => "Ssh",
            Self::Mieru(_) => "Mieru",
            Self::Sudoku(_) => "Sudoku",
            Self::Naive(_) => "Naive",
            Self::TrustTunnel(_) => "TrustTunnel",
            Self::Vless(_) => "Vless",
            Self::Vmess(_) => "Vmess",
            Self::WireGuard(_) => "WireGuard",
            Self::EasyTier(_) => "EasyTier",
            Self::ZeroTier(_) => "ZeroTier",
            Self::Tailscale(_) => "Tailscale",
            Self::Rematch(_) => "Rematch",
            Self::Mux(proxy) => proxy.inner.kind(),
        }
    }

    fn supports_udp(&self) -> bool {
        match self {
            Self::Local(_) => true,
            Self::AnyTls(proxy) => proxy.udp,
            Self::Socks5(proxy) => proxy.udp,
            Self::Http(_) => false,
            Self::Masque(proxy) => proxy.udp,
            Self::OpenVpn(_) => true,
            Self::ShadowQuic(_) => true,
            Self::Hysteria(_) | Self::Hysteria2(_) | Self::Tuic(_) => true,
            Self::Trojan(proxy) => proxy.udp,
            Self::Shadowsocks(proxy) => proxy.udp,
            Self::Ssr(proxy) => proxy.udp,
            Self::GostRelay(proxy) => proxy.udp,
            Self::Snell(proxy) => proxy.udp,
            Self::Ssh(_) => false,
            Self::Mieru(proxy) => proxy.udp,
            Self::Sudoku(_) => true,
            Self::Naive(proxy) => proxy.udp,
            Self::TrustTunnel(proxy) => proxy.udp,
            Self::Vless(proxy) => proxy.udp,
            Self::Vmess(proxy) => proxy.udp,
            Self::WireGuard(proxy) => proxy.udp,
            Self::EasyTier(proxy) => proxy.udp,
            Self::ZeroTier(proxy) => proxy.udp,
            Self::Tailscale(proxy) => proxy.udp,
            Self::Rematch(_) => true,
            Self::Mux(proxy) => !proxy.only_tcp || proxy.inner.supports_udp(),
        }
    }

    pub(crate) fn server(&self) -> Option<&Target> {
        Some(match self {
            Self::Local(_) => return None,
            Self::AnyTls(proxy) => &proxy.server,
            Self::Socks5(proxy) => &proxy.server,
            Self::Http(proxy) => &proxy.server,
            Self::Hysteria(proxy) => &proxy.server,
            Self::Hysteria2(proxy) => proxy.server(),
            Self::Trojan(proxy) => &proxy.server,
            Self::Tuic(proxy) => &proxy.server,
            Self::Shadowsocks(proxy) => &proxy.server,
            Self::Ssr(proxy) => &proxy.server,
            Self::GostRelay(proxy) => &proxy.server,
            Self::Masque(proxy) => &proxy.server,
            Self::OpenVpn(proxy) => &proxy.server,
            Self::ShadowQuic(proxy) => &proxy.server,
            Self::Snell(proxy) => &proxy.server,
            Self::Ssh(proxy) => &proxy.server,
            Self::Mieru(proxy) => &proxy.server,
            Self::Sudoku(proxy) => &proxy.server,
            Self::Naive(proxy) => &proxy.server,
            Self::TrustTunnel(proxy) => &proxy.server,
            Self::Vless(proxy) => &proxy.server,
            Self::Vmess(proxy) => &proxy.server,
            Self::WireGuard(proxy) => &proxy.server,
            Self::EasyTier(proxy) => &proxy.server,
            Self::ZeroTier(proxy) => &proxy.server,
            Self::Tailscale(proxy) => &proxy.server,
            Self::Rematch(_) => return None,
            Self::Mux(proxy) => return proxy.inner.server(),
        })
    }

    pub(crate) fn dialer_proxy(&self) -> &str {
        match self {
            Self::Http(proxy) => &proxy.dialer_proxy,
            Self::Socks5(proxy) => &proxy.dialer_proxy,
            Self::Shadowsocks(proxy) => &proxy.dialer_proxy,
            Self::Ssr(proxy) => &proxy.dialer_proxy,
            Self::GostRelay(proxy) => &proxy.dialer_proxy,
            Self::Masque(proxy) => &proxy.dialer_proxy,
            Self::OpenVpn(proxy) => &proxy.dialer_proxy,
            Self::ShadowQuic(proxy) => &proxy.dialer_proxy,
            Self::Trojan(proxy) => &proxy.dialer_proxy,
            Self::AnyTls(proxy) => &proxy.dialer_proxy,
            Self::Snell(proxy) => &proxy.dialer_proxy,
            Self::Ssh(proxy) => &proxy.dialer_proxy,
            Self::Mieru(proxy) => &proxy.dialer_proxy,
            Self::Sudoku(proxy) => &proxy.dialer_proxy,
            Self::Naive(proxy) => &proxy.dialer_proxy,
            Self::TrustTunnel(proxy) => &proxy.dialer_proxy,
            Self::Vmess(proxy) => &proxy.dialer_proxy,
            Self::WireGuard(proxy) => &proxy.dialer_proxy,
            Self::EasyTier(proxy) => &proxy.dialer_proxy,
            Self::ZeroTier(proxy) => &proxy.dialer_proxy,
            Self::Tailscale(proxy) => &proxy.dialer_proxy,
            Self::Vless(proxy) => &proxy.dialer_proxy,
            Self::Hysteria(proxy) => &proxy.dialer_proxy,
            Self::Hysteria2(proxy) => proxy.dialer_proxy(),
            Self::Tuic(proxy) => &proxy.dialer_proxy,
            Self::Mux(proxy) => proxy.inner.dialer_proxy(),
            _ => "",
        }
    }

    /// mihomo 在隧道拨通后才写请求头，并带上已缓冲的首段数据的出站，对应 Go 的 `NeedHandshake`。
    pub(crate) fn sends_request_with_data(&self) -> bool {
        match self {
            Self::Vless(_) | Self::Hysteria2(_) | Self::Mux(_) => true,
            Self::Vmess(proxy) => proxy.sends_early_data(),
            Self::Shadowsocks(proxy) => proxy.sends_request_with_data(),
            _ => false,
        }
    }

    pub(crate) fn wraps_dialer_stream(&self) -> bool {
        matches!(
            self,
            Self::Http(_) | Self::Socks5(_) | Self::Shadowsocks(_) | Self::Ssr(_)
        ) && !matches!(self,Self::Shadowsocks(proxy) if proxy.kcptun().is_some())
            && !self.dialer_proxy().is_empty()
    }

    pub(crate) fn dialing(&self) -> Option<&Dialing> {
        match self {
            Self::Local(node) => Some(&node.dialing),
            Self::Http(node) => Some(&node.dialing),
            Self::Socks5(node) => Some(&node.dialing),
            Self::Shadowsocks(node) => Some(&node.dialing),
            Self::Ssr(node) => Some(&node.dialing),
            Self::GostRelay(node) => Some(&node.dialing),
            Self::Masque(node) => Some(&node.dialing),
            Self::OpenVpn(node) => Some(&node.dialing),
            Self::ShadowQuic(node) => Some(&node.dialing),
            Self::Trojan(node) => Some(&node.dialing),
            Self::AnyTls(node) => Some(&node.dialing),
            Self::Vless(node) => Some(&node.dialing),
            Self::Vmess(node) => Some(&node.dialing),
            Self::Snell(node) => Some(&node.dialing),
            Self::Ssh(node) => Some(&node.dialing),
            Self::Mieru(node) => Some(&node.dialing),
            Self::Sudoku(node) => Some(&node.dialing),
            Self::Naive(node) => Some(&node.dialing),
            Self::TrustTunnel(node) => Some(&node.dialing),
            Self::Tuic(node) => Some(&node.dialing),
            Self::Hysteria2(node) => Some(node.dialing()),
            Self::Hysteria(node) => Some(node.dialing()),
            Self::WireGuard(node) => Some(&node.dialing),
            Self::EasyTier(node) => Some(&node.dialing),
            Self::ZeroTier(node) => Some(&node.dialing),
            Self::Tailscale(node) => Some(&node.dialing),
            Self::Mux(node) => node.inner.dialing(),
            _ => None,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Local(proxy) => &proxy.id,
            Self::AnyTls(proxy) => &proxy.id,
            Self::Socks5(proxy) => &proxy.id,
            Self::Http(proxy) => &proxy.id,
            Self::Hysteria(proxy) => &proxy.id,
            Self::Hysteria2(proxy) => &proxy.id,
            Self::Trojan(proxy) => &proxy.id,
            Self::Tuic(proxy) => &proxy.id,
            Self::Shadowsocks(proxy) => &proxy.id,
            Self::Ssr(proxy) => &proxy.id,
            Self::GostRelay(proxy) => &proxy.id,
            Self::Masque(proxy) => &proxy.id,
            Self::OpenVpn(proxy) => &proxy.id,
            Self::ShadowQuic(proxy) => &proxy.id,
            Self::Snell(proxy) => &proxy.id,
            Self::Ssh(proxy) => &proxy.id,
            Self::Mieru(proxy) => &proxy.id,
            Self::Sudoku(proxy) => &proxy.id,
            Self::Naive(proxy) => &proxy.id,
            Self::TrustTunnel(proxy) => &proxy.id,
            Self::Vless(proxy) => &proxy.id,
            Self::Vmess(proxy) => &proxy.id,
            Self::WireGuard(proxy) => &proxy.id,
            Self::EasyTier(proxy) => &proxy.id,
            Self::ZeroTier(proxy) => &proxy.id,
            Self::Tailscale(proxy) => &proxy.id,
            Self::Rematch(proxy) => &proxy.id,
            Self::Mux(proxy) => proxy.inner.id(),
        }
    }

    fn health(&self) -> &HealthHistory {
        match self {
            Self::Local(proxy) => &proxy.health,
            Self::AnyTls(proxy) => &proxy.health,
            Self::Socks5(proxy) => &proxy.health,
            Self::Http(proxy) => &proxy.health,
            Self::Hysteria(proxy) => &proxy.health,
            Self::Hysteria2(proxy) => &proxy.health,
            Self::Trojan(proxy) => &proxy.health,
            Self::Tuic(proxy) => &proxy.health,
            Self::Shadowsocks(proxy) => &proxy.health,
            Self::Ssr(proxy) => &proxy.health,
            Self::GostRelay(proxy) => &proxy.health,
            Self::Masque(proxy) => &proxy.health,
            Self::OpenVpn(proxy) => &proxy.health,
            Self::ShadowQuic(proxy) => &proxy.health,
            Self::Snell(proxy) => &proxy.health,
            Self::Ssh(proxy) => &proxy.health,
            Self::Mieru(proxy) => &proxy.health,
            Self::Sudoku(proxy) => &proxy.health,
            Self::Naive(proxy) => &proxy.health,
            Self::TrustTunnel(proxy) => &proxy.health,
            Self::Vless(proxy) => &proxy.health,
            Self::Vmess(proxy) => &proxy.health,
            Self::WireGuard(proxy) => &proxy.health,
            Self::EasyTier(proxy) => &proxy.health,
            Self::ZeroTier(proxy) => &proxy.health,
            Self::Tailscale(proxy) => &proxy.health,
            Self::Rematch(proxy) => &proxy.health,
            Self::Mux(proxy) => proxy.inner.health(),
        }
    }

    pub(crate) fn udp_adapter(&self) -> &Self {
        match self {
            Self::Mux(proxy) if proxy.only_tcp => &proxy.inner,
            _ => self,
        }
    }

    fn parse(raw: RawOutbound, directory: &Path) -> io::Result<Self> {
        let entry = match raw.adapter {
            RawAdapter::Direct(options) => {
                Self::Local(local::Local::new(options, LocalKind::Direct)?)
            }
            RawAdapter::Dns(options) => Self::Local(local::Local::new(options, LocalKind::Dns)?),
            RawAdapter::Reject(options) => {
                Self::Local(local::Local::new(options, LocalKind::Reject)?)
            }
            RawAdapter::AnyTls(options) => Self::AnyTls(AnyTls::new(options, directory)?),
            RawAdapter::Socks5(options) => Self::Socks5(Socks5::new(options, directory)?),
            RawAdapter::Http(options) => Self::Http(Http::new(options, directory)?),
            RawAdapter::Hysteria(options) => {
                Self::Hysteria(Box::new(Hysteria::new(options, directory)?))
            }
            RawAdapter::Hysteria2(options) => {
                Self::Hysteria2(Box::new(Hysteria2::new(options, directory)?))
            }
            RawAdapter::Trojan(options) => Self::Trojan(Trojan::new(options, directory)?),
            RawAdapter::Tuic(options) => Self::Tuic(Tuic::new(options, directory)?),
            RawAdapter::GostRelay(options) => {
                Self::GostRelay(Box::new(GostRelay::new(options, directory)?))
            }
            RawAdapter::Masque(options) => Self::Masque(Box::new(Masque::new(options)?)),
            RawAdapter::OpenVpn(options) => Self::OpenVpn(Box::new(OpenVpn::new(*options)?)),
            RawAdapter::ShadowQuic(options) => {
                Self::ShadowQuic(Box::new(ShadowQuic::new(options)?))
            }
            RawAdapter::Ssr(options) => Self::Ssr(Box::new(Ssr::new(options)?)),
            RawAdapter::Shadowsocks(options) => {
                Self::Shadowsocks(Shadowsocks::new(options, directory)?)
            }
            RawAdapter::Snell(options) => Self::Snell(Snell::new(options, directory)?),
            RawAdapter::Ssh(options) => Self::Ssh(Ssh::new(options, directory)?),
            RawAdapter::Mieru(options) => Self::Mieru(Box::new(Mieru::new(options)?)),
            RawAdapter::Sudoku(options) => Self::Sudoku(Arc::new(Sudoku::new(options)?)),
            RawAdapter::Naive(options) => Self::Naive(Box::new(Naive::new(options)?)),
            RawAdapter::TrustTunnel(options) => {
                Self::TrustTunnel(TrustTunnel::new(options, directory)?)
            }
            RawAdapter::Vless(options) => Self::Vless(Vless::new(options, directory)?),
            RawAdapter::Vmess(options) => Self::Vmess(Box::new(Vmess::new(*options, directory)?)),
            RawAdapter::WireGuard(options) => Self::WireGuard(Box::new(WireGuard::new(options)?)),
            RawAdapter::EasyTier(options) => {
                Self::EasyTier(Box::new(EasyTier::new(*options, directory)?))
            }
            RawAdapter::ZeroTier(options) => {
                Self::ZeroTier(Box::new(ZeroTier::new(*options, directory)?))
            }
            RawAdapter::Tailscale(options) => {
                Self::Tailscale(Box::new(Tailscale::new(*options, directory)?))
            }
            RawAdapter::Rematch(options) => {
                if options.name.is_empty()
                    || (options.target_rematch_name.is_none() && options.target_sub_rule.is_none())
                {
                    return Err(invalid("rematch requires a name and a target"));
                }
                Self::Rematch(Rematch {
                    name: options.name,
                    id: make_id(),
                    health: HealthHistory::default(),
                    target_rematch_name: options.target_rematch_name,
                    target_sub_rule: options.target_sub_rule,
                })
            }
        };
        if let Some(options) = raw.smux.as_object() {
            mux::Mux::wrap(entry, options)
        } else {
            Ok(entry)
        }
    }
}

pub(crate) fn encode_socks_address(target: &Target, header: &mut Vec<u8>) -> io::Result<()> {
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            header.push(4);
            header.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let host = target.host.as_bytes();
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0)
                .ok_or_else(|| invalid("invalid SOCKS address host length"))?;
            header.extend_from_slice(&[3, length]);
            header.extend_from_slice(host);
        }
    }
    header.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

pub(crate) struct Outbounds {
    entries: Vec<Arc<Entry>>,
    indices: HashMap<String, usize>,
    groups: Vec<Group>,
    group_indices: HashMap<String, usize>,
    selected: RwLock<HashMap<String, String>>,
    /// Orders writes of the selection file, so that a slow disk does not hold `selected`.
    saving: Mutex<()>,
    builtin_health: [HealthHistory; 6],
    // DIRECT 与 COMPATIBLE 各自独立检测回环，与命名直连节点互不共享。
    builtin_loopback: [Option<Arc<loopback::Detector>>; 2],
    selection_file: Option<PathBuf>,
    pub providers: HashMap<String, ProxyProvider>,
}

#[derive(Clone)]
pub(crate) enum Policy {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
    Proxy(Arc<Entry>),
}

impl Policy {
    fn local_node(&self) -> Option<&local::Local> {
        let Self::Proxy(entry) = self else {
            return None;
        };
        match entry.as_ref() {
            Entry::Local(node) => Some(node),
            _ => None,
        }
    }

    pub(crate) fn direct_node(&self) -> Option<&local::Local> {
        self.local_node()
            .filter(|node| node.kind == LocalKind::Direct)
    }

    pub(crate) fn is_dns(&self) -> bool {
        self.local_node()
            .is_some_and(|node| node.kind == LocalKind::Dns)
    }

    pub(crate) fn is_reject(&self) -> bool {
        matches!(self, Self::Reject | Self::RejectDrop)
            || self
                .local_node()
                .is_some_and(|node| node.kind == LocalKind::Reject)
    }

    pub(crate) fn is_direct(&self) -> bool {
        matches!(self, Self::Direct | Self::Compatible) || self.direct_node().is_some()
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::RejectDrop => "REJECT-DROP",
            Self::Compatible => "COMPATIBLE",
            Self::Pass => "PASS",
            Self::PassRule => "PASS-RULE",
            Self::Proxy(proxy) => proxy.name(),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Reject => "Reject",
            Self::RejectDrop => "RejectDrop",
            Self::Compatible => "Compatible",
            Self::Pass => "Pass",
            Self::PassRule => "PassRule",
            Self::Proxy(proxy) => proxy.kind(),
        }
    }

    pub fn supports_udp(&self) -> bool {
        match self {
            Self::Proxy(proxy) => proxy.supports_udp(),
            _ => true,
        }
    }
}

pub(crate) struct Selection {
    pub policy: Policy,
    pub groups: Vec<String>,
    pub provider: String,
    pub udp: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SelectionContext<'a> {
    pub host: &'a str,
    pub destination: Option<IpAddr>,
    pub source: Option<IpAddr>,
    pub user: &'a str,
    pub network: Option<Network>,
}

impl Selection {
    pub fn direct() -> Self {
        Self {
            policy: Policy::Direct,
            groups: Vec::new(),
            provider: String::new(),
            udp: true,
        }
    }
}

pub(crate) enum SelectError {
    UnknownProxy,
    NotSelector,
    UnknownMember,
}

// 首次调用可能花几十毫秒初始化 AWS-LC 的进程级随机源。随节点装载在阻塞池里
// 提前触发一次，监听不等它结束。实际连接仍走原有 API 并独立处理错误。
fn prepare_random_source(entries: &[Arc<Entry>]) {
    static START: std::sync::Once = std::sync::Once::new();
    if START.is_completed()
        || !entries
            .iter()
            .any(|entry| entry.should_prepare_random_source())
    {
        return;
    }
    START.call_once(|| {
        tokio::task::spawn_blocking(|| {
            let _ = aws_lc_rs::rand::fill(&mut [0; 1]);
        });
    });
}

impl Outbounds {
    pub(crate) fn prepare_random_source(&self) {
        prepare_random_source(&self.entries);
    }

    pub fn parse(
        options: Vec<RawOutbound>,
        groups: Vec<GroupOptions>,
        providers: HashMap<String, RawProvider>,
        directory: &Path,
        store_selected: bool,
        etag_support: bool,
    ) -> io::Result<Self> {
        let mut outbounds = Self {
            entries: Vec::with_capacity(options.len()),
            indices: HashMap::with_capacity(options.len()),
            groups: Vec::with_capacity(groups.len() + 1),
            group_indices: HashMap::with_capacity(groups.len() + 1),
            selected: RwLock::default(),
            saving: Mutex::default(),
            builtin_health: Default::default(),
            builtin_loopback: [loopback::Detector::new(), loopback::Detector::new()],
            selection_file: store_selected.then(|| directory.join("oxidepath-selected.json")),
            providers: providers
                .into_iter()
                .map(|(name, raw)| {
                    let provider =
                        ProxyProvider::parse(name.clone(), raw, directory, etag_support)?;
                    Ok((name, provider))
                })
                .collect::<io::Result<_>>()?,
        };
        for (index, options) in options.into_iter().enumerate() {
            // mihomo prefixes each node's construction error with its position.
            let proxy = Entry::parse(options, directory)
                .map_err(|error| io::Error::new(error.kind(), format!("proxy {index}: {error}")))?;
            let name = proxy.name();
            if RESERVED.contains(&name)
                || name == "GLOBAL"
                || outbounds
                    .indices
                    .insert(name.to_owned(), outbounds.entries.len())
                    .is_some()
            {
                return Err(invalid(format!("proxy {name} is the duplicate name")));
            }
            outbounds.entries.push(Arc::new(proxy));
        }
        outbounds.parse_groups(groups)?;
        outbounds.validate_dialer_proxies()?;
        Ok(outbounds)
    }

    fn validate_dialer_proxies(&self) -> io::Result<()> {
        let mut checked = HashSet::new();
        let mut path = HashSet::new();
        for entry in &self.entries {
            let mut current = entry.as_ref();
            while !current.dialer_proxy().is_empty() && !checked.contains(current.name()) {
                if !path.insert(current.name()) {
                    return Err(invalid(format!(
                        "proxy [{}] has circular dialer-proxy dependency",
                        entry.name()
                    )));
                }
                let name = current.dialer_proxy();
                if !self.contains(name) {
                    return Err(invalid(format!(
                        "proxy [{}] dialer-proxy [{name}] not found",
                        current.name()
                    )));
                }
                let Some(&index) = self.indices.get(name) else {
                    break;
                };
                current = self.entries[index].as_ref();
            }
            checked.extend(path.drain());
        }
        Ok(())
    }

    fn parse_groups(&mut self, options: Vec<GroupOptions>) -> io::Result<()> {
        let mut proxy_names = self
            .entries
            .iter()
            .map(|entry| entry.name())
            .collect::<Vec<_>>();
        proxy_names.sort_unstable();
        let kinds = options.iter().map(GroupOptions::kind).collect::<Vec<_>>();
        for (index, group) in options.iter().enumerate() {
            group.validate()?;
            if RESERVED.contains(&group.name.as_str())
                || self.indices.contains_key(&group.name)
                || self
                    .group_indices
                    .insert(group.name.clone(), index)
                    .is_some()
            {
                return Err(invalid(format!(
                    "duplicate proxy group name {:?}",
                    group.name
                )));
            }
        }
        for (index, mut group) in options.into_iter().enumerate() {
            // mihomo 按拓扑排序后的位置编号，相互独立的代理组顺序不固定，这里沿用配置中的位置。
            let label = format!("proxy group[{index}]: {}", group.name);
            let context = |message: String| invalid(format!("{label}: {message}"));
            let filters =
                provider::Filters::new(&group.filter, &group.exclude_filter, &group.exclude_type)?;
            if group.include_all || group.include_all_providers {
                group.use_providers = self.providers.keys().cloned().collect();
                group.use_providers.sort();
            }
            for name in &group.use_providers {
                if !self.providers.contains_key(name) {
                    return Err(context(format!("'{name}' not found")));
                }
            }
            if group.url.is_empty() {
                if let Some(url) = group.use_providers.iter().find_map(|name| {
                    let url = self.providers[name].test_url();
                    (!url.is_empty()).then_some(url)
                }) {
                    group.url = url.to_owned();
                } else if group.kind() != GroupType::Select {
                    group.url = DEFAULT_TEST_URL.to_owned();
                }
            } else {
                for name in &group.use_providers {
                    self.providers
                        .get_mut(name)
                        .unwrap()
                        .register_health_check(&group)?;
                }
            }
            if group.empty_fallback.is_empty() {
                group.empty_fallback = "COMPATIBLE".into();
            }
            if self.leaf(&group.empty_fallback).is_none() {
                return Err(invalid(format!(
                    "group {:?} has unavailable fallback {:?}",
                    group.name, group.empty_fallback
                )));
            }
            if group.include_all_proxies || group.include_all {
                group.proxies.extend(
                    proxy_names
                        .iter()
                        .copied()
                        .filter(|name| filters.includes(name))
                        .map(str::to_owned),
                );
                if group.proxies.is_empty() && group.use_providers.is_empty() {
                    group.proxies.push(group.empty_fallback.clone());
                }
            }
            if group.proxies.is_empty() && group.use_providers.is_empty() {
                return Err(context("`use` or `proxies` missing".to_owned()));
            }
            if !group.proxies.is_empty() && self.providers.contains_key(&group.name) {
                return Err(invalid(format!(
                    "duplicate proxy provider {:?}",
                    group.name
                )));
            }
            let mut members = Vec::new();
            for member in &group.proxies {
                let kind = match self.leaf(member) {
                    Some(leaf) => leaf.kind(),
                    None => {
                        let index = self
                            .group_indices
                            .get(member)
                            .ok_or_else(|| context(format!("'{member}' not found")))?;
                        kinds[*index].label()
                    }
                };
                if filters.allowed(member, kind) {
                    members.push(member.clone());
                }
            }
            if members.is_empty() && group.use_providers.is_empty() {
                members.push(group.empty_fallback.clone());
            }
            self.groups.push(Group::new(group, members, filters, false));
        }
        self.validate_group_graph()?;
        if !self.group_indices.contains_key("GLOBAL") {
            let global = Group::global(self.default_members().map(str::to_owned).collect());
            self.group_indices
                .insert("GLOBAL".into(), self.groups.len());
            self.groups.push(global);
        }
        Ok(())
    }

    fn validate_group_graph(&self) -> io::Result<()> {
        let mut dependencies = vec![0; self.groups.len()];
        let mut dependents = vec![Vec::new(); self.groups.len()];
        for (index, group) in self.groups.iter().enumerate() {
            for member in &group.options.proxies {
                if let Some(&dependency) = self.group_indices.get(member) {
                    dependencies[index] += 1;
                    dependents[dependency].push(index);
                }
            }
        }
        let mut ready = dependencies
            .iter()
            .enumerate()
            .filter_map(|(index, &count)| (count == 0).then_some(index))
            .collect::<Vec<_>>();
        while let Some(index) = ready.pop() {
            for &dependent in &dependents[index] {
                dependencies[dependent] -= 1;
                if dependencies[dependent] == 0 {
                    ready.push(dependent);
                }
            }
        }
        if let Some(index) = dependencies.iter().position(|&count| count != 0) {
            return Err(invalid(format!(
                "proxy group cycle involving {:?}",
                self.groups[index].options.name
            )));
        }
        Ok(())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.group_indices.contains_key(name) || self.leaf(name).is_some()
    }

    pub fn leaf(&self, name: &str) -> Option<Policy> {
        Some(match name {
            "DIRECT" => Policy::Direct,
            "REJECT" => Policy::Reject,
            "REJECT-DROP" => Policy::RejectDrop,
            "COMPATIBLE" => Policy::Compatible,
            "PASS" => Policy::Pass,
            "PASS-RULE" => Policy::PassRule,
            _ => Policy::Proxy(Arc::clone(&self.entries[*self.indices.get(name)?])),
        })
    }

    pub fn group(&self, name: &str) -> Option<&Group> {
        self.group_indices
            .get(name)
            .map(|index| &self.groups[*index])
    }

    pub fn provider(&self, name: &str) -> Option<&ProxyProvider> {
        self.providers.get(name)
    }

    pub fn member_status(&self, group: &Group, member: &Member<'_>) -> (bool, u16) {
        let url = group.test_url();
        match member {
            Member::Named(name) => match self.group(name) {
                Some(group) => group.health.status(url),
                None => self
                    .policy_health(&self.leaf(name).expect("validated group member"))
                    .status(url),
            },
            Member::Provider { entry, .. } => entry.health().status(url),
        }
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn default_members(&self) -> impl Iterator<Item = &str> {
        ["DIRECT", "REJECT"]
            .into_iter()
            .chain(self.entries.iter().map(|entry| entry.name()))
            .chain(
                self.groups
                    .iter()
                    .filter(|group| !group.implicit)
                    .map(|group| group.options.name.as_str()),
            )
    }

    pub fn provider_group(&self, name: &str) -> Option<&Group> {
        self.group(name)
            .filter(|group| !group.implicit && !group.options.proxies.is_empty())
    }

    pub fn has_provider(&self, name: &str) -> bool {
        name == "default"
            || self.providers.contains_key(name)
            || self.provider_group(name).is_some()
    }

    pub fn provider_member(&self, name: &str, member: &str) -> Option<Member<'_>> {
        if let Some(provider) = self.providers.get(name) {
            return provider.member(member);
        }
        let found = if name == "default" {
            self.default_members()
                .find(|candidate| *candidate == member)
        } else {
            self.provider_group(name)?
                .options
                .proxies
                .iter()
                .map(String::as_str)
                .find(|candidate| *candidate == member)
        };
        found.map(Member::Named)
    }

    pub fn group_members<'a>(&self, group: &'a Group) -> Vec<Member<'a>> {
        let mut members = group
            .members
            .iter()
            .map(|name| Member::Named(name))
            .collect::<Vec<_>>();
        for provider_name in &group.options.use_providers {
            let entries = self.providers[provider_name].entries();
            for entry in group
                .filters
                .sort_members(&entries, |entry| entry.name(), false)
            {
                if group.filters.allowed(entry.name(), entry.kind()) {
                    members.push(Member::Provider {
                        entry,
                        provider: provider_name,
                    });
                }
            }
        }
        if group.filters.reorder_across_providers()
            && group.options.use_providers.len() + usize::from(!group.options.proxies.is_empty())
                > 1
        {
            members = group.filters.sort_members(&members, Member::name, true);
        }
        if members.is_empty() {
            members.push(Member::Named(&group.options.empty_fallback));
        }
        members
    }

    pub fn group_status<'a>(&self, group: &'a Group) -> (Vec<Member<'a>>, String, bool, String) {
        let members = self.group_members(group);
        if group.options.kind() == GroupType::LoadBalance {
            return (
                members,
                String::new(),
                !group.options.disable_udp,
                String::new(),
            );
        }
        let mut expired_fixed = Vec::new();
        let (now, udp, mut fixed) = {
            let selected = self.selected.read().unwrap();
            let context = SelectionContext::default();
            let member = self.selected_member(
                &members,
                group,
                &selected,
                context,
                false,
                &mut expired_fixed,
            );
            let now = member.name().to_owned();
            let udp = !group.options.disable_udp
                && match member {
                    Member::Named(name) => {
                        self.resolve_selected(name, &selected, context, false, &mut expired_fixed)
                            .udp
                    }
                    Member::Provider { entry, .. } => entry.supports_udp(),
                };
            let fixed = selected
                .get(&group.options.name)
                .cloned()
                .unwrap_or_default();
            (now, udp, fixed)
        };
        if !expired_fixed.is_empty() {
            if expired_fixed
                .iter()
                .any(|(group_name, _)| group_name == &group.options.name)
            {
                fixed.clear();
            }
            self.clear_expired_fixed(expired_fixed);
        }
        (members, now, udp, fixed)
    }

    pub fn resolve(&self, name: &str, context: SelectionContext<'_>) -> Selection {
        if let Some(policy) = self.leaf(name) {
            return Selection {
                udp: policy.supports_udp(),
                policy,
                groups: Vec::new(),
                provider: String::new(),
            };
        }
        let mut expired_fixed = Vec::new();
        let selection = {
            let selected = self.selected.read().unwrap();
            self.resolve_selected(name, &selected, context, true, &mut expired_fixed)
        };
        if !expired_fixed.is_empty() {
            self.clear_expired_fixed(expired_fixed);
        }
        selection
    }

    fn clear_expired_fixed(&self, expired: Vec<(String, String)>) {
        let mut current = self.selected.write().unwrap();
        for (group_name, dead_member) in expired {
            if current.get(&group_name).map(String::as_str) == Some(dead_member.as_str()) {
                current.remove(&group_name);
            }
        }
    }

    pub fn policy_health<'a>(&'a self, policy: &'a Policy) -> &'a HealthHistory {
        match policy {
            Policy::Direct => &self.builtin_health[0],
            Policy::Reject => &self.builtin_health[1],
            Policy::Compatible => &self.builtin_health[2],
            Policy::Pass => &self.builtin_health[3],
            Policy::PassRule => &self.builtin_health[4],
            Policy::RejectDrop => &self.builtin_health[5],
            Policy::Proxy(entry) => entry.health(),
        }
    }

    /// 返回直连策略自己的回环检测器，其他策略不检测。
    pub(crate) fn policy_loopback<'a>(
        &'a self,
        policy: &'a Policy,
    ) -> Option<&'a Arc<loopback::Detector>> {
        match policy {
            Policy::Direct => self.builtin_loopback[0].as_ref(),
            Policy::Compatible => self.builtin_loopback[1].as_ref(),
            _ => policy.direct_node()?.loopback.as_ref(),
        }
    }

    fn resolve_selected(
        &self,
        name: &str,
        selected: &HashMap<String, String>,
        context: SelectionContext<'_>,
        touch: bool,
        expired_fixed: &mut Vec<(String, String)>,
    ) -> Selection {
        let mut name = name;
        let mut groups = Vec::new();
        let mut udp = true;
        let mut check_member_udp = true;
        let mut provider = String::new();
        let mut resolved = None;
        while let Some(group) = self.group(name) {
            groups.push(group.options.name.clone());
            if check_member_udp {
                udp &= !group.options.disable_udp;
                check_member_udp = group.options.kind() != GroupType::LoadBalance;
            }
            let touch_group = touch && (context.network != Some(Network::Udp) || udp);
            if touch_group {
                group.touch();
                for name in &group.options.use_providers {
                    self.providers[name].touch();
                }
            }
            let members = self.group_members(group);
            match self.selected_member(
                &members,
                group,
                selected,
                context,
                touch_group,
                expired_fixed,
            ) {
                Member::Named(member_name) => name = member_name,
                Member::Provider {
                    entry,
                    provider: provider_name,
                } => {
                    resolved = Some(Policy::Proxy(Arc::clone(entry)));
                    provider.push_str(provider_name);
                    break;
                }
            }
        }
        let policy = resolved.unwrap_or_else(|| self.leaf(name).expect("validated outbound name"));
        udp &= !check_member_udp || policy.supports_udp();
        Selection {
            policy,
            groups,
            provider,
            udp,
        }
    }

    fn selected_member<'a, 'b>(
        &self,
        members: &'a [Member<'b>],
        group: &Group,
        selected: &HashMap<String, String>,
        context: SelectionContext<'_>,
        touch: bool,
        expired_fixed: &mut Vec<(String, String)>,
    ) -> &'a Member<'b> {
        let desired = selected.get(&group.options.name);
        let status = |member: &Member<'_>| self.member_status(group, member);
        match group.options.kind() {
            GroupType::Select => {
                let desired = desired.unwrap_or(&group.options.default_selected);
                members
                    .iter()
                    .find(|member| member.name() == desired)
                    .unwrap_or(&members[0])
            }
            GroupType::Fallback => {
                let mut fixed = desired.map(String::as_str).filter(|name| !name.is_empty());
                for member in members {
                    match fixed {
                        None => {
                            if status(member).0 {
                                return member;
                            }
                        }
                        Some(target) => {
                            if member.name() == target {
                                if status(member).0 {
                                    return member;
                                }
                                expired_fixed.push((group.options.name.clone(), target.to_owned()));
                                fixed = None;
                            }
                        }
                    }
                }
                &members[0]
            }
            GroupType::UrlTest => {
                group.fastest(members, desired.map_or("", String::as_str), status)
            }
            GroupType::LoadBalance => {
                group
                    .load_balance
                    .as_ref()
                    .unwrap()
                    .select(members, context, touch, |member| status(member).0)
            }
        }
    }

    pub fn restore_selection(&self) -> io::Result<()> {
        let Some(path) = &self.selection_file else {
            return Ok(());
        };
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        *self.selected.write().unwrap() = serde_json::from_reader(io::BufReader::new(file))?;
        Ok(())
    }

    pub fn select(&self, name: &str, member: &str, warn: bool) -> Result<(), SelectError> {
        let group = self.group(name).ok_or_else(|| {
            if self.contains(name) {
                SelectError::NotSelector
            } else {
                SelectError::UnknownProxy
            }
        })?;
        if group.options.kind() == GroupType::LoadBalance {
            return Err(SelectError::NotSelector);
        }
        if !self
            .group_members(group)
            .iter()
            .any(|candidate| candidate.name() == member)
        {
            return Err(SelectError::UnknownMember);
        }
        let _saving = self.saving.lock().unwrap();
        let current = {
            let mut current = self.selected.write().unwrap();
            current.insert(name.to_owned(), member.to_owned());
            if group.options.kind() == GroupType::UrlTest {
                group.reset_fastest();
            }
            current.clone()
        };
        self.persist_selection(&current, warn);
        Ok(())
    }

    pub fn clear_selection(&self, group: &Group, warn: bool) {
        let _saving = self.saving.lock().unwrap();
        let current = {
            let mut current = self.selected.write().unwrap();
            let removed = current.remove(&group.options.name).is_some();
            if group.options.kind() == GroupType::UrlTest {
                group.reset_fastest();
            }
            removed.then(|| current.clone())
        };
        if let Some(current) = current {
            self.persist_selection(&current, warn);
        }
    }

    fn persist_selection(&self, current: &HashMap<String, String>, warn: bool) {
        if let Some(path) = &self.selection_file
            && let Err(error) = save_selection(path, current)
            && warn
        {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!(
                    "[CacheFile] write cache to {} failed: {error}",
                    path.display()
                ),
            );
        }
    }
}

#[derive(Clone)]
pub(crate) enum Member<'a> {
    Named(&'a str),
    Provider {
        entry: Arc<Entry>,
        provider: &'a str,
    },
}

impl Member<'_> {
    pub fn name(&self) -> &str {
        match self {
            Self::Named(name) => name,
            Self::Provider { entry, .. } => entry.name(),
        }
    }
}

fn save_selection(path: &Path, selected: &HashMap<String, String>) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::files::create_dir_all(directory)?;
    let mut file = crate::files::temporary_for(path, crate::files::FILE_MODE)?;
    serde_json::to_writer(file.as_file_mut(), selected)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn should_prepare_random_source(mut node: Value) -> bool {
        node["name"] = json!("local");
        node["server"] = json!("127.0.0.1");
        node["port"] = json!(3001);
        let raw = serde_json::from_value(node).unwrap();
        Entry::parse(raw, Path::new("."))
            .unwrap()
            .should_prepare_random_source()
    }

    #[test]
    fn optional_tls_triggers_preparation_only_when_enabled() {
        for kind in ["vless", "http", "socks5"] {
            for enabled in [false, true] {
                let node = json!({
                    "type": kind, "tls": enabled, "skip-cert-verify": true,
                    "uuid": "b65aaaf3-85e0-46c4-a14b-d90fb44ac508"
                });
                assert_eq!(should_prepare_random_source(node), enabled, "{kind}");
            }
        }
    }

    #[test]
    fn tls_plugin_is_considered_separately_from_the_cipher() {
        assert!(should_prepare_random_source(json!({
            "type": "ss", "cipher": "2022-blake3-aes-128-gcm",
            "password": "AAECAwQFBgcICQoLDA0ODw==",
            "plugin": "v2ray-plugin",
            "plugin-opts": {"mode":"websocket", "host":"example.test", "tls":true, "skip-cert-verify":true}
        })));
    }

    #[test]
    fn plain_2022_and_unencrypted_transports_do_not_need_preparation() {
        for (method, password, expected) in [
            ("aes-128-gcm", "test", true),
            ("aes-128-ctr", "test", true),
            ("none", "", false),
            ("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw==", false),
        ] {
            for mux in [false, true] {
                let node = json!({
                    "type": "ss", "cipher": method, "password": password, "smux": {"enabled": mux}
                });
                assert_eq!(
                    should_prepare_random_source(node),
                    expected,
                    "{method}, mux={mux}"
                );
            }
        }
    }
}
