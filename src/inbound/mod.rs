use std::{
    borrow::Cow,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use futures_util::future::BoxFuture;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::server::TlsStream;

use crate::{
    outbound::{Entry, Policy},
    runtime::Snapshot,
    tunnel::{
        Early, Network, RouteSource, Target, TcpTunnel, buffer, dial, expect_prefix, rejected,
        replay::Replay,
        reported, route_target,
        statistics::{DialReport, Manager, Metadata, Metered},
        tcp_relay,
    },
};

pub(crate) mod access;
mod anytls;
mod http;
mod hysteria2;
mod hysteria2_realm;
mod jls;
pub(crate) mod legacy;
pub(crate) mod mieru;
mod mux;
mod naive;
pub(crate) mod named;
pub(crate) mod quic;
mod reality;
mod restls;
mod shadowquic;
pub(crate) mod shadowsocks;
mod shadowtls;
mod snell;
pub(crate) mod socks5_udp;
mod sudoku;
pub(crate) mod tcp;
pub(crate) mod tcp_options;
pub(crate) mod tls;
mod tls_tickets;
pub(crate) mod transparent;
mod trojan;
mod trusttunnel;
mod tuic;
pub(crate) mod tun;
pub(crate) mod tunnel;
mod uot;
mod v2ray_mux;
mod vless;
mod vless_udp;
pub(crate) mod vmess;
mod websocket;

use self::{
    access::{Access, Credentials},
    named::NamedListener,
    tunnel::Tunnel,
};

/// HTTP 类入站的连接在两个请求之间最多空闲多久。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 只限制向外拨号。与 mihomo 一样，客户端发送握手和请求的时间不设期限，否则探测者能从断开的
/// 时刻认出代理；失联的对端由 TCP keep-alive 清理。
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    HttpConnect,
    Socks5,
    Mixed,
    Shadowsocks,
    Trojan,
    Vless,
    Vmess,
    AnyTls,
    Snell,
    Hysteria2,
    Hysteria2Realm,
    Tuic,
    ShadowQuic,
    TrustTunnel,
    Naive,
    Sudoku,
    Mieru,
    Redir,
    Tproxy,
    Tun,
}

impl Protocol {
    pub fn supports_udp(self) -> bool {
        matches!(
            self,
            Self::Socks5 | Self::Mixed | Self::Shadowsocks | Self::Tproxy
        )
    }

    pub(crate) fn is_quic(self) -> bool {
        matches!(self, Self::Hysteria2 | Self::Tuic | Self::ShadowQuic)
    }

    /// TrustTunnel and Naive can serve HTTP/2 and HTTP/3 on the same port.
    pub(crate) fn uses_quic_udp(self) -> bool {
        self.is_quic() || matches!(self, Self::TrustTunnel | Self::Naive)
    }

    /// The type name and suffix mihomo logs when a named listener starts,
    /// as in `Snell[name] inbound listening at: …`.
    pub(crate) fn listener_label(self) -> (&'static str, &'static str) {
        match self {
            Self::HttpConnect => ("HTTP", "proxy"),
            Self::Socks5 => ("SOCKS", "proxy"),
            Self::Mixed => ("Mixed(http+socks)", "proxy"),
            Self::Shadowsocks => ("ShadowSocks", "proxy"),
            Self::Trojan => ("Trojan", "proxy"),
            Self::Vless => ("Vless", "proxy"),
            Self::Vmess => ("Vmess", "proxy"),
            Self::AnyTls => ("AnyTLS", "proxy"),
            Self::Snell => ("Snell", "inbound"),
            Self::Hysteria2 => ("Hysteria2", "proxy"),
            Self::Hysteria2Realm => ("Hysteria2_Realm", "proxy"),
            Self::Tuic => ("Tuic", "proxy"),
            Self::ShadowQuic => ("ShadowQuic", "proxy"),
            Self::TrustTunnel => ("TrustTunnel", "proxy"),
            Self::Naive => ("Naive", "proxy"),
            Self::Sudoku => ("Sudoku", "inbound"),
            Self::Mieru => ("Mieru", "proxy"),
            Self::Redir => ("Redir", "proxy"),
            Self::Tproxy => ("TProxy", "proxy"),
            Self::Tun => ("Tun", "proxy"),
        }
    }

    pub fn inbound_name(self) -> &'static str {
        match self {
            Self::HttpConnect => "DEFAULT-HTTP",
            Self::Socks5 => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
            Self::Shadowsocks => "DEFAULT-SHADOWSOCKS",
            Self::Trojan => "DEFAULT-TROJAN",
            Self::Vless => "DEFAULT-VLESS",
            Self::Vmess => "DEFAULT-VMESS",
            Self::AnyTls => "DEFAULT-ANYTLS",
            Self::Snell => "DEFAULT-SNELL",
            Self::Hysteria2 => "DEFAULT-HYSTERIA2",
            Self::Hysteria2Realm => "DEFAULT-HYSTERIA2-REALM",
            Self::Tuic => "DEFAULT-TUIC",
            Self::ShadowQuic => "DEFAULT-SHADOWQUIC",
            Self::TrustTunnel => "DEFAULT-TRUSTTUNNEL",
            Self::Naive => "DEFAULT-NAIVE",
            Self::Sudoku => "DEFAULT-SUDOKU",
            Self::Mieru => "DEFAULT-MIERU",
            Self::Redir => "DEFAULT-REDIR",
            Self::Tproxy => "DEFAULT-TPROXY",
            Self::Tun => "DEFAULT-TUN",
        }
    }

    fn route_name(self, network: Network) -> &'static str {
        match network {
            Network::Tcp => self.inbound_name(),
            Network::Udp if self == Self::Shadowsocks => self.inbound_name(),
            Network::Udp if self == Self::Tproxy => self.inbound_name(),
            Network::Udp if self == Self::Tun => self.inbound_name(),
            Network::Udp => Self::Socks5.inbound_name(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Binding {
    pub address: SocketAddr,
    pub protocol: Protocol,
    /// Cleared for listeners that serve only over UDP, such as TrustTunnel with `network: [udp]`.
    pub tcp: bool,
    pub udp: bool,
    pub name: Option<Arc<str>>,
    revision: Option<u64>,
}

impl Binding {
    pub fn default_listener(address: SocketAddr, protocol: Protocol) -> Self {
        Self {
            address,
            protocol,
            tcp: true,
            udp: protocol.supports_udp() || protocol == Protocol::Redir,
            name: None,
            revision: None,
        }
    }

    pub(crate) fn udp_protocol(&self) -> Protocol {
        // The default redir port pairs a REDIRECT TCP listener with TPROXY UDP.
        if self.name.is_none() && self.protocol == Protocol::Redir {
            Protocol::Tproxy
        } else {
            self.protocol
        }
    }

    fn listener(&self, snapshot: &Snapshot) -> Option<Listener> {
        match self.name.as_deref() {
            Some(name) => snapshot
                .config
                .named_listeners
                .get(name)
                .cloned()
                .or_else(|| snapshot.config.legacy.read().unwrap().listener(name))
                .map(Listener::Named),
            None => Some(Listener::Default(self.protocol)),
        }
    }
}

#[derive(Clone)]
enum Listener {
    Default(Protocol),
    Inner(Arc<str>),
    Named(Arc<NamedListener>),
    Tunnel(Arc<Tunnel>),
}

impl Listener {
    fn metadata_name(&self, network: Network) -> Cow<'static, str> {
        match self {
            Self::Inner(_) => Cow::Borrowed(""),
            Self::Default(protocol) => Cow::Borrowed(protocol.route_name(network)),
            Self::Named(listener) => Cow::Owned(listener.name.to_string()),
            Self::Tunnel(tunnel) => Cow::Owned(tunnel.name.to_string()),
        }
    }

    fn users(&self) -> Option<&Credentials> {
        match self {
            Self::Default(_) | Self::Inner(_) | Self::Tunnel(_) => None,
            Self::Named(listener) => listener.users.as_ref(),
        }
    }

    fn allows(&self, access: &Access, source: IpAddr) -> bool {
        matches!(self, Self::Named(listener) if listener.server.is_some())
            || self.users().is_some()
            || access.defaults.read().unwrap().lan.allows(source)
    }

    fn credentials<'a>(&'a self, access: &'a Access, source: IpAddr) -> Option<&'a Credentials> {
        match self.users() {
            Some(users) => users.required(),
            None => access.credentials(source),
        }
    }
}

#[derive(Clone)]
struct Peer {
    /// The client connected directly to this TCP listener. Virtual streams, TUN and
    /// redirected connections cannot identify the peer by the listening address.
    accepted_tcp: bool,
    source: SocketAddr,
    inbound: SocketAddr,
    dscp: u8,
    listener: Listener,
}

impl Peer {
    fn route_source<'a>(
        &'a self,
        network: Network,
        inbound_type: &'static str,
        user: &'a str,
    ) -> RouteSource<'a> {
        let (name, proxy, rule): (&str, &str, &str) = match &self.listener {
            Listener::Inner(proxy) => ("", proxy, ""),
            Listener::Default(protocol) => (protocol.route_name(network), "", ""),
            Listener::Named(listener) => (&listener.name, &listener.proxy, &listener.rule),
            Listener::Tunnel(tunnel) => (&tunnel.name, &tunnel.proxy, &tunnel.rule),
        };
        RouteSource {
            address: self.source,
            inbound_port: self.inbound.port(),
            tcp_listener: (self.accepted_tcp && network == Network::Tcp).then_some(&self.inbound),
            inbound_type,
            dscp: self.dscp,
            name,
            proxy,
            rule,
            user,
            sniff_host: "",
        }
    }

    fn mux_padding(&self, target: &Target) -> Option<bool> {
        if target.host == crate::outbound::mux::DESTINATION
            && target.port == crate::outbound::mux::PORT
            && let Listener::Named(listener) = &self.listener
            && listener.server.is_some()
        {
            return Some(listener.mux.padding);
        }
        None
    }

    async fn relay<Stream: RelayStream>(
        &self,
        mut client: BufReader<Stream>,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        identity: (&'static str, &str),
        mut prefix: Vec<u8>,
    ) -> io::Result<Transfer> {
        if let Some(padding) = self.mux_padding(&target) {
            mux::serve(Box::new(client), padding, self, snapshot, manager, identity).await?;
            return Ok(finished());
        }
        let origin = self
            .sniff_and_open(
                &mut client,
                target,
                snapshot,
                manager,
                identity,
                &mut prefix,
            )
            .await?;
        Ok(relay(Replay::unbuffer(prefix, client), origin))
    }

    async fn relay_framed(
        &self,
        client: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        identity: (&'static str, &str),
    ) -> io::Result<()> {
        if let Some(padding) = self.mux_padding(&target) {
            return mux::serve(Box::new(client), padding, self, snapshot, manager, identity).await;
        }
        self.forward_framed(client, target, snapshot, manager, identity)
            .await
    }

    async fn forward_framed(
        &self,
        mut client: impl AsyncRead + AsyncWrite + Unpin + Send,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        identity: (&'static str, &str),
    ) -> io::Result<()> {
        let mut prefix = Vec::new();
        let origin = self
            .sniff_and_open(
                &mut client,
                target,
                snapshot,
                manager,
                identity,
                &mut prefix,
            )
            .await?;
        relay_opened(&mut client, origin, &prefix).await
    }

    async fn sniff_and_open(
        &self,
        client: &mut (impl AsyncRead + Unpin),
        mut target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        (inbound_type, user): (&'static str, &str),
        prefix: &mut Vec<u8>,
    ) -> io::Result<Metered<TcpTunnel>> {
        /// mihomo 拨号期间等待客户端首段数据的时间，以及一次读取的上限。
        const PEEK_TIME: Duration = Duration::from_millis(200);
        const PEEK_SIZE: usize = 4096;

        let sniff_host = self.sniff(client, prefix, &mut target, snapshot).await;
        let early = Early::new(std::mem::take(prefix));
        let peek = async {
            if early.is_empty() {
                let mut data = Vec::with_capacity(PEEK_SIZE);
                if let Ok(Ok(1..)) = timeout(PEEK_TIME, client.read_buf(&mut data)).await {
                    early.received(data);
                }
            }
            std::future::pending().await
        };
        let open = self.open_with_host(
            target,
            snapshot,
            manager,
            inbound_type,
            user,
            &sniff_host,
            Some(&early),
        );
        // 先轮询预读，连接就绪时已到达的数据才能与请求头同行。
        let opened = tokio::select! {
            biased;
            never = peek => never,
            opened = open => opened,
        };
        let (unsent, sent) = early.finish();
        *prefix = unsent;
        let mut origin = opened?;
        origin.guard.uploaded(sent);
        if !prefix.is_empty() {
            expect_prefix(&mut origin.stream);
        }
        Ok(origin)
    }

    async fn sniff(
        &self,
        client: &mut (impl AsyncRead + Unpin),
        prefix: &mut Vec<u8>,
        target: &mut Target,
        snapshot: &Snapshot,
    ) -> String {
        let config = &snapshot.config;
        let Some(detected) = config
            .sniffer
            .sniff_tcp(
                client,
                prefix,
                target,
                (self.inbound, self.source),
                config,
                snapshot.resolver.as_deref(),
            )
            .await
        else {
            return String::new();
        };
        if detected.override_destination {
            target.host.clone_from(&detected.host);
        }
        detected.host
    }

    async fn open(
        &self,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        inbound_type: &'static str,
        user: &str,
    ) -> io::Result<Metered<TcpTunnel>> {
        self.open_with_host(target, snapshot, manager, inbound_type, user, "", None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_with_host(
        &self,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        inbound_type: &'static str,
        user: &str,
        sniff_host: &str,
        early: Option<&Early>,
    ) -> io::Result<Metered<TcpTunnel>> {
        if snapshot.loading() && !matches!(self.listener, Listener::Inner(_)) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let config = &snapshot.config;
        let mode = config.settings().mode;
        let resolver = snapshot.resolver.as_deref();
        let mut source = self.route_source(Network::Tcp, inbound_type, user);
        source.sniff_host = sniff_host;
        // Dialing and routing need far more state than the relay that follows, so their futures
        // are allocated separately and freed before the connection settles.
        let mut route = Box::pin(route_target(target, source, config, resolver, Network::Tcp))
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "route rejected"))?;
        let destination_port = route.target.port;
        let (stream, remote) = match route.selection.policy {
            Policy::Reject => (rejected(false), String::new()),
            Policy::RejectDrop => (rejected(true), String::new()),
            Policy::Proxy(ref proxy)
                if route.selection.policy.is_reject()
                    || matches!(proxy.as_ref(), Entry::Rematch(_)) =>
            {
                (rejected(false), String::new())
            }
            _ => {
                let report = DialReport::tcp(&route, self.source);
                let dial = dial(&mut route, snapshot, Some(DIAL_TIMEOUT), early);
                let (stream, remote) = Box::pin(reported(report, dial)).await?;
                (stream, remote.to_string())
            }
        };
        let loopback = route.loopback.take();
        let mut guard = manager.register(
            Metadata {
                source: self.source,
                inbound: self.inbound,
                destination: route.destination,
                source_asn: route.source_asn,
                destination_asn: route.destination_asn,
                destination_port,
                remote,
                proxy: route.selection.policy.name().to_owned(),
                groups: route.selection.groups,
                provider: route.selection.provider,
                network: "tcp",
                inbound_type,
                dscp: self.dscp,
                inbound_name: self.listener.metadata_name(Network::Tcp),
                inbound_user: user.to_owned(),
                rematch_name: route.rematch_name,
                special_proxy: source.proxy.to_owned(),
                special_rules: route.special_rules,
                host: route.host,
                sniff_host: sniff_host.to_owned(),
                dns_mode: route.dns_mode,
                rule: route.rule,
                process: route.process,
            },
            mode,
        );
        guard.loopback = loopback;
        guard.outbounds = Some(Arc::clone(&config.outbounds));
        Ok(Metered { stream, guard })
    }
}

async fn relay_opened(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut origin: Metered<TcpTunnel>,
    prefix: &[u8],
) -> io::Result<()> {
    let mut cancelled = origin.guard.cancelled.clone();
    tokio::select! {
        result = async {
            write_prefix(&mut origin, prefix).await?;
            buffer::relay(client, &mut origin).await
        } => { result?; }
        _ = cancelled.changed() => {}
    }
    Ok(())
}

/// The relay stage of an accepted connection. It owns only what it needs, so that neither the
/// handshake state nor the configuration in use when the connection arrived stays in memory.
type Transfer = BoxFuture<'static, io::Result<()>>;

/// The transfer of a connection that has already been served.
fn finished() -> Transfer {
    Box::pin(std::future::ready(Ok(())))
}

/// Accepts a connection through `setup`, frees it, then relays.
/// The boxed setup is dropped before the transfer starts. Boxing it here instead would reserve its
/// size a second time in the task of the connection.
async fn run(setup: Pin<Box<impl Future<Output = io::Result<Transfer>>>>) -> io::Result<()> {
    let transfer = setup.await?;
    transfer.await
}

trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send + Sized + 'static {
    fn transfer(
        client: Replay<Self>,
        origin: Metered<TcpTunnel>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        let Metered { stream, guard } = origin;
        tcp_relay::relay_wrapped(client, stream, guard)
    }
}

impl RelayStream for TcpStream {
    fn transfer(
        client: Replay<Self>,
        origin: Metered<TcpTunnel>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        let Metered { stream, guard } = origin;
        tcp_relay::relay(client, stream, guard)
    }
}

// TLS state is large and moves through several futures, each of which would reserve its size.
impl RelayStream for Box<TlsStream<TcpStream>> {}

impl RelayStream for Box<reality::SecureStream> {}

fn relay<Stream: RelayStream>(client: Replay<Stream>, origin: Metered<TcpTunnel>) -> Transfer {
    let mut cancelled = origin.guard.cancelled.clone();
    let transfer = Stream::transfer(client, origin);
    Box::pin(async move {
        tokio::select! {
            result = transfer => result?,
            _ = cancelled.changed() => {}
        }
        Ok(())
    })
}

async fn write_prefix(origin: &mut Metered<TcpTunnel>, prefix: &[u8]) -> io::Result<()> {
    if !prefix.is_empty() {
        origin.write_all(prefix).await?;
        origin.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_native_tcp_connections_have_a_known_local_endpoint() {
        let mut peer = Peer {
            accepted_tcp: true,
            source: ([127, 0, 0, 1], 49152).into(),
            inbound: ([127, 0, 0, 1], 7890).into(),
            dscp: 0,
            listener: Listener::Default(Protocol::Vmess),
        };
        let tcp = peer.route_source(Network::Tcp, "Vmess", "");
        assert_eq!(tcp.tcp_listener, Some(&peer.inbound));
        let udp = peer.route_source(Network::Udp, "Vmess", "");
        assert!(udp.tcp_listener.is_none());
        assert_eq!(udp.inbound_port, 7890);
        // The same protocol over mKCP has a UDP listener, even for a TCP destination.
        peer.accepted_tcp = false;
        let virtual_tcp = peer.route_source(Network::Tcp, "Vmess", "");
        assert!(virtual_tcp.tcp_listener.is_none());
        assert_eq!(virtual_tcp.inbound_port, 7890);
    }
}
