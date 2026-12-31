mod ports;
mod shared;

pub(super) use shared::{SharedDatagrams, shared_datagrams};

use std::{
    borrow::Cow,
    collections::HashSet,
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket},
    sync::watch,
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Network, Target, check_dialer_cycle, dial_server, dial_via_proxy,
        go_error::read_full,
        inner, reach_server, select_dialer,
        statistics::{Guard, SessionEnd, make_id},
        with_dialer_path,
    },
};

use super::{
    Dialing, Entry, PacketTransport, Policy, encode_socks_address,
    tls::{self, Stream},
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct Socks5Options {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    tls: bool,
    #[serde(default)]
    skip_cert_verify: bool,
    #[serde(default)]
    name_cert_verify: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Socks5 {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    credentials: Option<(String, String)>,
    tls: Option<tls::Client>,
}

pub(crate) struct Socks5Association<D = Socks5Datagrams> {
    pub datagrams: D,
    pub control: Socks5Controls,
}

pub(crate) struct Socks5Datagrams {
    socket: UdpSocket,
    /// The relay of an unconnected socket, which accepts datagrams from any source like mihomo's
    /// SOCKS5 packet connection.
    relay: Option<SocketAddr>,
    headers: RelayHeaders,
}

#[derive(Default)]
struct RelayHeaders {
    prefix: Vec<u8>,
    outer_header_len: usize,
    accounting: Vec<RelayAccounting>,
}

struct RelayAccounting {
    header_size: usize,
    guard: Guard,
}

impl Socks5Datagrams {
    pub(crate) fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.headers
            .accounting
            .iter()
            .any(|hop| *hop.guard.cancelled.borrow())
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        let frame = self.headers.frame(packet);
        let size = match self.relay {
            Some(relay) => self.socket.send_to(&frame, relay).await?,
            None => self.socket.send(&frame).await?,
        };
        self.headers.uploaded(size);
        Ok(size)
    }

    pub(crate) fn try_send(&self, packet: &[u8]) -> io::Result<usize> {
        let frame = self.headers.frame(packet);
        let size = match self.relay {
            Some(relay) => self.socket.try_send_to(&frame, relay)?,
            None => self.socket.try_send(&frame)?,
        };
        self.headers.uploaded(size);
        Ok(size)
    }

    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.headers.prefix.is_empty() {
            return self.socket.recv(buffer).await;
        }
        loop {
            let size = self.socket.recv(buffer).await?;
            if let Some(payload) = self.headers.strip_connected(&buffer[..size]) {
                let len = payload.len();
                buffer.copy_within(size - len..size, 0);
                return Ok(len);
            }
        }
    }

    /// Receives a datagram while requiring outer chained relay headers to match
    /// and stripping the innermost SOCKS5 header regardless of its source address.
    pub async fn recv_any_source(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let size = self.socket.recv(buffer).await?;
            if let Some(len) = self.strip_relay(&mut buffer[..size]) {
                return Ok(len);
            }
        }
    }

    fn strip_relay(&self, packet: &mut [u8]) -> Option<usize> {
        let len = self.headers.strip_relay(packet)?.len();
        let offset = packet.len() - len;
        if offset != 0 {
            packet.copy_within(offset.., 0);
        }
        Some(len)
    }
}

impl RelayHeaders {
    fn frame<'a>(&self, packet: &'a [u8]) -> Cow<'a, [u8]> {
        if self.prefix.is_empty() {
            return Cow::Borrowed(packet);
        }
        let mut frame = Vec::with_capacity(self.prefix.len() + packet.len());
        frame.extend_from_slice(&self.prefix);
        frame.extend_from_slice(packet);
        Cow::Owned(frame)
    }

    fn uploaded(&self, size: usize) {
        for relay in &self.accounting {
            relay.guard.uploaded(size.saturating_sub(relay.header_size));
        }
    }

    // 固定目标的报文连接需要逐层匹配地址，计数也按各跳实际收到的载荷计算。
    fn strip_connected<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let payload = packet.strip_prefix(self.prefix.as_slice())?;
        self.downloaded(packet.len());
        Some(payload)
    }

    fn downloaded(&self, size: usize) {
        for relay in &self.accounting {
            relay.guard.downloaded(size - relay.header_size);
        }
    }

    // 最内层 SOCKS5 中继可以换源，外层仍须逐字节匹配协商出的地址。
    fn strip_relay<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let size = packet.len();
        let payload = if self.prefix.is_empty() {
            packet
        } else {
            let inner = packet.strip_prefix(&self.prefix[..self.outer_header_len])?;
            crate::outbound::shadowsocks::decode_datagram(inner.strip_prefix(&[0, 0, 0])?)?.1
        };
        for relay in &self.accounting {
            let bytes = if relay.header_size <= self.outer_header_len {
                size - relay.header_size
            } else {
                payload.len()
            };
            relay.guard.downloaded(bytes);
        }
        Some(payload)
    }
}

pub(crate) type Socks5Outbound<D = Socks5Datagrams> = Socks5Association<Socks5Relay<D>>;

impl Socks5Association<Socks5Relay> {
    // Share only the UDP data path. The association still owns the control
    // stream and is the only task that can receive replies.
    pub(crate) fn share_socket(self) -> Socks5Outbound<Arc<Socks5Datagrams>> {
        let datagrams = match self.datagrams {
            Socks5Relay::Socket(socket) => Socks5Relay::Socket(Arc::new(socket)),
            Socks5Relay::Proxy(proxy) => Socks5Relay::Proxy(proxy),
        };
        Socks5Association {
            datagrams,
            control: self.control,
        }
    }
}

// SOCKS5 出站与固定目标的报文拨号共用逐跳转发、流量跟踪和取消。
pub(crate) enum Socks5Relay<D = Socks5Datagrams> {
    Socket(D),
    Proxy(ProxiedRelay),
}

pub(crate) struct ProxiedRelay {
    proxy: PacketTransport,
    relay: SocketAddr,
    headers: RelayHeaders,
}

impl From<Socks5Association> for Socks5Outbound {
    fn from(association: Socks5Association) -> Self {
        Self {
            datagrams: Socks5Relay::Socket(association.datagrams),
            control: association.control,
        }
    }
}

impl<D: std::borrow::Borrow<Socks5Datagrams>> Socks5Relay<D> {
    pub(super) fn session_ends(&self) -> Box<[SessionEnd]> {
        let headers = match self {
            Self::Socket(path) => &path.borrow().headers,
            Self::Proxy(path) => &path.headers,
        };
        headers
            .accounting
            .iter()
            .map(|relay| relay.guard.session_end())
            .collect()
    }

    pub(crate) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Socket(socket) => socket.borrow().send(packet).await.map(|_| ()),
            Self::Proxy(path) => {
                let frame = path.headers.frame(packet);
                Box::pin(path.proxy.send(path.relay, &frame)).await?;
                path.headers.uploaded(frame.len());
                Ok(())
            }
        }
    }

    pub(crate) async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.borrow().recv_any_source(buffer).await,
            Self::Proxy(path) => path.receive(buffer, false).await,
        }
    }

    /// Take one already queued reply. A wrapped packet transport must be
    /// polled through its asynchronous reader.
    pub(crate) fn try_recv(&self, buffer: &mut [u8]) -> Option<io::Result<usize>> {
        let Self::Socket(path) = self else {
            return None;
        };
        let path = path.borrow();
        match path.socket.try_recv(buffer) {
            Ok(len) => path.strip_relay(&mut buffer[..len]).map(Ok),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => None,
            Err(err) => Some(Err(err)),
        }
    }

    pub(super) async fn recv_connected(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.borrow().recv(buffer).await,
            Self::Proxy(path) => path.receive(buffer, true).await,
        }
    }
}

impl ProxiedRelay {
    async fn receive(&mut self, buffer: &mut [u8], connected: bool) -> io::Result<usize> {
        loop {
            let (source, frame) = Box::pin(self.proxy.receive()).await?;
            let data = if connected {
                if source != self.relay {
                    continue;
                }
                self.headers.strip_connected(&frame)
            } else {
                self.headers.strip_relay(&frame)
            };
            if let Some(data) = data {
                let size = data.len().min(buffer.len());
                buffer[..size].copy_from_slice(&data[..size]);
                return Ok(size);
            }
        }
    }
}

pub(crate) enum Socks5Controls {
    Direct(Stream),
    Chained {
        controls: Vec<BoxedProxyStream>,
        cancelled: Vec<watch::Receiver<bool>>,
    },
}

impl Socks5Controls {
    pub async fn closed(&mut self) {
        match self {
            Self::Direct(control) => poll_fn(|cx| poll_closed(control, cx)).await,
            Self::Chained {
                controls,
                cancelled,
            } => {
                // 数据报收发会反复创建并取消这个等待。直接在控制连接上登记同一个
                // waker，单个跟踪器也可原地等待，避免逐包分配任务队列。
                let disconnected = poll_fn(|cx| {
                    for control in &mut *controls {
                        if poll_closed(control, cx).is_ready() {
                            return Poll::Ready(());
                        }
                    }
                    Poll::Pending
                });
                tokio::select! {
                    () = disconnected => {},
                    () = wait_for_cancel(cancelled) => {},
                }
            }
        }
    }
}

fn poll_closed(control: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>) -> Poll<()> {
    let mut buffer = [0; 512];
    loop {
        let mut buf = ReadBuf::new(&mut buffer);
        match Pin::new(&mut *control).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
            Poll::Ready(_) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
        }
    }
}

async fn wait_for_cancel(cancelled: &mut [watch::Receiver<bool>]) {
    async fn wait(receiver: &mut watch::Receiver<bool>) {
        let _ = receiver.wait_for(|cancelled| *cancelled).await;
    }

    match cancelled {
        [] => std::future::pending().await,
        [receiver] => wait(receiver).await,
        receivers => {
            let mut trackers: FuturesUnordered<_> = receivers.iter_mut().map(wait).collect();
            trackers.next().await;
        }
    }
}

impl Socks5 {
    pub(super) fn uses_tls(&self) -> bool {
        self.tls.is_some()
    }

    pub fn new(options: Socks5Options, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        if options.username.len() > 255 || options.password.len() > 255 {
            return Err(invalid("SOCKS5 credentials exceed 255 bytes"));
        }
        if options.tls {
            tls::validate_fingerprint(&options.fingerprint)?;
        }
        let tls = options
            .tls
            .then(|| {
                tls::Client::new(
                    &options.server,
                    directory,
                    tls::Options {
                        skip_cert_verify: options.skip_cert_verify,
                        name_cert_verify: &options.name_cert_verify,
                        fingerprint: &options.fingerprint,
                        certificate: &options.certificate,
                        private_key: &options.private_key,
                        alpn: None,
                    },
                )
            })
            .transpose()?;
        Ok(Self {
            id: make_id(),
            health: Default::default(),
            name: options.name,
            server: Target {
                host: options.server,
                port: super::scalar::dial_port(options.port),
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            credentials: (!options.username.is_empty())
                .then_some((options.username, options.password)),
            tls,
        })
    }

    pub async fn connect(&self, stream: TcpStream, target: &Target) -> io::Result<Stream> {
        let mut stream = self.transport(stream).await?;
        self.handshake(&mut stream, 1, target).await?;
        Ok(stream)
    }

    pub async fn connect_chained(
        &self,
        stream: BoxedProxyStream,
        target: &Target,
    ) -> io::Result<BoxedProxyStream> {
        let mut stream = match &self.tls {
            Some(tls) => {
                Either::Right(reach_server(&self.server, tls.connect_stream(stream)).await?)
            }
            None => Either::Left(stream),
        };
        self.handshake(&mut stream, 1, target).await?;
        Ok(Box::new(stream))
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Socks5Association> {
        if !matches!(self.dialer_proxy.as_str(), "" | "DIRECT" | "COMPATIBLE") {
            return Box::pin(self.associate_chained(config, resolver)).await;
        }
        let dialing = self.dialer_proxy.is_empty().then_some(&self.dialing);
        let (stream, peer) =
            dial_server(&self.server, config, resolver.map(Arc::as_ref), dialing).await?;
        let mut control = self.transport(stream).await?;
        let mut relay = self.negotiate_relay(&mut control).await?;
        if relay.ip().is_unspecified() {
            // mihomo resolves the server again preferring IPv4, whichever family the control
            // connection used.
            let addresses = config
                .lookup_proxy(
                    &self.server.host,
                    self.server.port,
                    resolver.map(Arc::as_ref),
                )
                .await?;
            let preferred = addresses
                .iter()
                .find(|address| address.is_ipv4())
                .or(addresses.first());
            relay.set_ip(
                preferred.map_or(peer, |address| crate::egress::convert_ip4p(*address).ip()),
            );
        }
        // mihomo sends to the relay from an unconnected socket and reads replies from any source.
        let options = dialing.map(Dialing::socket_options).unwrap_or_default();
        let socket = crate::egress::udp_with(relay, options).await?;
        Ok(Socks5Association {
            datagrams: Socks5Datagrams {
                socket,
                relay: Some(relay),
                headers: RelayHeaders::default(),
            },
            control: Socks5Controls::Direct(control),
        })
    }

    pub(crate) async fn associate_outbound(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Socks5Outbound> {
        if matches!(self.dialer_proxy.as_str(), "" | "DIRECT" | "COMPATIBLE") {
            return self.associate(config, resolver).await.map(Into::into);
        }
        let (control, relay) = self.chained_control(config, resolver).await?;
        outbound_datagrams(
            config,
            resolver,
            relay,
            &self.dialer_proxy,
            &self.id,
            DatagramDial::Socks5(control),
        )
        .await
    }

    async fn associate_chained(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Socks5Association> {
        let (control, relay) = self.chained_control(config, resolver).await?;
        chained_datagrams(
            config,
            resolver,
            relay,
            &self.dialer_proxy,
            Some((&self.id, control)),
        )
        .await
    }

    async fn chained_control(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, SocketAddr)> {
        let mut relay_peer = None;
        let stream: BoxedProxyStream = if self.dialer_proxy.is_empty() {
            let (stream, peer) = dial_server(
                &self.server,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            relay_peer = Some(peer);
            Box::new(stream)
        } else {
            dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                .await?
                .0
        };
        let mut control = match &self.tls {
            Some(tls) => {
                Either::Right(reach_server(&self.server, tls.connect_stream(stream)).await?)
            }
            None => Either::Left(stream),
        };
        let mut relay = self.negotiate_relay(&mut control).await?;
        if relay.ip().is_unspecified() {
            let peer = match relay_peer {
                Some(peer) => peer,
                None => {
                    let addresses = config
                        .lookup_proxy(
                            &self.server.host,
                            self.server.port,
                            resolver.map(Arc::as_ref),
                        )
                        .await?;
                    let address = addresses.first().ok_or(io::ErrorKind::AddrNotAvailable)?;
                    crate::egress::convert_ip4p(*address).ip()
                }
            };
            relay.set_ip(peer);
        }
        Ok((Box::new(control), relay))
    }

    async fn negotiate_relay(
        &self,
        control: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> io::Result<SocketAddr> {
        let target = Target {
            host: Ipv4Addr::UNSPECIFIED.to_string(),
            port: 0,
        };
        self.handshake(control, 3, &target)
            .await?
            .ok_or_else(|| invalid_reply("upstream SOCKS5 UDP relay requires an IP address"))
    }

    async fn transport(&self, stream: TcpStream) -> io::Result<Stream> {
        match &self.tls {
            Some(tls) => reach_server(&self.server, tls.connect(stream)).await,
            None => Ok(Either::Left(stream)),
        }
    }

    async fn handshake(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        command: u8,
        target: &Target,
    ) -> io::Result<Option<SocketAddr>> {
        let method = if self.credentials.is_some() { 2 } else { 0 };
        stream.write_all(&[5, 1, method]).await?;
        stream.flush().await?;
        let mut response = [0; 2];
        read_full(stream, &mut response).await?;
        // Like mihomo, only username and password authentication is followed. Any other method
        // than none fails, and a server that skips authentication is accepted.
        if response[0] != 5 {
            return Err(invalid_reply("SOCKS version error"));
        }
        if response[1] == 2 {
            let Some((username, password)) = &self.credentials else {
                return Err(invalid_reply("auth failed"));
            };
            let mut auth = vec![1, username.len() as u8];
            auth.extend_from_slice(username.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            stream.write_all(&auth).await?;
            stream.flush().await?;
            read_full(stream, &mut response).await?;
            if response[1] != 0 {
                return Err(invalid_reply("rejected username/password"));
            }
        } else if response[1] != 0 {
            return Err(invalid_reply("SOCKS need auth"));
        }

        let mut request = vec![5, command, 0];
        match target.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                let host = target.host.as_bytes();
                let length = u8::try_from(host.len()).ok().filter(|length| *length != 0);
                let length = length.ok_or_else(|| invalid_reply("invalid SOCKS5 target length"))?;
                request.extend_from_slice(&[3, length]);
                request.extend_from_slice(host);
            }
        }
        request.extend_from_slice(&target.port.to_be_bytes());
        stream.write_all(&request).await?;
        stream.flush().await?;

        // mihomo reads past the version, status and reserved bytes without checking them, so a
        // refusal still counts as a usable connection there (#3671). Only the status is checked
        // here, which makes a refusal retry and count as a failure like any other handshake error.
        let mut reply = [0; 3];
        read_full(stream, &mut reply).await?;
        if reply[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS error: {}", reply[1]),
            ));
        }
        let mut kind = [0; 1];
        read_full(stream, &mut kind).await?;
        let (ip, port) = match kind[0] {
            1 => {
                let mut reply = [0; 6];
                read_full(stream, &mut reply).await?;
                let [a, b, c, d, port @ ..] = reply;
                (IpAddr::from([a, b, c, d]), port)
            }
            3 => {
                let mut length = [0; 1];
                read_full(stream, &mut length).await?;
                read_full(stream, &mut [0; 257][..usize::from(length[0]) + 2]).await?;
                return Ok(None);
            }
            4 => {
                let mut reply = [0; 18];
                read_full(stream, &mut reply).await?;
                let (address, port) = reply.split_first_chunk::<16>().unwrap();
                (IpAddr::from(*address).to_canonical(), [port[0], port[1]])
            }
            // `ErrAddressNotSupported` of mihomo.
            _ => return Err(invalid_reply("SOCKS error: 8")),
        };
        Ok(Some(SocketAddr::new(ip, u16::from_be_bytes(port))))
    }
}

enum Endpoint {
    Socket(Option<Arc<Entry>>),
    Proxy(Arc<Entry>),
}

struct Chain {
    endpoint: Endpoint,
    relay: SocketAddr,
    headers: RelayHeaders,
    control: Socks5Controls,
}

impl Chain {
    async fn open_socket(self, multiple_ports: bool) -> io::Result<Socks5Association> {
        let Endpoint::Socket(node) = self.endpoint else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        open_datagrams(
            self.relay,
            self.headers,
            self.control,
            node.as_deref().and_then(Entry::dialing),
            multiple_ports,
        )
        .await
    }
}

pub(super) enum DatagramDial {
    Fixed,
    Socks5(BoxedProxyStream),
    HysteriaHop(u16),
    Hysteria2Hop,
}

pub(super) async fn outbound_datagrams(
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    target: SocketAddr,
    dialer: &str,
    owner: &str,
    dial: DatagramDial,
) -> io::Result<Socks5Outbound> {
    let multiple_ports = matches!(dial, DatagramDial::Hysteria2Hop);
    let (initial, server_port) = match dial {
        DatagramDial::Fixed | DatagramDial::Hysteria2Hop => (None, None),
        DatagramDial::Socks5(stream) => (Some((owner, stream)), None),
        DatagramDial::HysteriaHop(port) => (None, Some(port)),
    };
    let mut path = plan_chain(config, resolver, target, dialer, initial, true).await?;
    let Endpoint::Proxy(entry) = path.endpoint else {
        return path.open_socket(multiple_ports).await.map(Into::into);
    };
    let adapter = entry.udp_adapter();
    // Hysteria v1 先用配置端口建立关联，再用跳转端口发包。普通 VMess 在握手时
    // 已经固定目标，逐包携带地址的编码和带中继头的 SOCKS5 不受此限制。
    if let Some(port) = server_port
        && path.headers.prefix.is_empty()
        && matches!(adapter, Entry::Vmess(node) if node.fixed_udp_target())
    {
        path.relay.set_port(port);
    }
    check_dialer_cycle(owner)?;
    let proxy = with_dialer_path(
        owner,
        PacketTransport::relay(config, resolver, adapter, path.relay),
    )
    .await?;
    Ok(Socks5Association {
        datagrams: Socks5Relay::Proxy(ProxiedRelay {
            proxy,
            relay: path.relay,
            headers: path.headers,
        }),
        control: path.control,
    })
}

pub(super) async fn chained_datagrams(
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    relay: SocketAddr,
    dialer_name: &str,
    initial: Option<(&str, BoxedProxyStream)>,
) -> io::Result<Socks5Association> {
    plan_chain(config, resolver, relay, dialer_name, initial, false)
        .await?
        .open_socket(false)
        .await
}

async fn plan_chain(
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    mut relay: SocketAddr,
    dialer_name: &str,
    initial: Option<(&str, BoxedProxyStream)>,
    outbound: bool,
) -> io::Result<Chain> {
    let mut controls = Vec::new();
    let mut visited = HashSet::new();
    if let Some((id, control)) = initial {
        visited.insert(id.to_owned());
        controls.push(control);
    }
    let mut relays = Vec::new();
    let mut dialer = dialer_name.to_owned();
    let mut endpoint = Endpoint::Socket(None);
    let mut accounting = Vec::new();
    loop {
        if dialer.is_empty() {
            break;
        }
        let target = Target {
            host: relay.ip().to_string(),
            port: relay.port(),
        };
        let selected = select_dialer(config, &dialer, &target, Network::Udp)?;
        if (outbound || selected.udp) && selected.policy.is_direct() {
            if let Policy::Proxy(entry) = selected.policy {
                endpoint = Endpoint::Socket(Some(entry));
            }
            break;
        }
        let Policy::Proxy(entry) = &selected.policy else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let adapter = if outbound {
            entry.udp_adapter()
        } else {
            entry.as_ref()
        };
        let Entry::Socks5(proxy) = adapter else {
            if !outbound {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let remote = adapter
                .server()
                .ok_or(io::ErrorKind::Unsupported)?
                .host
                .clone();
            endpoint = Endpoint::Proxy(Arc::clone(entry));
            if let Some(guard) = inner::register(config, selected, &target, remote, "udp") {
                accounting.push(RelayAccounting {
                    header_size: 0,
                    guard,
                });
            }
            break;
        };
        // 显式出站拨号不受普通应用 UDP 路由开关限制。
        if !outbound && (!selected.udp || !proxy.udp) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if !visited.insert(proxy.id.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dialer-proxy cycle",
            ));
        }
        let (control, next_relay) = proxy.chained_control(config, resolver).await?;
        controls.push(control);
        relay = next_relay;
        dialer.clone_from(&proxy.dialer_proxy);
        if dialer.is_empty() {
            endpoint = Endpoint::Socket(Some(Arc::clone(entry)));
        }
        let remote = proxy.server.host.clone();
        relays.push((target, selected, remote));
    }

    let mut headers = Vec::new();
    let mut outer_header_len = 0;
    // The proxy closest to the socket reads the outermost SOCKS5 header.
    for (target, selection, remote) in relays.into_iter().rev() {
        outer_header_len = headers.len();
        headers.extend_from_slice(&[0; 3]);
        encode_socks_address(&target, &mut headers)?;
        if let Some(guard) = inner::register(config, selection, &target, remote, "udp") {
            accounting.push(RelayAccounting {
                header_size: headers.len(),
                guard,
            });
        }
    }
    let cancelled = accounting
        .iter()
        .map(|relay| relay.guard.cancelled.clone())
        .collect();
    Ok(Chain {
        endpoint,
        relay,
        headers: RelayHeaders {
            prefix: headers,
            outer_header_len,
            accounting,
        },
        control: Socks5Controls::Chained {
            controls,
            cancelled,
        },
    })
}

pub(super) async fn direct_datagrams(
    remote: SocketAddr,
    dialing: &Dialing,
) -> io::Result<Socks5Association> {
    open_datagrams(
        remote,
        RelayHeaders::default(),
        Socks5Controls::Chained {
            controls: Vec::new(),
            cancelled: Vec::new(),
        },
        Some(dialing),
        false,
    )
    .await
}

async fn open_datagrams(
    relay: SocketAddr,
    headers: RelayHeaders,
    control: Socks5Controls,
    dialing: Option<&Dialing>,
    multiple_ports: bool,
) -> io::Result<Socks5Association> {
    let options = dialing.map(Dialing::socket_options).unwrap_or_default();
    let socket = crate::egress::udp_with(relay, options).await?;
    // 经直连出站更换目标端口时，由收包端核对来源。经过 SOCKS5 时始终
    // 连接到同一个中继，只有包内最靠近目标的那层头部会变化。
    let relay = if multiple_ports && headers.prefix.is_empty() {
        Some(relay)
    } else {
        socket.connect(relay).await?;
        None
    };
    Ok(Socks5Association {
        datagrams: Socks5Datagrams {
            socket,
            relay,
            headers,
        },
        control,
    })
}

fn invalid_reply(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(host: &str, port: u16) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0];
        encode_socks_address(
            &Target {
                host: host.into(),
                port,
            },
            &mut bytes,
        )
        .unwrap();
        bytes
    }

    #[tokio::test]
    async fn refused_requests_fail_the_handshake() {
        let options = serde_json::json!({"name": "S", "server": "127.0.0.1", "port": 1080});
        let node = Socks5::new(serde_json::from_value(options).unwrap(), Path::new(".")).unwrap();
        for command in [1, 3] {
            for status in [0, 1, 7] {
                let (mut near, mut far) = tokio::io::duplex(256);
                far.write_all(&[5, 0, 5, status, 0, 1, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();
                let target = Target {
                    host: "192.0.2.1".into(),
                    port: 80,
                };
                let result = node.handshake(&mut near, command, &target).await;
                match status {
                    0 => assert_eq!(result.unwrap(), Some(([127, 0, 0, 1], 80).into())),
                    _ => assert_eq!(
                        result.unwrap_err().to_string(),
                        format!("SOCKS error: {status}")
                    ),
                }
            }
        }
    }

    #[tokio::test]
    async fn chained_controls_observe_eof_on_each_hop_after_data() {
        use tokio::io::duplex;
        for closed in 0..3 {
            let (mut peers, controls): (Vec<_>, Vec<BoxedProxyStream>) = (0..3)
                .map(|_| {
                    let (a, b) = duplex(1024);
                    (a, Box::new(b) as BoxedProxyStream)
                })
                .unzip();
            let (_tx, rx) = watch::channel(false);
            let mut path = Socks5Controls::Chained {
                controls,
                cancelled: vec![rx],
            };
            for item in &mut peers {
                item.write_all(&[1; 600]).await.unwrap();
            }
            assert!(futures_util::poll!(Box::pin(path.closed())).is_pending());
            let pending = path.closed();
            tokio::pin!(pending);
            assert!(futures_util::poll!(pending.as_mut()).is_pending());
            peers[closed].shutdown().await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(1), pending)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn chained_controls_observe_each_tracker_and_sender_drop() {
        let mut empty = Socks5Controls::Chained {
            controls: vec![],
            cancelled: vec![],
        };
        assert!(futures_util::poll!(Box::pin(empty.closed())).is_pending());
        for count in 1..=3 {
            for index in 0..count {
                for dropped in [false, true] {
                    let (mut senders, cancelled): (Vec<_>, Vec<_>) =
                        (0..count).map(|_| watch::channel(false)).unzip();
                    let mut path = Socks5Controls::Chained {
                        controls: vec![],
                        cancelled,
                    };
                    assert!(futures_util::poll!(Box::pin(path.closed())).is_pending());
                    let selected = senders.remove(index);
                    if dropped {
                        drop(selected);
                    } else {
                        selected.send(true).unwrap();
                    }
                    tokio::time::timeout(std::time::Duration::from_secs(1), path.closed())
                        .await
                        .unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn shared_uplink_keeps_the_source_and_relay_headers() {
        use std::time::Duration;
        use tokio::time::timeout;

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (peer, control) = tokio::io::duplex(16);
        let prefix = header("127.0.0.1", 4000);
        let association = open_datagrams(
            relay.local_addr().unwrap(),
            RelayHeaders {
                prefix: prefix.clone(),
                ..RelayHeaders::default()
            },
            Socks5Controls::Chained {
                controls: vec![Box::new(control)],
                cancelled: Vec::new(),
            },
            None,
            false,
        )
        .await
        .unwrap();
        let mut shared = Socks5Outbound::from(association).share_socket();
        let Socks5Relay::Socket(path) = &shared.datagrams else {
            panic!()
        };
        let path = Arc::clone(path);
        let mut buffer = [0; 128];
        for fast in [false, true] {
            let packet = if fast {
                header("::1", 9001)
            } else {
                header("127.0.0.1", 9000)
            };
            if fast {
                path.socket().writable().await.unwrap();
                path.try_send(&packet).unwrap();
            } else {
                shared.datagrams.send(&packet).await.unwrap();
            }
            let (n, from) = timeout(Duration::from_secs(2), relay.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, path.socket().local_addr().unwrap());
            assert_eq!(
                buffer[..n].strip_prefix(prefix.as_slice()),
                Some(packet.as_slice())
            );
            relay.send_to(&buffer[..n], from).await.unwrap();
            let n = timeout(Duration::from_secs(2), shared.datagrams.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buffer[..n], packet.as_slice());
        }
        drop(peer);
        timeout(Duration::from_secs(2), shared.control.closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn recv_any_source_keeps_outer_header_and_accepts_inner_roaming() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(relay.local_addr().unwrap()).await.unwrap();
        let outer = header("127.0.0.1", 4000);
        let wrong_outer = header("127.0.0.1", 4001);
        let original_inner = header("127.0.0.1", 5000);
        let roamed_inner = header("127.0.0.1", 5001);
        let mut prefix = outer.clone();
        let outer_header_len = prefix.len();
        prefix.extend_from_slice(&original_inner);
        let datagrams = Socks5Datagrams {
            socket: client,
            relay: None,
            headers: RelayHeaders {
                prefix,
                outer_header_len,
                accounting: Vec::new(),
            },
        };
        let target = datagrams.socket().local_addr().unwrap();
        let mut bad = wrong_outer;
        bad.extend_from_slice(&roamed_inner);
        bad.extend_from_slice(b"ignore");
        relay.send_to(&bad, target).await.unwrap();
        let mut good = outer;
        good.extend_from_slice(&roamed_inner);
        good.extend_from_slice(b"roamed");
        relay.send_to(&good, target).await.unwrap();
        let mut buf = [0; 128];
        let size = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            datagrams.recv_any_source(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..size], b"roamed");

        // Queued replies use the same outer source check and inner header
        // parsing, including a change in the address family and header size.
        let path = Socks5Relay::Socket(datagrams);
        assert!(path.try_recv(&mut buf).is_none());
        let mut v6 = header("127.0.0.1", 4000);
        v6.extend_from_slice(&header("::1", 5002));
        v6.extend_from_slice(b"second");
        relay.send_to(&bad, target).await.unwrap();
        relay.send_to(&v6, target).await.unwrap();
        let size = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let Socks5Relay::Socket(socket) = &path else {
                unreachable!()
            };
            loop {
                socket.socket().readable().await.unwrap();
                if let Some(result) = path.try_recv(&mut buf) {
                    break result.unwrap();
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(&buf[..size], b"second");
        assert!(path.try_recv(&mut buf).is_none());
    }
}
