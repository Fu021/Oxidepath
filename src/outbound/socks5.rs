use std::{
    borrow::Cow,
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Network, Target, dial_server, dial_via_proxy,
        go_error::read_full,
        inner, reach_server, select_dialer,
        statistics::{Guard, make_id},
    },
};

use super::{
    Dialing, Entry, Policy, encode_socks_address,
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

pub(crate) struct Socks5Association {
    pub datagrams: Socks5Datagrams,
    pub control: Socks5Controls,
}

pub(crate) struct Socks5Datagrams {
    socket: UdpSocket,
    /// The relay of an unconnected socket, which accepts datagrams from any source like mihomo's
    /// SOCKS5 packet connection.
    relay: Option<SocketAddr>,
    relay_headers: Vec<u8>,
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

    fn frame<'a>(&self, packet: &'a [u8]) -> Cow<'a, [u8]> {
        if self.relay_headers.is_empty() {
            return Cow::Borrowed(packet);
        }
        let mut frame = Vec::with_capacity(self.relay_headers.len() + packet.len());
        frame.extend_from_slice(&self.relay_headers);
        frame.extend_from_slice(packet);
        Cow::Owned(frame)
    }

    fn uploaded(&self, size: usize) {
        for relay in &self.accounting {
            relay.guard.uploaded(size.saturating_sub(relay.header_size));
        }
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        let frame = self.frame(packet);
        let size = match self.relay {
            Some(relay) => self.socket.send_to(&frame, relay).await?,
            None => self.socket.send(&frame).await?,
        };
        self.uploaded(size);
        Ok(size)
    }

    pub(crate) fn try_send(&self, packet: &[u8]) -> io::Result<usize> {
        let frame = self.frame(packet);
        let size = match self.relay {
            Some(relay) => self.socket.try_send_to(&frame, relay)?,
            None => self.socket.try_send(&frame)?,
        };
        self.uploaded(size);
        Ok(size)
    }

    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.relay_headers.is_empty() {
            return self.socket.recv(buffer).await;
        }
        loop {
            let size = self.socket.recv(buffer).await?;
            if buffer[..size].starts_with(&self.relay_headers) {
                for relay in &self.accounting {
                    relay.guard.downloaded(size - relay.header_size);
                }
                let prefix = self.relay_headers.len();
                buffer.copy_within(prefix..size, 0);
                return Ok(size - prefix);
            }
        }
    }

    /// Receives a datagram while requiring outer chained relay headers to match
    /// and stripping the innermost SOCKS5 header regardless of its source address.
    pub async fn recv_any_source(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.relay_headers.is_empty() {
            return self.socket.recv(buffer).await;
        }
        let outer = &self.relay_headers[..self.outer_header_len];
        loop {
            let size = self.socket.recv(buffer).await?;
            if !buffer[..size].starts_with(outer) {
                continue;
            }
            let inner = &buffer[self.outer_header_len..size];
            let Some((_, payload)) = inner
                .strip_prefix(&[0, 0, 0])
                .and_then(crate::outbound::shadowsocks::decode_datagram)
            else {
                continue;
            };
            let payload_len = payload.len();
            let start = size - payload_len;
            for relay in &self.accounting {
                let bytes = if relay.header_size <= self.outer_header_len {
                    size - relay.header_size
                } else {
                    payload_len
                };
                relay.guard.downloaded(bytes);
            }
            buffer.copy_within(start..size, 0);
            return Ok(payload_len);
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
            Self::Direct(control) => wait_for_close(control).await,
            Self::Chained {
                controls,
                cancelled,
            } => {
                let mut pending: FuturesUnordered<_> =
                    controls.iter_mut().map(wait_for_close).collect();
                let mut trackers: FuturesUnordered<_> = cancelled
                    .iter_mut()
                    .map(|receiver| async {
                        let _ = receiver.wait_for(|cancelled| *cancelled).await;
                    })
                    .collect();
                tokio::select! {
                    _ = pending.next(), if !pending.is_empty() => {},
                    _ = trackers.next(), if !trackers.is_empty() => {},
                    else => std::future::pending().await,
                }
            }
        }
    }
}

async fn wait_for_close(control: &mut (impl AsyncRead + Unpin)) {
    let mut buffer = [0; 512];
    while let Ok(1..) = control.read(&mut buffer).await {}
}

impl Socks5 {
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
                relay_headers: Vec::new(),
                outer_header_len: 0,
                accounting: Vec::new(),
            },
            control: Socks5Controls::Direct(control),
        })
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
        // refusal still completes the handshake and the connection fails once it is used.
        read_full(stream, &mut [0; 3]).await?;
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

pub(super) async fn chained_datagrams(
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    mut relay: SocketAddr,
    dialer_name: &str,
    initial: Option<(&str, BoxedProxyStream)>,
) -> io::Result<Socks5Association> {
    let mut controls = Vec::new();
    let mut visited = HashSet::new();
    if let Some((id, control)) = initial {
        visited.insert(id.to_owned());
        controls.push(control);
    }
    let mut relays = Vec::new();
    let mut dialer = dialer_name.to_owned();
    let mut socket_node = None;
    loop {
        if dialer.is_empty() {
            break;
        }
        let target = Target {
            host: relay.ip().to_string(),
            port: relay.port(),
        };
        let selected = select_dialer(config, &dialer, &target, Network::Udp)?;
        if selected.udp && selected.policy.is_direct() {
            if let Policy::Proxy(entry) = selected.policy {
                socket_node = Some(entry);
            }
            break;
        }
        let Policy::Proxy(entry) = &selected.policy else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let Entry::Socks5(proxy) = entry.as_ref() else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        if !selected.udp || !proxy.udp {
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
            socket_node = Some(Arc::clone(entry));
        }
        let remote = proxy.server.host.clone();
        relays.push((target, selected, remote));
    }

    let mut headers = Vec::new();
    let mut outer_header_len = 0;
    let mut accounting = Vec::new();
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
    open_datagrams(
        relay,
        headers,
        outer_header_len,
        accounting,
        Socks5Controls::Chained {
            controls,
            cancelled,
        },
        socket_node.as_deref().and_then(Entry::dialing),
    )
    .await
}

pub(super) async fn direct_datagrams(
    remote: SocketAddr,
    dialing: &Dialing,
) -> io::Result<Socks5Association> {
    open_datagrams(
        remote,
        Vec::new(),
        0,
        Vec::new(),
        Socks5Controls::Chained {
            controls: Vec::new(),
            cancelled: Vec::new(),
        },
        Some(dialing),
    )
    .await
}

async fn open_datagrams(
    relay: SocketAddr,
    relay_headers: Vec<u8>,
    outer_header_len: usize,
    accounting: Vec<RelayAccounting>,
    control: Socks5Controls,
    dialing: Option<&Dialing>,
) -> io::Result<Socks5Association> {
    let options = dialing.map(Dialing::socket_options).unwrap_or_default();
    let socket = crate::egress::udp_with(relay, options).await?;
    socket.connect(relay).await?;
    Ok(Socks5Association {
        datagrams: Socks5Datagrams {
            socket,
            relay: None,
            relay_headers,
            outer_header_len,
            accounting,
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
    async fn recv_any_source_keeps_outer_header_and_accepts_inner_roaming() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(relay.local_addr().unwrap()).await.unwrap();
        let outer = header("127.0.0.1", 4000);
        let wrong_outer = header("127.0.0.1", 4001);
        let original_inner = header("127.0.0.1", 5000);
        let roamed_inner = header("127.0.0.1", 5001);
        let mut relay_headers = outer.clone();
        let outer_header_len = relay_headers.len();
        relay_headers.extend_from_slice(&original_inner);
        let datagrams = Socks5Datagrams {
            socket: client,
            relay: None,
            relay_headers,
            outer_header_len,
            accounting: Vec::new(),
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
    }
}
