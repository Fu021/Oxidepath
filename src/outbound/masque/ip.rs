//! CONNECT-IP transports carry the userspace stack's raw IP packets.
mod quic;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hyper::{Method, Request, StatusCode, Uri, header};
use ipnet::IpNet;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};
use tokio_smoltcp::UdpSocket;

use super::{Masque, MasqueOptions, invalid, quic_config};
use crate::outbound::{
    http3_connect,
    ip_dns::{RemoteDns, Stack, Tunnel},
    v2ray_h2,
};
use crate::{
    config::Config,
    dns::Resolver,
    egress::AddressFamily,
    tunnel::{
        BoxedProxyStream, Target, dial_endpoint_with, dial_via_proxy, ip_device,
        ip_stream::TunnelStream,
    },
};

const CONNECT_IP_MTU: usize = 1280;
const CONNECT_IP_URI: &str = "https://cloudflareaccess.com";

pub(super) struct Client {
    uri: url::Url,
    transport: Transport,
    networks: Vec<IpNet>,
    mtu: usize,
    handshake_timeout: Duration,
    remote_dns: Option<Arc<RemoteDns>>,
    session: Mutex<Option<Arc<Session>>>,
}

enum Transport {
    H2(TlsConnector),
    H3(quinn::ClientConfig),
}

enum Carrier {
    H2 {
        stream: v2ray_h2::Stream,
        _driver: AbortOnDrop,
    },
    H3(Box<quic::Carrier>),
}

type IpPacketSender = (bool, mpsc::Sender<Vec<u8>>);
type IpPacketReceiver = mpsc::Receiver<Vec<u8>>;

impl Client {
    pub(super) fn new(options: &MasqueOptions, tls: ClientConfig, h2: bool) -> io::Result<Self> {
        let mut networks = Vec::new();
        for (input, default_prefix) in [(&options.ip, 32), (&options.ipv6, 128)] {
            if !input.is_empty() {
                let prefix = if input.contains('/') {
                    input.parse::<IpNet>().map_err(invalid)?
                } else {
                    IpNet::new(input.parse().map_err(invalid)?, default_prefix).map_err(invalid)?
                };
                networks.push(prefix);
            }
        }
        if networks.is_empty() {
            return Err(invalid("missing local address"));
        }
        let mtu = if options.mtu == 0 {
            CONNECT_IP_MTU
        } else {
            usize::from(u16::try_from(options.mtu).map_err(invalid)?)
        };
        let minimum = if networks.iter().any(|network| network.addr().is_ipv6()) {
            1280
        } else {
            68
        };
        if mtu < minimum {
            return Err(invalid(format!(
                "CONNECT-IP MTU must be at least {minimum}"
            )));
        }
        let uri = if options.uri.is_empty() {
            CONNECT_IP_URI
        } else {
            &options.uri
        };
        let uri = url::Url::parse(uri).map_err(invalid)?;
        let transport = if h2 {
            Transport::H2(TlsConnector::from(Arc::new(tls)))
        } else {
            Transport::H3(quic_config(tls)?)
        };
        let remote_dns = (options.remote_dns_resolve && !options.dns.is_empty())
            .then(|| RemoteDns::new(&options.dns).map(Arc::new))
            .transpose()?;
        Ok(Self {
            uri,
            transport,
            networks,
            mtu,
            handshake_timeout: if options.handshake_timeout == 0 {
                Duration::from_secs(10)
            } else {
                Duration::from_secs(options.handshake_timeout as u64)
            },
            remote_dns,
            session: Mutex::default(),
        })
    }

    async fn dial_h2(
        &self,
        tls: &TlsConnector,
        proxy: &Masque,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Carrier, IpAddr)> {
        let (socket, remote) = if proxy.dialer_proxy.is_empty() {
            let (socket, remote) = dial_endpoint_with(
                &proxy.server,
                config,
                resolver.map(Arc::as_ref),
                Some(&proxy.dialing),
            )
            .await?;
            (Box::new(socket) as BoxedProxyStream, remote)
        } else {
            dial_via_proxy(
                &proxy.name,
                &proxy.dialer_proxy,
                &proxy.server,
                config,
                resolver,
            )
            .await?
        };
        let name = ServerName::try_from(proxy.server_name.clone()).map_err(invalid)?;
        let stream = tls.connect(name, socket).await?;
        let (sender, connection) = h2::client::handshake(stream)
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let driver = AbortOnDrop(driver);
        let host = self
            .uri
            .host()
            .ok_or_else(|| invalid("CONNECT-IP URI has no host"))?;
        let authority = Uri::builder()
            .authority(format!("{host}:{}", self.uri.port().unwrap_or(443)))
            .build()
            .map_err(invalid)?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .header(header::ACCEPT_ENCODING, "gzip")
            .header("cf-connect-proto", "cf-connect-ip")
            .header("pq-enabled", "false")
            .body(())
            .map_err(invalid)?;
        let (response, send) = sender
            .ready()
            .await
            .and_then(|mut sender| sender.send_request(request, false))
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT-IP returned {}",
                response.status()
            )));
        }
        Ok((
            Carrier::H2 {
                stream: v2ray_h2::Stream::from_streams(response.into_body(), send),
                _driver: driver,
            },
            remote,
        ))
    }

    async fn dial(
        &self,
        proxy: &Masque,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Carrier, IpAddr)> {
        match &self.transport {
            Transport::H2(tls) => self.dial_h2(tls, proxy, config, resolver).await,
            Transport::H3(quic) => {
                let (carrier, remote) =
                    quic::connect(proxy, &self.uri, quic, config, resolver).await?;
                Ok((Carrier::H3(Box::new(carrier)), remote))
            }
        }
    }

    async fn session(
        &self,
        proxy: &Masque,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        let mut shared = self.session.lock().await;
        if let Some(session) = &*shared
            && !session.worker.is_finished()
        {
            return Ok(Arc::clone(session));
        }
        let (carrier, remote) =
            timeout(self.handshake_timeout, self.dial(proxy, config, resolver)).await??;
        let mut stacks = Vec::with_capacity(self.networks.len());
        let mut input = Vec::with_capacity(self.networks.len());
        let mut sources = Vec::with_capacity(self.networks.len());
        for local in &self.networks {
            let (net, to_stack, from_stack) = ip_device::stack(*local, self.mtu);
            stacks.push(Stack {
                net,
                address: local.addr(),
            });
            input.push((local.addr().is_ipv4(), to_stack));
            sources.push(from_stack);
        }
        let worker = tokio::spawn(transfer(carrier, input, sources));
        let session = Arc::new(Session {
            stacks,
            worker,
            remote,
        });
        *shared = Some(Arc::clone(&session));
        Ok(session)
    }

    pub(super) async fn connect(
        &self,
        proxy: &Masque,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let session = self.session(proxy, config, resolver).await?;
        let mut addresses = resolve(
            self.remote_dns.as_deref(),
            target,
            &session,
            query_families(proxy, config),
            config,
            resolver,
        )
        .await?;
        proxy.dialing.order_addresses(&mut addresses);
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let Some(stack) = session.stack(address.ip()) else {
                continue;
            };
            match stack.net.tcp_connect(address).await {
                Ok(stream) => {
                    let remote = session.remote;
                    return Ok((Box::new(TunnelStream::new(stream, session)), remote));
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    pub(super) async fn associate(
        &self,
        proxy: &Masque,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let session = self.session(proxy, config, resolver).await?;
        let ipv4 = match session.stacks.iter().find(|stack| stack.address.is_ipv4()) {
            Some(stack) => Some(
                stack
                    .net
                    .udp_bind(SocketAddr::new(stack.address, 0))
                    .await?,
            ),
            None => None,
        };
        let port = ipv4
            .as_ref()
            .map(UdpSocket::local_addr)
            .transpose()?
            .map_or(0, |address| address.port());
        let ipv6 = match session.stacks.iter().find(|stack| stack.address.is_ipv6()) {
            Some(stack) => Some(
                stack
                    .net
                    .udp_bind(SocketAddr::new(stack.address, port))
                    .await?,
            ),
            None => None,
        };
        Ok(Association {
            ipv4,
            ipv6,
            remote_dns: self.remote_dns.clone(),
            families: query_families(proxy, config),
            session,
        })
    }
}

fn query_families(proxy: &Masque, config: &Config) -> (bool, bool) {
    match proxy.dialing.address_family() {
        Some(AddressFamily::Ipv4) => (true, false),
        Some(AddressFamily::Ipv6) => (false, config.settings().ipv6),
        None => (true, config.settings().ipv6),
    }
}

async fn resolve(
    dns: Option<&RemoteDns>,
    target: &Target,
    session: &Arc<Session>,
    families: (bool, bool),
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Vec<SocketAddr>> {
    match dns {
        Some(dns) => {
            dns.resolve(target, session, families, config, resolver)
                .await
        }
        None => {
            config
                .lookup(&target.host, target.port, resolver.map(Arc::as_ref))
                .await
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Session {
    stacks: Vec<Stack>,
    worker: JoinHandle<io::Result<()>>,
    remote: IpAddr,
}

impl Session {
    fn stack(&self, address: IpAddr) -> Option<&Stack> {
        self.stacks
            .iter()
            .find(|stack| stack.address.is_ipv4() == address.is_ipv4())
    }
}

impl Tunnel for Session {
    fn dns_stack(&self, address: IpAddr) -> Option<&Stack> {
        self.stack(address)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

pub(crate) struct Association {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    remote_dns: Option<Arc<RemoteDns>>,
    families: (bool, bool),
    session: Arc<Session>,
}

impl Association {
    pub(crate) async fn resolve(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Vec<SocketAddr>> {
        resolve(
            self.remote_dns.as_deref(),
            target,
            &self.session,
            self.families,
            config,
            resolver,
        )
        .await
    }

    pub async fn send(&self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let socket = if address.is_ipv4() {
            &self.ipv4
        } else {
            &self.ipv6
        };
        socket
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?
            .send_to(payload, address)
            .await?;
        Ok(())
    }

    pub async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        async fn receive(socket: Option<&UdpSocket>) -> io::Result<(SocketAddr, Vec<u8>)> {
            let Some(socket) = socket else {
                return std::future::pending().await;
            };
            let mut packet = vec![0; usize::from(u16::MAX)];
            let (length, address) = socket.recv_from(&mut packet).await?;
            packet.truncate(length);
            Ok((address, packet))
        }
        tokio::select! {
            packet = receive(self.ipv4.as_ref()) => packet,
            packet = receive(self.ipv6.as_ref()) => packet,
        }
    }
}

async fn transfer(
    carrier: Carrier,
    inputs: Vec<IpPacketSender>,
    sources: Vec<IpPacketReceiver>,
) -> io::Result<()> {
    let (output, packets) = mpsc::channel::<Vec<u8>>(128);
    let mut tasks = JoinSet::new();
    for mut source in sources {
        let output = output.clone();
        tasks.spawn(async move {
            while let Some(packet) = source.recv().await {
                if output.send(packet).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(output);
    match carrier {
        Carrier::H2 { stream, _driver } => transfer_h2(stream, &inputs, packets).await,
        Carrier::H3(quic) => quic.transfer(&inputs, packets).await,
    }
}

async fn transfer_h2(
    stream: v2ray_h2::Stream,
    inputs: &[IpPacketSender],
    mut packets: IpPacketReceiver,
) -> io::Result<()> {
    let (mut receive, mut send) = tokio::io::split(stream);
    let incoming = async {
        while let Some(packet) = read_packet(&mut receive).await? {
            deliver(inputs, packet);
        }
        Ok(())
    };
    let outgoing = async {
        while let Some(mut packet) = packets.recv().await {
            if prepare_packet(&mut packet) {
                write_packet(&mut send, &packet).await?;
            }
        }
        Ok(())
    };
    tokio::select! {
        result = incoming => result,
        result = outgoing => result,
    }
}

fn deliver(inputs: &[IpPacketSender], packet: Vec<u8>) {
    let Some(version) = ip_version(&packet) else {
        return;
    };
    if let Some((_, input)) = inputs.iter().find(|(ipv4, _)| *ipv4 == (version == 4)) {
        let _ = input.try_send(packet);
    }
}

fn ip_version(packet: &[u8]) -> Option<u8> {
    match (packet.first()? >> 4, packet.len()) {
        (4, 20..) => Some(4),
        (6, 40..) => Some(6),
        _ => None,
    }
}

fn prepare_packet(packet: &mut [u8]) -> bool {
    match ip_version(packet) {
        Some(4) if packet[8] > 1 => {
            packet[8] -= 1;
            let header_len = usize::from(packet[0] & 0xf) * 4;
            if !(20..=packet.len()).contains(&header_len) {
                return false;
            }
            packet[10..12].fill(0);
            let mut checksum = packet[..header_len]
                .chunks_exact(2)
                .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
                .sum::<u32>();
            while checksum > 0xffff {
                checksum = (checksum & 0xffff) + (checksum >> 16);
            }
            packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
            true
        }
        Some(6) if packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

async fn read_varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let mut value = u64::from(first & 0x3f);
    for _ in 1..(1 << (first >> 6)) {
        value = (value << 8) | u64::from(reader.read_u8().await?);
    }
    Ok(value)
}

async fn read_packet(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    loop {
        let kind = match read_varint(reader).await {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        };
        let size = read_varint(reader).await?;
        if kind == 0 {
            let size = usize::from(u16::try_from(size).map_err(invalid)?);
            let mut packet = vec![0; size];
            reader.read_exact(&mut packet).await?;
            return Ok(Some(packet));
        }
        let mut ignored = reader.take(size);
        tokio::io::copy(&mut ignored, &mut tokio::io::sink()).await?;
    }
}

async fn write_packet(writer: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(9 + packet.len());
    frame.push(0);
    http3_connect::encode_varint(&mut frame, packet.len() as u64);
    frame.extend_from_slice(packet);
    writer.write_all(&frame).await?;
    writer.flush().await
}
