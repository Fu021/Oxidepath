use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, ready},
    time::Duration,
};

use rand::Rng;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    egress,
    tunnel::{
        BoxedProxyStream, Target, check_dialer_cycle, dial_endpoint_with, dial_via_proxy,
        mieru::{
            self, Pattern, SOCKS_CONNECT, SOCKS_UDP_ASSOCIATE, Session, packet,
            pattern::TrafficPattern, stream, wire,
        },
        statistics::make_id,
        sudoku,
    },
};

use super::{Dialing, HealthHistory, group::invalid, socks5::chained_datagrams};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// mieru stops scheduling sessions on an idle underlay after about this long…
const IDLE_DISABLE: Duration = Duration::from_secs(150);
/// …and closes it after as long again.
const IDLE_CLOSE: Duration = Duration::from_secs(300);
/// UDP underlays take new sessions for half a key interval.
const PACKET_LIFETIME: Duration = Duration::from_secs(60);
const CLEAN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct MieruOptions {
    name: String,
    server: String,
    #[serde(deserialize_with = "super::scalar::port_or_zero")]
    port: i64,
    port_range: String,
    transport: String,
    udp: bool,
    username: String,
    password: String,
    multiplexing: String,
    handshake_mode: String,
    traffic_pattern: String,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Clone)]
enum Underlay {
    Stream(Arc<stream::Underlay>, IpAddr),
    Packet(Arc<packet::Underlay>, IpAddr),
}

impl Underlay {
    fn closed(&self) -> bool {
        match self {
            Self::Stream(underlay, _) => underlay.closed.is_cancelled(),
            Self::Packet(underlay, _) => underlay.closed.is_cancelled(),
        }
    }

    fn close(&self) {
        match self {
            Self::Stream(underlay, _) => underlay.close(),
            Self::Packet(underlay, _) => underlay.close(),
        }
    }

    fn idle(&self) -> Duration {
        match self {
            Self::Stream(underlay, _) if underlay.session_count() == 0 => underlay.idle_for(),
            Self::Packet(underlay, _) if underlay.session_count() == 0 => underlay.idle_for(),
            _ => Duration::ZERO,
        }
    }

    /// Whether new sessions may still be scheduled on the underlay.
    fn schedulable(&self, limit: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        !self.closed()
            && self.idle() < IDLE_DISABLE
            && match self {
                Self::Stream(underlay, _) => underlay.traffic.load(Relaxed) < limit,
                Self::Packet(underlay, _) => {
                    underlay.created.elapsed() < PACKET_LIFETIME
                        && underlay.traffic.load(Relaxed) < limit
                }
            }
    }

    fn open(&self, user: &str) -> io::Result<(Session, IpAddr)> {
        match self {
            Self::Stream(underlay, remote) => {
                Ok((stream::open(underlay, user.to_owned())?, *remote))
            }
            Self::Packet(underlay, remote) => {
                Ok((packet::open(underlay, user.to_owned())?, *remote))
            }
        }
    }
}

type Underlays = Arc<Mutex<Vec<Underlay>>>;

fn prune(underlays: &mut Vec<Underlay>) {
    underlays.retain(|underlay| {
        if underlay.closed() {
            return false;
        }
        if underlay.idle() >= IDLE_CLOSE {
            underlay.close();
            return false;
        }
        true
    });
}

pub(crate) struct Mieru {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    ports: (u16, u16),
    datagram: bool,
    user: String,
    hashed: [u8; 32],
    factor: usize,
    no_wait: bool,
    pattern: Pattern,
    underlays: Underlays,
    cleaner: std::sync::Once,
}

impl Drop for Mieru {
    fn drop(&mut self) {
        for underlay in self.underlays.lock().expect("underlays").drain(..) {
            underlay.close();
        }
    }
}

/// `fmt.Sscanf(portRange, "%d-%d")`.
fn port_range(text: &str) -> Option<(i64, i64)> {
    let (begin, end) = text.split_once('-')?;
    let number = |text: &str| text.trim_start().parse::<i64>().ok();
    let end_digits = end.trim_start();
    let end_len = end_digits
        .char_indices()
        .find(|&(index, c)| !(c.is_ascii_digit() || index == 0 && matches!(c, '+' | '-')))
        .map_or(end_digits.len(), |(index, _)| index);
    Some((number(begin)?, number(&end_digits[..end_len])?))
}

impl Mieru {
    /// Validates like mihomo's `validateMieruOption`.
    pub fn new(options: MieruOptions) -> io::Result<Self> {
        let fail = |message: String| {
            Err(invalid(format!(
                "failed to validate mieru option: {message}"
            )))
        };
        if options.name.is_empty() {
            return fail("name is empty".into());
        }
        if options.server.is_empty() {
            return fail("server is empty".into());
        }
        if options.port == 0 && options.port_range.is_empty() {
            return fail("either port or port-range must be set".into());
        }
        if options.port != 0 && !options.port_range.is_empty() {
            return fail("port and port-range cannot be set at the same time".into());
        }
        if options.port != 0 && !(1..=65535).contains(&options.port) {
            return fail("port must be between 1 and 65535".into());
        }
        let ports = if options.port_range.is_empty() {
            (options.port as u16, options.port as u16)
        } else {
            let Some((begin, end)) = port_range(&options.port_range) else {
                return fail("invalid port-range format".into());
            };
            if !(1..=65535).contains(&begin) {
                return fail("begin port must be between 1 and 65535".into());
            }
            if !(1..=65535).contains(&end) {
                return fail("end port must be between 1 and 65535".into());
            }
            if begin > end {
                return fail("begin port must be less than or equal to end port".into());
            }
            (begin as u16, end as u16)
        };
        let datagram = match options.transport.as_str() {
            "TCP" => false,
            "UDP" => true,
            _ => return fail("transport must be TCP or UDP".into()),
        };
        if options.username.is_empty() {
            return fail("username is empty".into());
        }
        if options.password.is_empty() {
            return fail("password is empty".into());
        }
        let factor = match options.multiplexing.as_str() {
            "" | "MULTIPLEXING_DEFAULT" | "MULTIPLEXING_LOW" => 1,
            "MULTIPLEXING_OFF" => 0,
            "MULTIPLEXING_MIDDLE" => 2,
            "MULTIPLEXING_HIGH" => 3,
            other => return fail(format!("invalid multiplexing level: {other}")),
        };
        let no_wait = match options.handshake_mode.as_str() {
            "" | "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" => false,
            "HANDSHAKE_NO_WAIT" => true,
            other => return fail(format!("invalid handshake mode: {other}")),
        };
        let pattern = if options.traffic_pattern.is_empty() {
            TrafficPattern::default()
        } else {
            TrafficPattern::parse(&options.traffic_pattern).map_err(|error| {
                invalid(format!(
                    "failed to validate mieru option: invalid traffic pattern {:?}: {error}",
                    options.traffic_pattern
                ))
            })?
        };
        let underlays: Underlays = Arc::default();
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: ports.0,
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            ports,
            datagram,
            hashed: wire::hash_password(&options.password, &options.username),
            user: options.username,
            factor,
            no_wait,
            pattern: Arc::new(pattern.effective()),
            underlays,
            cleaner: std::sync::Once::new(),
        })
    }

    /// `maybePickExistingUnderlay`: reuse one of `n` underlays with chance `n·f / (n·f + 1)`.
    fn pick(&self) -> Option<Underlay> {
        let mut underlays = self.underlays.lock().expect("underlays");
        prune(&mut underlays);
        if self.factor == 0 {
            return None;
        }
        let limit = (512u64 << 20) << self.factor;
        let active: Vec<_> = underlays
            .iter()
            .filter(|underlay| underlay.schedulable(limit))
            .collect();
        let reuse = active.len() * self.factor;
        let pick = rand::rng().random_range(0..=reuse);
        (pick < reuse).then(|| active[pick / self.factor].clone())
    }

    async fn new_underlay(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Underlay> {
        let port = rand::rng().random_range(self.ports.0..=self.ports.1);
        let endpoint = Target {
            host: self.server.host.clone(),
            port,
        };
        let cipher = wire::Cipher::new(wire::keys(&self.hashed)[1], self.user.clone(), None);
        let underlay = if self.datagram {
            let mut addresses = config
                .lookup_proxy(&endpoint.host, port, resolver.map(Arc::as_ref))
                .await?;
            self.dialing.order_addresses(&mut addresses);
            let address = *addresses
                .first()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "can't resolve ip"))?;
            let socket = if self.dialer_proxy.is_empty() {
                Either::Left(egress::udp_with(address, self.dialing.socket_options()).await?)
            } else {
                let relay =
                    chained_datagrams(config, resolver, address, &self.dialer_proxy, None).await?;
                Either::Right(Box::new(relay))
            };
            // The ARQ loop uses try_send. Without initial write readiness it can
            // drop the opening segment and wait 4.5 seconds for retransmission.
            match &socket {
                Either::Left(direct) => direct,
                Either::Right(relay) => relay.datagrams.socket(),
            }
            .writable()
            .await?;
            Underlay::Packet(
                packet::client(socket, address, cipher, Arc::clone(&self.pattern)),
                address.ip(),
            )
        } else {
            let (socket, remote): (BoxedProxyStream, IpAddr) = if self.dialer_proxy.is_empty() {
                let (socket, remote) = dial_endpoint_with(
                    &endpoint,
                    config,
                    resolver.map(Arc::as_ref),
                    Some(&self.dialing),
                )
                .await?;
                (Box::new(socket), remote)
            } else {
                dial_via_proxy(&self.id, &self.dialer_proxy, &endpoint, config, resolver).await?
            };
            let address = SocketAddr::new(remote, port);
            Underlay::Stream(
                stream::client(socket, cipher, Arc::clone(&self.pattern), address),
                remote,
            )
        };
        self.underlays
            .lock()
            .expect("underlays")
            .push(underlay.clone());
        // Configuration is parsed outside the runtime, so the cleaner starts here.
        self.cleaner
            .call_once(|| spawn_cleaner(Arc::downgrade(&self.underlays)));
        Ok(underlay)
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Session, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        if let Some(underlay) = self.pick()
            && let Ok(session) = underlay.open(&self.user)
        {
            return Ok(session);
        }
        self.new_underlay(config, resolver).await?.open(&self.user)
    }

    async fn handshake(&self, mut session: Session, request: Vec<u8>) -> io::Result<Handshaken> {
        if self.no_wait {
            return Ok(Handshaken::Early(Early::new(session, request)));
        }
        session.write_all(&request).await?;
        let (reply, _) = timeout(HANDSHAKE_TIMEOUT, mieru::read_socks(&mut session))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if reply != 0 {
            return Err(io::Error::other(format!(
                "server returned socks5 error code {reply}"
            )));
        }
        Ok(Handshaken::Ready(session))
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (session, remote) = self.session(config, resolver).await?;
        let request = mieru::request(SOCKS_CONNECT, target)?;
        Ok((self.handshake(session, request).await?.boxed(), remote))
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let (session, _) = self.session(config, resolver).await?;
        let unspecified = Target {
            host: Ipv4Addr::UNSPECIFIED.to_string(),
            port: 0,
        };
        let request = mieru::request(SOCKS_UDP_ASSOCIATE, &unspecified)?;
        Ok(Association {
            stream: self.handshake(session, request).await?.boxed(),
            received: Vec::new(),
        })
    }
}

fn spawn_cleaner(underlays: Weak<Mutex<Vec<Underlay>>>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CLEAN_INTERVAL).await;
            let Some(underlays) = underlays.upgrade() else {
                return;
            };
            prune(&mut underlays.lock().expect("underlays"));
        }
    });
}

enum Handshaken {
    Ready(Session),
    Early(Early),
}

impl Handshaken {
    fn boxed(self) -> BoxedProxyStream {
        match self {
            Self::Ready(session) => Box::new(session),
            Self::Early(early) => Box::new(early),
        }
    }
}

/// `EarlyConn`: the request goes out with the first write, and the reply is read
/// before the first data.
struct Early {
    session: Session,
    request: Option<Vec<u8>>,
    /// Request and first data not yet written, and the length to report for them.
    pending: Vec<u8>,
    reported: usize,
    reply: Vec<u8>,
    replied: bool,
}

impl Early {
    fn new(session: Session, request: Vec<u8>) -> Self {
        Self {
            session,
            request: Some(request),
            pending: Vec::new(),
            reported: 0,
            reply: Vec::new(),
            replied: false,
        }
    }
}

/// The length of a complete SOCKS5 reply at the start of `reply`, if there is one.
fn reply_length(reply: &[u8]) -> Option<usize> {
    let address = match *reply.get(3)? {
        1 => 4,
        4 => 16,
        3 => 1 + usize::from(*reply.get(4)?),
        _ => return Some(4),
    };
    let length = 4 + address + 2;
    (reply.len() >= length).then_some(length)
}

impl AsyncRead for Early {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.replied {
            if let Some(length) = reply_length(&this.reply) {
                if this.reply[0] != 5 || !matches!(this.reply[3], 1 | 3 | 4) {
                    return Poll::Ready(Err(mieru::invalid("invalid socks5 response")));
                }
                if this.reply[1] != 0 {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "server returned socks5 error code {}",
                        this.reply[1]
                    ))));
                }
                this.reply.drain(..length);
                this.replied = true;
                break;
            }
            let mut chunk = [0; 512];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.session).poll_read(context, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.reply.extend_from_slice(read.filled());
        }
        if !this.reply.is_empty() {
            let length = this.reply.len().min(buffer.remaining());
            buffer.put_slice(&this.reply[..length]);
            this.reply.drain(..length);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.session).poll_read(context, buffer)
    }
}

impl AsyncWrite for Early {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(mut request) = this.request.take() {
            request.extend_from_slice(buffer);
            this.pending = request;
            this.reported = buffer.len();
        }
        while !this.pending.is_empty() {
            let written = ready!(Pin::new(&mut this.session).poll_write(context, &this.pending))?;
            this.pending.drain(..written);
            if this.pending.is_empty() {
                return Poll::Ready(Ok(this.reported));
            }
        }
        Pin::new(&mut this.session).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session).poll_shutdown(context)
    }
}

pub(crate) struct Association {
    stream: BoxedProxyStream,
    received: Vec<u8>,
}

impl Association {
    /// `UDPAssociateWrapper` over `PacketOverStreamTunnel`.
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let mut datagram = vec![0, 0, 0];
        sudoku::encode_address(
            &Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
            &mut datagram,
        )?;
        datagram.extend_from_slice(payload);
        self.stream
            .write_all(&mieru::frame_datagram(&datagram)?)
            .await?;
        self.stream.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            while let Some(datagram) = mieru::take_datagram(&mut self.received)? {
                if datagram.len() <= 6 || datagram[..3] != [0, 0, 0] {
                    continue;
                }
                let Some((source, length)) = sudoku::decode_address(&datagram[3..]) else {
                    continue;
                };
                // A domain in the header is not an address to answer from.
                if let Ok(ip) = source.host.parse::<IpAddr>() {
                    let payload = datagram[3 + length..].to_vec();
                    return Ok((SocketAddr::new(ip.to_canonical(), source.port), payload));
                }
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::port_range;

    #[test]
    fn port_ranges_scan_like_go() {
        assert_eq!(port_range("8443-8450"), Some((8443, 8450)));
        assert_eq!(port_range("8450-8443"), Some((8450, 8443)));
        assert_eq!(port_range("a-b"), None);
        assert_eq!(port_range("8443"), None);
    }
}
