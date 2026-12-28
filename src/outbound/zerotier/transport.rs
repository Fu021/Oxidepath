//! ZeroTier 报文的收发：主、副端口各有 IPv4 和 IPv6 套接字，直连 UDP 长时间收不到公网回包时改经
//! TCP 中继。端口绑定不上，或节点设置了 `dialer-proxy` 时，按远端地址各建一条 UDP 关联。

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;

use super::packet;
use crate::{
    config::{Config, LogLevel},
    dns::Resolver,
    egress, logging,
    outbound::{Dialing, datagram::DatagramTransport},
    tunnel::{BoxedProxyStream, Target, dial_via_proxy},
};

/// 不指定本地套接字，由传输层从同族的全部套接字发出。
pub(super) const ANY_SOCKET: i64 = -1;
const FRAGMENT_HEADER: usize = 16;
const MAX_CONNECTED: usize = 1024;
const CONNECTED_IDLE: Duration = Duration::from_secs(300);
const RESTORE_LIMIT: Duration = Duration::from_secs(30);
const ROTATE_AFTER: Duration = Duration::from_secs(120);
const FALLBACK_AFTER: Duration = Duration::from_secs(60);
const CONNECT_AFTER: Duration = Duration::from_millis(2500);
const RELAY_DIAL: Duration = Duration::from_secs(15);
const RELAY_WRITE: Duration = Duration::from_secs(10);
const RELAY_IDLE: Duration = Duration::from_secs(60);
const RELAY_QUEUE: usize = 64 * 1024;
const RECORD: [u8; 3] = [0x17, 0x03, 0x03];

/// 一条物理路径：本地套接字编号和远端地址。编号 0 到 3 依次为主 IPv4、主 IPv6、副 IPv4、副 IPv6。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Route {
    pub(super) local: i64,
    pub(super) endpoint: SocketAddr,
}

impl Route {
    pub(super) fn any(endpoint: SocketAddr) -> Self {
        Self {
            local: ANY_SOCKET,
            endpoint,
        }
    }
}

pub(super) struct Datagram {
    pub(super) route: Route,
    pub(super) data: Vec<u8>,
    relayed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fallback {
    Auto,
    Force,
    Disable,
}

pub(super) struct Options {
    pub(super) name: String,
    pub(super) dialer_proxy: String,
    pub(super) dialing: Dialing,
    pub(super) primary_port: u16,
    /// 为空时不使用副端口。
    pub(super) secondary_port: Option<u16>,
    pub(super) fallback: Fallback,
    pub(super) relay: Target,
    pub(super) config: Weak<Config>,
    pub(super) resolver: Option<Weak<Resolver>>,
}

impl Options {
    fn context(&self) -> io::Result<(Arc<Config>, Option<Arc<Resolver>>)> {
        let config = self.config.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        Ok((config, self.resolver.as_ref().and_then(Weak::upgrade)))
    }

    async fn connected(&self, endpoint: SocketAddr) -> io::Result<DatagramTransport> {
        let (config, resolver) = self.context()?;
        DatagramTransport::open_outbound(
            endpoint,
            &self.name,
            &self.dialer_proxy,
            &config,
            resolver.as_ref(),
            self.dialing.socket_options(),
        )
        .await
    }

    async fn dial_relay(&self) -> io::Result<BoxedProxyStream> {
        let (config, resolver) = self.context()?;
        if !self.dialer_proxy.is_empty() {
            let (stream, _) = dial_via_proxy(
                &self.name,
                &self.dialer_proxy,
                &self.relay,
                &config,
                resolver.as_ref(),
            )
            .await?;
            return Ok(stream);
        }
        let addresses = config
            .lookup_proxy(&self.relay.host, self.relay.port, resolver.as_deref())
            .await?;
        let (stream, _) = egress::connect_with(&addresses, self.dialing.socket_options()).await?;
        Ok(Box::new(stream))
    }

    fn log(&self, level: LogLevel, message: impl FnOnce() -> String) {
        logging::log(level, || format!("[ZeroTier]({}) {}", self.name, message()));
    }
}

struct Slot {
    socket: Option<(Arc<UdpSocket>, AbortOnDropHandle<()>)>,
    retry_at: Instant,
    delay: Duration,
}

struct Connected {
    queue: mpsc::UnboundedSender<Vec<u8>>,
    last_used: Instant,
    _task: AbortOnDropHandle<()>,
}

struct Session {
    records: mpsc::UnboundedSender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    ready: Arc<AtomicBool>,
    task: AbortOnDropHandle<()>,
}

pub(super) struct Transport {
    options: Arc<Options>,
    inbound: mpsc::UnboundedSender<Datagram>,
    slots: [Slot; 4],
    ports: [u16; 2],
    connected: HashMap<SocketAddr, Connected>,
    session: Option<Session>,
    started: Instant,
    last_direct: Option<Instant>,
    last_send: Option<Instant>,
    online_at: Instant,
}

impl Transport {
    pub(super) fn open(options: Options) -> (Self, mpsc::UnboundedReceiver<Datagram>) {
        let now = Instant::now();
        let (inbound, datagrams) = mpsc::unbounded_channel();
        let mut transport = Self {
            ports: [options.primary_port, options.secondary_port.unwrap_or(0)],
            options: Arc::new(options),
            inbound,
            slots: std::array::from_fn(|_| Slot {
                socket: None,
                retry_at: now,
                delay: Duration::from_secs(1),
            }),
            connected: HashMap::new(),
            session: None,
            started: now,
            last_direct: None,
            last_send: None,
            online_at: now,
        };
        transport.restore(now);
        (transport, datagrams)
    }

    fn enabled(&self, slot: usize) -> bool {
        self.options.dialer_proxy.is_empty()
            && self.options.fallback != Fallback::Force
            && (slot < 2 || self.options.secondary_port.is_some())
    }

    /// 打开缺少的套接字。绑定失败后按 1 秒到 30 秒退避重试，期间使用按地址建立的关联。
    fn restore(&mut self, now: Instant) {
        for slot in 0..self.slots.len() {
            if !self.enabled(slot)
                || self.slots[slot].socket.is_some()
                || now < self.slots[slot].retry_at
            {
                continue;
            }
            match self.bind(slot) {
                Ok(socket) => self.slots[slot].socket = Some(socket),
                Err(error) => {
                    self.options
                        .log(LogLevel::Debug, || format!("bind UDP socket: {error}"));
                    let slot = &mut self.slots[slot];
                    slot.retry_at = now + slot.delay;
                    slot.delay = (slot.delay * 2).min(RESTORE_LIMIT);
                }
            }
        }
    }

    fn bind(&mut self, slot: usize) -> io::Result<(Arc<UdpSocket>, AbortOnDropHandle<()>)> {
        let port = self.ports[slot / 2];
        let socket = Arc::new(egress::udp_single_stack(
            !slot.is_multiple_of(2),
            port,
            self.options.dialing.socket_options(),
        )?);
        self.ports[slot / 2] = socket.local_addr()?.port();
        let (reader, inbound) = (Arc::clone(&socket), self.inbound.clone());
        let task = tokio::spawn(async move {
            let mut buffer = vec![0; packet::MAX_SIZE];
            loop {
                match reader.recv_from(&mut buffer).await {
                    Ok((size, endpoint)) => {
                        let datagram = Datagram {
                            route: Route {
                                local: slot as i64,
                                endpoint,
                            },
                            data: buffer[..size].to_vec(),
                            relayed: false,
                        };
                        if inbound.send(datagram).is_err() {
                            return;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        });
        Ok((socket, AbortOnDropHandle::new(task)))
    }

    pub(super) fn send(&mut self, route: Route, data: Vec<u8>) {
        let now = Instant::now();
        self.relay(route.endpoint, &data, now);
        if self.options.fallback == Fallback::Force {
            return;
        }
        let family = usize::from(route.endpoint.is_ipv6());
        let send = |slot: usize| {
            let (socket, _) = self.slots[slot].socket.as_ref()?;
            // 直接调用系统调用。新套接字尚未收到就绪通知时，`try_send_to` 会误报阻塞。
            let _ = SockRef::from(socket).send_to(&data, &route.endpoint.into());
            Some(())
        };
        if let Ok(slot) = usize::try_from(route.local)
            && slot % 2 == family
            && slot < self.slots.len()
            && send(slot).is_some()
        {
            return;
        }
        let primary = send(family).is_some();
        if send(family + 2).is_some() || primary {
            return;
        }
        self.send_connected(route.endpoint, data, now);
    }

    fn send_connected(&mut self, endpoint: SocketAddr, data: Vec<u8>, now: Instant) {
        self.connected.retain(|_, peer| !peer.queue.is_closed());
        if self.connected.len() >= MAX_CONNECTED
            && !self.connected.contains_key(&endpoint)
            && let Some(oldest) = self
                .connected
                .iter()
                .min_by_key(|(_, peer)| peer.last_used)
                .map(|(address, _)| *address)
        {
            self.connected.remove(&oldest);
        }
        let peer = self.connected.entry(endpoint).or_insert_with(|| {
            let (queue, requests) = mpsc::unbounded_channel();
            let task = run_connected(
                Arc::clone(&self.options),
                endpoint,
                requests,
                self.inbound.clone(),
            );
            Connected {
                queue,
                last_used: now,
                _task: AbortOnDropHandle::new(tokio::spawn(task)),
            }
        });
        peer.last_used = now;
        let _ = peer.queue.send(data);
    }

    // ---- TCP 中继 ----

    fn relay_required(&self, now: Instant) -> bool {
        self.options.fallback == Fallback::Force
            || (now.duration_since(self.started) > FALLBACK_AFTER
                && self
                    .last_direct
                    .is_none_or(|direct| now.duration_since(direct) > FALLBACK_AFTER))
    }

    /// 中继只接受公网 IPv4 目标。`auto` 模式下 UDP 仍照常发送，用来发现直连恢复。
    fn relay(&mut self, endpoint: SocketAddr, data: &[u8], now: Instant) {
        if self.options.fallback == Fallback::Disable
            || !endpoint.is_ipv4()
            || !global_evidence(endpoint, data)
        {
            return;
        }
        let previous = self.last_send.replace(now);
        if !self.relay_required(now) {
            return;
        }
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.task.is_finished())
        {
            self.session = None;
        }
        let connect = self.options.fallback == Fallback::Force
            || previous.is_some_and(|previous| {
                let gap = now.duration_since(previous);
                gap > CONNECT_AFTER && gap < FALLBACK_AFTER
            });
        match &self.session {
            Some(session) if session.ready.load(Ordering::Acquire) => {
                let record = encode_record(endpoint, data);
                let size = record.len();
                if session.queued.load(Ordering::Relaxed) + size <= RELAY_QUEUE {
                    session.queued.fetch_add(size, Ordering::Relaxed);
                    let _ = session.records.send(record);
                }
            }
            None if connect => self.session = Some(self.open_session()),
            _ => {}
        }
    }

    fn open_session(&self) -> Session {
        let (records, requests) = mpsc::unbounded_channel();
        let (queued, ready) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
        let task = tokio::spawn({
            let (options, inbound) = (Arc::clone(&self.options), self.inbound.clone());
            let (queued, ready) = (Arc::clone(&queued), Arc::clone(&ready));
            async move {
                if let Err(error) = run_session(&options, requests, &queued, &ready, &inbound).await
                {
                    options.log(LogLevel::Debug, || format!("TCP fallback closed: {error}"));
                }
            }
        });
        Session {
            records,
            queued,
            ready,
            task: AbortOnDropHandle::new(task),
        }
    }

    /// 从公网地址直接收到报文说明 UDP 已恢复，`auto` 模式随即断开中继。
    pub(super) fn observe(&mut self, datagram: &Datagram, now: Instant) {
        if datagram.relayed || !global_evidence(datagram.route.endpoint, &datagram.data) {
            return;
        }
        self.last_direct = Some(now);
        if self.options.fallback != Fallback::Force
            && let Some(session) = self.session.take()
            && session.ready.load(Ordering::Acquire)
        {
            self.options.log(LogLevel::Info, || {
                "direct UDP recovered; TCP fallback closed".into()
            });
        }
    }

    // ---- 维护 ----

    pub(super) fn maintain(&mut self, now: Instant, online: bool) {
        self.connected.retain(|_, peer| !peer.queue.is_closed());
        if online {
            self.online_at = now;
        } else if self.options.secondary_port == Some(0)
            && self.enabled(2)
            && now.duration_since(self.online_at) >= ROTATE_AFTER
        {
            // 自动分配的副端口长时间连不上根节点时更换，避开被封锁的映射。
            self.online_at = now;
            self.ports[1] = 0;
            for slot in &mut self.slots[2..] {
                slot.socket = None;
                slot.retry_at = now;
            }
        }
        self.restore(now);
    }

    /// 可供对端直连的本机地址。
    pub(super) fn direct_paths(&self) -> Vec<SocketAddr> {
        let ports: Vec<(bool, u16)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.socket.is_some())
            .map(|(index, _)| (index % 2 == 1, self.ports[index / 2]))
            .collect();
        if ports.is_empty() {
            return Vec::new();
        }
        let only = self.options.dialing.socket_options().interface;
        interface_addresses(only.filter(|name| !name.is_empty()))
            .into_iter()
            .flat_map(|address| {
                ports
                    .iter()
                    .filter(move |(v6, _)| *v6 == address.is_ipv6())
                    .map(move |(_, port)| SocketAddr::new(address, *port))
            })
            .collect()
    }
}

async fn run_connected(
    options: Arc<Options>,
    endpoint: SocketAddr,
    mut requests: mpsc::UnboundedReceiver<Vec<u8>>,
    inbound: mpsc::UnboundedSender<Datagram>,
) {
    let Ok(mut transport) = options.connected(endpoint).await else {
        return;
    };
    let mut buffer = vec![0; packet::MAX_SIZE];
    loop {
        let step = timeout(CONNECTED_IDLE, async {
            tokio::select! {
                received = transport.recv(&mut buffer) => received.map(Err),
                request = requests.recv() => Ok(Ok(request)),
            }
        });
        match step.await {
            Ok(Ok(Err(size))) => {
                let datagram = Datagram {
                    route: Route::any(endpoint),
                    data: buffer[..size].to_vec(),
                    relayed: false,
                };
                if inbound.send(datagram).is_err() {
                    return;
                }
            }
            Ok(Ok(Ok(Some(data)))) => {
                if transport.send(&data).await.is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

async fn run_session(
    options: &Options,
    requests: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: &AtomicUsize,
    ready: &AtomicBool,
    inbound: &mpsc::UnboundedSender<Datagram>,
) -> io::Result<()> {
    let mut stream = timeout(RELAY_DIAL, options.dial_relay()).await??;
    let version = super::node::VERSION;
    let [high, low] = version.2.to_be_bytes();
    let hello = [
        RECORD[0], RECORD[1], RECORD[2], 0, 4, version.0, version.1, high, low,
    ];
    timeout(RELAY_WRITE, async {
        stream.write_all(&hello).await?;
        stream.flush().await
    })
    .await??;
    options.log(LogLevel::Info, || {
        format!(
            "TCP fallback relay connection established to {}:{}",
            options.relay.host, options.relay.port
        )
    });
    ready.store(true, Ordering::Release);
    let (reader, writer) = tokio::io::split(stream);
    tokio::select! {
        result = write_records(writer, requests, queued) => result,
        result = read_records(reader, inbound) => result,
    }
}

async fn write_records(
    mut writer: impl AsyncWrite + Unpin,
    mut requests: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: &AtomicUsize,
) -> io::Result<()> {
    while let Some(record) = requests.recv().await {
        queued.fetch_sub(record.len(), Ordering::Relaxed);
        timeout(RELAY_WRITE, async {
            writer.write_all(&record).await?;
            writer.flush().await
        })
        .await??;
    }
    Ok(())
}

async fn read_records(
    mut reader: impl AsyncRead + Unpin,
    inbound: &mpsc::UnboundedSender<Datagram>,
) -> io::Result<()> {
    loop {
        let record = timeout(RELAY_IDLE, async {
            let mut header = [0; 5];
            reader.read_exact(&mut header).await?;
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if length == 0 || length > packet::MAX_SIZE + 19 {
                return Err(invalid("invalid ZeroTier TCP fallback record length"));
            }
            let mut payload = vec![0; length];
            reader.read_exact(&mut payload).await?;
            Ok(payload)
        })
        .await??;
        if let Some((endpoint, data)) = decode_record(&record)? {
            let datagram = Datagram {
                route: Route::any(endpoint),
                data: data.to_vec(),
                relayed: true,
            };
            if inbound.send(datagram).is_err() {
                return Ok(());
            }
        }
    }
}

fn encode_record(endpoint: SocketAddr, data: &[u8]) -> Vec<u8> {
    let IpAddr::V4(ip) = endpoint.ip() else {
        unreachable!("the relay takes IPv4 endpoints only");
    };
    let mut record = Vec::with_capacity(12 + data.len());
    record.extend_from_slice(&RECORD);
    record.extend_from_slice(&((data.len() + 7) as u16).to_be_bytes());
    record.push(4);
    record.extend_from_slice(&ip.octets());
    record.extend_from_slice(&endpoint.port().to_be_bytes());
    record.extend_from_slice(data);
    record
}

/// 长度为 4 的问候和不带地址的记录不含可用报文，返回空。
fn decode_record(payload: &[u8]) -> io::Result<Option<(SocketAddr, &[u8])>> {
    if payload.len() == 4 || payload[0] == 0 {
        return Ok(None);
    }
    let short = || invalid("short ZeroTier TCP fallback record");
    let (address, rest): (IpAddr, _) = match payload[0] {
        4 => {
            let (raw, rest) = payload[1..].split_first_chunk::<4>().ok_or_else(short)?;
            ((*raw).into(), rest)
        }
        6 => {
            let (raw, rest) = payload[1..].split_first_chunk::<16>().ok_or_else(short)?;
            (IpAddr::from(*raw).to_canonical(), rest)
        }
        _ => return Err(invalid("invalid ZeroTier TCP fallback address type")),
    };
    let (port, data) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let port = u16::from_be_bytes(*port);
    if port == 0 || data.is_empty() {
        return Err(invalid("invalid ZeroTier TCP fallback endpoint or packet"));
    }
    Ok(Some((SocketAddr::new(address, port), data)))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn global_evidence(endpoint: SocketAddr, data: &[u8]) -> bool {
    data.len() > FRAGMENT_HEADER && endpoint.port() != 0 && path_scope(endpoint.ip()) == 4
}

/// `InetAddress::ipScope`。0 不能用作物理路径，3 是伪私有地址，4 是公网，7 是私网。
pub(super) fn path_scope(address: IpAddr) -> u8 {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [a, b, c, _] = address.octets();
            match a {
                0 | 127 | 224..=239 | 255 => 0,
                169 if b == 254 => 0,
                6 | 11 | 21 | 22 | 25 | 26 | 28 | 29 | 30 | 51 | 55 | 56 | 240..=254 => 3,
                10 => 7,
                100 if b & 0xc0 == 64 => 7,
                172 if b & 0xf0 == 16 => 7,
                192 if b == 168 || (b == 0 && c == 2) => 7,
                198 if b & 0xfe == 18 || (b == 51 && c == 100) => 7,
                203 if b == 0 && c == 113 => 7,
                _ => 4,
            }
        }
        IpAddr::V6(address) => {
            let segments = address.segments();
            if address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || segments[0] & 0xffc0 == 0xfe80
                // HE 隧道的 MTU 和时延不稳定，官方实现不用作路径。
                || segments[..2] == [0x2001, 0x0470]
            {
                0
            } else if segments[0] & 0xfe00 == 0xfc00 {
                7
            } else {
                4
            }
        }
    }
}

/// 已启用网卡的地址，不含回环、ZeroTier 和 TUN/TAP 网卡。
fn interface_addresses(only: Option<&str>) -> Vec<IpAddr> {
    egress::interface_networks()
        .into_iter()
        .filter(|(name, network)| {
            only.is_none_or(|only| only == name)
                && !network.addr().is_loopback()
                && !["lo", "zt", "tun", "tap"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        })
        .map(|(_, network)| network.addr())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_records_match_the_reference_framing() {
        let endpoint: SocketAddr = "203.0.114.9:9993".parse().unwrap();
        let record = encode_record(endpoint, b"payload");
        assert_eq!(
            record[..12],
            [0x17, 3, 3, 0, 14, 4, 203, 0, 114, 9, 0x27, 0x09]
        );
        assert_eq!(
            decode_record(&record[5..]).unwrap(),
            Some((endpoint, &b"payload"[..]))
        );
        assert!(decode_record(&[1, 16, 0, 2]).unwrap().is_none());
        assert!(decode_record(&[0, 1, 2, 3, 4]).unwrap().is_none());
        assert!(decode_record(&[4, 1, 2, 3, 4]).is_err());
        assert!(decode_record(&[4, 1, 2, 3, 4, 0, 0, 1]).is_err());
        assert!(decode_record(&[4, 1, 2, 3, 4, 0, 1]).is_err());
        assert!(decode_record(&[9, 1, 2, 3, 4, 0, 1]).is_err());
    }

    #[test]
    fn scopes_follow_the_reference() {
        for (address, scope) in [
            ("8.8.8.8", 4),
            ("127.0.0.1", 0),
            ("224.0.0.1", 0),
            ("240.0.0.1", 3),
            ("255.0.0.1", 0),
            ("30.1.1.1", 3),
            ("100.64.0.1", 7),
            ("100.128.0.1", 4),
            ("169.254.1.1", 0),
            ("172.31.0.1", 7),
            ("192.0.2.1", 7),
            ("192.0.3.1", 4),
            ("198.19.0.1", 7),
            ("198.51.100.1", 7),
            ("203.0.113.1", 7),
            ("::ffff:10.0.0.1", 7),
            ("fe80::1", 0),
            ("fd00::1", 7),
            ("2001:470::1", 0),
            ("2606:4700::1", 4),
        ] {
            assert_eq!(path_scope(address.parse().unwrap()), scope, "{address}");
        }
    }
}
