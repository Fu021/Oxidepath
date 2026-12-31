use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use ipnet::IpNet;
use portable_atomic::AtomicI64;
use socket2::{Domain, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, interval_at};

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "egress/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "egress/macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "egress/windows.rs"]
mod platform;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
#[path = "egress/other.rs"]
mod platform;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use platform::RoutingMark;
#[cfg(windows)]
pub(crate) use platform::{
    adapter_name, adapters, check, interface_index, interface_networks, networks_through,
    socket_address, uplinks, wide,
};
#[cfg(target_os = "macos")]
pub(crate) use platform::{interface_index, networks_through};

const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(15);
const FAMILY_FALLBACK: Duration = Duration::from_millis(300);

static TCP_CONCURRENT: AtomicBool = AtomicBool::new(false);
static IP4P_CONVERT: AtomicBool = AtomicBool::new(false);
static KEEP_ALIVE_IDLE: AtomicI64 = AtomicI64::new(0);
static KEEP_ALIVE_INTERVAL: AtomicI64 = AtomicI64::new(0);
static KEEP_ALIVE_DISABLED: AtomicBool = AtomicBool::new(false);
static DEFAULT_MARK: AtomicU32 = AtomicU32::new(0);
static DEFAULT_INTERFACE: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// Process-wide dialing defaults taken from the top-level configuration.
#[derive(Clone, Default)]
pub(crate) struct Defaults {
    pub(crate) tcp_concurrent: bool,
    pub(crate) dialer_ip4p_convert: bool,
    pub(crate) keep_alive_idle: i64,
    pub(crate) keep_alive_interval: i64,
    pub(crate) disable_keep_alive: bool,
    pub(crate) interface: String,
    pub(crate) routing_mark: i64,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SocketOptions<'a> {
    pub interface: Option<&'a str>,
    pub mark: u32,
    pub fast_open: bool,
    pub multipath: bool,
    pub preferred_family: Option<AddressFamily>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl SocketOptions<'_> {
    fn use_system_socket(self) -> bool {
        self.interface.is_none()
            && self.mark == 0
            && !self.fast_open
            && !self.multipath
            && !uses_socket_options()
    }
}

pub(crate) fn configure(defaults: &Defaults) {
    set_tcp_concurrent(defaults.tcp_concurrent);
    IP4P_CONVERT.store(defaults.dialer_ip4p_convert, Ordering::Relaxed);
    KEEP_ALIVE_IDLE.store(defaults.keep_alive_idle, Ordering::Relaxed);
    KEEP_ALIVE_INTERVAL.store(defaults.keep_alive_interval, Ordering::Relaxed);
    KEEP_ALIVE_DISABLED.store(defaults.disable_keep_alive, Ordering::Relaxed);
    set_default_interface(&defaults.interface);
    // mihomo stores the mark as a 32-bit integer.
    DEFAULT_MARK.store(defaults.routing_mark as u32, Ordering::Relaxed);
}

/// The server address behind an IP4P one, which carries an IPv4 address and port.
pub(crate) fn convert_ip4p(address: SocketAddr) -> SocketAddr {
    if IP4P_CONVERT.load(Ordering::Relaxed)
        && let SocketAddr::V6(v6) = address
    {
        let octets = v6.ip().octets();
        if octets[0] == 0x20 && octets[1] == 0x01 && octets[2] == 0x00 && octets[3] == 0x00 {
            let port = u16::from_be_bytes([octets[10], octets[11]]);
            let ip = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
            let converted = SocketAddr::from((ip, port));
            // mihomo formats the 16 address bytes as a string.
            let message = [
                b"Convert IP4P address ",
                &octets[..],
                format!(" to {converted}").as_bytes(),
            ]
            .concat();
            crate::logging::print_bytes(crate::config::LogLevel::Debug, &message);
            return converted;
        }
    }
    address
}

pub(crate) fn set_tcp_concurrent(concurrent: bool) {
    TCP_CONCURRENT.store(concurrent, Ordering::Relaxed);
}

pub(crate) fn set_default_interface(name: &str) {
    *DEFAULT_INTERFACE.write().unwrap() = (!name.is_empty()).then(|| name.into());
}

fn default_interface() -> Option<Arc<str>> {
    DEFAULT_INTERFACE.read().unwrap().clone()
}

fn default_mark() -> u32 {
    DEFAULT_MARK.load(Ordering::Relaxed)
}

/// The routing mark for new sockets, as shown by the controller.
pub(crate) fn current_default_mark() -> u32 {
    default_mark()
}

/// Swaps the default routing mark only when it still holds `from`.
pub(crate) fn replace_default_mark(from: u32, to: u32) {
    let _ = DEFAULT_MARK.compare_exchange(from, to, Ordering::Relaxed, Ordering::Relaxed);
}

/// Applies the configured TCP keep-alive to a dialed or accepted socket.
pub(crate) fn keep_alive(socket: SockRef<'_>) {
    // Like mihomo, never wake up a phone for it.
    if cfg!(target_os = "android") || KEEP_ALIVE_DISABLED.load(Ordering::Relaxed) {
        let _ = socket.set_keepalive(false);
        return;
    }
    // Zero selects Go's 15 s default; a negative value keeps the system default.
    let duration = |value: &AtomicI64| match value.load(Ordering::Relaxed) {
        0 => Some(DEFAULT_KEEP_ALIVE),
        value => u64::try_from(value).ok().map(Duration::from_secs),
    };
    let mut keepalive = TcpKeepalive::new();
    if let Some(idle) = duration(&KEEP_ALIVE_IDLE) {
        keepalive = keepalive.with_time(idle);
    }
    if let Some(interval) = duration(&KEEP_ALIVE_INTERVAL) {
        keepalive = keepalive.with_interval(interval);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let keepalive = keepalive.with_retries(9);
    let _ = socket.set_tcp_keepalive(&keepalive);
}

pub(crate) async fn lookup(host: &str, port: u16, ipv6: bool) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(address.to_canonical(), port)]);
    }
    Ok(crate::dns::lookup_system(host, ipv6)
        .await?
        .into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

pub(crate) async fn connect(
    addresses: &[SocketAddr],
    interface: Option<&str>,
) -> io::Result<TcpStream> {
    connect_with(
        addresses,
        SocketOptions {
            interface,
            ..SocketOptions::default()
        },
    )
    .await
    .map(|(stream, _)| stream)
}

pub(crate) async fn connect_with(
    addresses: &[SocketAddr],
    options: SocketOptions<'_>,
) -> io::Result<(TcpStream, SocketAddr)> {
    let parallel = TCP_CONCURRENT.load(Ordering::Relaxed);
    let single_family = addresses.first().is_none_or(|first| {
        addresses
            .iter()
            .all(|address| address.is_ipv4() == first.is_ipv4())
    });
    let (stream, address) = if single_family || (parallel && options.preferred_family.is_none()) {
        dial_addresses(addresses, options, parallel).await?
    } else {
        let (ipv4, ipv6): (Vec<_>, Vec<_>) =
            addresses.iter().copied().partition(SocketAddr::is_ipv4);
        dial_families(&ipv4, &ipv6, options, parallel).await?
    };
    keep_alive(SockRef::from(&stream));
    Ok((stream, address))
}

async fn dial_addresses(
    addresses: &[SocketAddr],
    options: SocketOptions<'_>,
    parallel: bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    if parallel && addresses.len() > 1 {
        let mut attempts = addresses
            .iter()
            .map(|&address| async move {
                let address = convert_ip4p(address);
                let stream = connect_one(address, options).await?;
                Ok((stream, address))
            })
            .collect::<FuturesUnordered<_>>();
        while let Some(result) = attempts.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
    } else {
        for &address in addresses {
            let address = convert_ip4p(address);
            match connect_one(address, options).await {
                Ok(stream) => return Ok((stream, address)),
                Err(error) => last = error,
            }
        }
    }
    Err(last)
}

async fn dial_families(
    ipv4: &[SocketAddr],
    ipv6: &[SocketAddr],
    options: SocketOptions<'_>,
    parallel: bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    let Some(preferred) = options.preferred_family else {
        let ipv4 = dial_addresses(ipv4, options, parallel);
        let ipv6 = dial_addresses(ipv6, options, parallel);
        tokio::pin!(ipv4, ipv6);
        return tokio::select! {
            first = &mut ipv4 => match first { Ok(stream) => Ok(stream), Err(_) => ipv6.await },
            first = &mut ipv6 => match first { Ok(stream) => Ok(stream), Err(_) => ipv4.await },
        };
    };
    let (primary, secondary) = match preferred {
        AddressFamily::Ipv4 => (ipv4, ipv6),
        AddressFamily::Ipv6 => (ipv6, ipv4),
    };
    let primary = dial_addresses(primary, options, parallel);
    let secondary = dial_addresses(secondary, options, parallel);
    tokio::pin!(primary, secondary);
    let mut timer = interval_at(Instant::now() + FAMILY_FALLBACK, FAMILY_FALLBACK);
    let mut fallback = None;
    loop {
        tokio::select! {
            preferred = &mut primary => {
                return match (preferred, fallback) {
                    (Ok(stream), _) | (Err(_), Some(Ok(stream))) => Ok(stream),
                    (Err(error), Some(Err(_))) => Err(error),
                    (Err(_), None) => secondary.await,
                };
            }
            secondary = &mut secondary, if fallback.is_none() => fallback = Some(secondary),
            _ = timer.tick() => {
                if let Some(Ok(stream)) = fallback {
                    return Ok(stream);
                }
            }
        }
    }
}

async fn connect_one(address: SocketAddr, options: SocketOptions<'_>) -> io::Result<TcpStream> {
    if options.use_system_socket() {
        return TcpStream::connect(address).await;
    }
    let socket = tcp_socket(Domain::for_address(address), options.multipath)?;
    socket.set_nonblocking(true)?;
    configure_socket(SockRef::from(&socket), address, options)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if options.fast_open {
        set_tcp_option(SockRef::from(&socket), libc::TCP_FASTOPEN_CONNECT, 1)?;
        let pending = match socket.connect(&address.into()) {
            Ok(()) => false,
            Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => true,
            Err(error) => return Err(error),
        };
        let stream = TcpStream::from_std(socket.into())?;
        if pending {
            stream.writable().await?;
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
        }
        return Ok(stream);
    }
    TcpSocket::from_std_stream(socket.into())
        .connect(address)
        .await
}

pub(crate) fn tcp_socket(domain: Domain, multipath: bool) -> io::Result<Socket> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if multipath
        && let Ok(socket) = Socket::new(
            domain,
            Type::STREAM,
            Some(socket2::Protocol::from(libc::IPPROTO_MPTCP)),
        )
    {
        return Ok(socket);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = multipath;
    Socket::new(domain, Type::STREAM, None)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn set_tcp_option(
    socket: SockRef<'_>,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // setsockopt reads the C integer only during the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            name,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    ) {
        Ok(())
    } else {
        Err(error)
    }
}

pub(crate) async fn udp(address: SocketAddr, interface: Option<&str>) -> io::Result<UdpSocket> {
    udp_with(
        address,
        SocketOptions {
            interface,
            ..SocketOptions::default()
        },
    )
    .await
}

pub(crate) async fn udp_with(
    address: SocketAddr,
    options: SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(udp_address(address, options)).await?;
    configure_socket(SockRef::from(&socket), address, options)?;
    Ok(socket)
}

/// mihomo's DIRECT listens on `udp` with an empty address, which Go binds dual-stack,
/// so one session reaches IPv4 and IPv6 targets from the same port. Send through
/// [`dual_stack_target`] so IPv4 targets use the mapped form this socket accepts.
pub(crate) async fn udp_dual_stack_with(
    address: SocketAddr,
    options: SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    let dual = (|| {
        if cfg!(target_os = "freebsd")
            && device_for(address.ip(), options).is_ok_and(|device| device.is_some())
        {
            // The socket will have the address of the interface, which has only one family.
            return Err(io::ErrorKind::Unsupported.into());
        }
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(socket2::Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        UdpSocket::from_std(socket.into())
    })();
    let socket = match dual {
        Ok(socket) => socket,
        Err(_) => UdpSocket::bind(udp_address(address, options)).await?,
    };
    configure_socket(SockRef::from(&socket), address, options)?;
    Ok(socket)
}

/// Like [`udp_dual_stack_with`], but never on the port that the client itself uses. Such a socket
/// also receives what is sent to the TUN address, so replies to a client that is gone would come
/// back here and be relayed forever. Linux does not hand out a port that an IPv4 socket has.
pub(crate) async fn udp_direct_with(
    address: SocketAddr,
    source_port: u16,
    options: SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    let socket = udp_dual_stack_with(address, options).await?;
    if cfg!(any(target_os = "linux", target_os = "android"))
        || socket.local_addr()?.port() != source_port
    {
        return Ok(socket);
    }
    // The first socket stays open meanwhile, so the system cannot choose the same port again.
    udp_dual_stack_with(address, options).await
}

pub(crate) fn dual_stack_target(socket: &UdpSocket, address: SocketAddr) -> SocketAddr {
    match (socket.local_addr(), address) {
        (Ok(SocketAddr::V6(_)), SocketAddr::V4(target)) => {
            SocketAddr::new(target.ip().to_ipv6_mapped().into(), target.port())
        }
        _ => address,
    }
}

/// 只收发一个地址族、向任意公网目标发送的 UDP 套接字。出口网卡和标记按公网地址选择。
pub(crate) fn udp_single_stack(
    ipv6: bool,
    port: u16,
    options: SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    const BUFFER_SIZE: usize = 1024 * 1024;
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    // 系统可能拒绝或缩小缓冲区，不影响使用。
    let _ = socket.set_recv_buffer_size(BUFFER_SIZE);
    let _ = socket.set_send_buffer_size(BUFFER_SIZE);
    let target = SocketAddr::new(public_address(ipv6), port);
    configure_socket(SockRef::from(&socket), target, options)?;
    let local = udp_address(target, options).ip();
    socket.bind(&SocketAddr::new(local, port).into())?;
    UdpSocket::from_std(socket.into())
}

fn public_address(ipv6: bool) -> IpAddr {
    if ipv6 {
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).into()
    } else {
        Ipv4Addr::new(1, 1, 1, 1).into()
    }
}

/// [`udp_single_stack`] 会绑定的网卡。出口网卡变化后需要重新打开套接字。
pub(crate) fn udp_interface(options: SocketOptions<'_>) -> Option<Arc<str>> {
    let configured = options
        .interface
        .filter(|name| !name.is_empty())
        .map(Arc::from)
        .or_else(default_interface);
    configured.or_else(|| interface(public_address(false)))
}

#[cfg(unix)]
mod networks;
#[cfg(unix)]
pub(crate) use networks::interface_networks;

/// 系统 IPv6 探测读取所有已配置地址。选出站接口仍只使用已启用的网卡。
pub(crate) fn configured_networks() -> io::Result<Vec<(String, IpNet)>> {
    #[cfg(unix)]
    use networks::read_networks;
    #[cfg(windows)]
    use platform::read_networks;
    read_networks(false)
}

/// Where a UDP socket for `address` is bound.
pub(crate) fn udp_address(address: SocketAddr, options: SocketOptions<'_>) -> SocketAddr {
    #[cfg(target_os = "freebsd")]
    if let Ok(Some(name)) = device_for(address.ip(), options)
        && let Ok(local) = platform::local_address(&name, address.ip())
    {
        return SocketAddr::new(local, 0);
    }
    #[cfg(not(target_os = "freebsd"))]
    let _ = options;
    if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    }
}

/// Ties an IPv4 socket to an interface, whatever the configuration says.
pub(crate) fn bind_device(socket: &SockRef<'_>, name: &str) -> io::Result<()> {
    platform::bind(socket, Ipv4Addr::UNSPECIFIED.into(), name)
}

/// The interface a socket for `address` has to use, if any. While a TUN takes over the default
/// route and no other interface is left, a socket without one would lead back into the TUN.
fn device_for(address: IpAddr, options: SocketOptions<'_>) -> io::Result<Option<Arc<str>>> {
    if !crate::dns::is_unicast(address.to_canonical()) {
        return Ok(None);
    }
    let configured = options
        .interface
        .filter(|name| !name.is_empty())
        .map(Arc::from)
        .or_else(default_interface);
    if configured.is_some() {
        return Ok(configured);
    }
    let interfaces = INTERFACES.read().unwrap();
    let Some(interfaces) = &interfaces.active else {
        return Ok(None);
    };
    match interfaces.device(address.to_canonical()) {
        Some(device) => Ok(Some(device)),
        None => Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "interface not found",
        )),
    }
}

pub(crate) fn configure_socket(
    socket: SockRef<'_>,
    address: SocketAddr,
    options: SocketOptions<'_>,
) -> io::Result<()> {
    ignore_unreachable_peers(&socket);
    if !crate::dns::is_unicast(address.ip().to_canonical()) {
        return Ok(());
    }
    platform::mark(&socket, options.mark)?;
    if let Some(name) = device_for(address.ip(), options)? {
        platform::bind(&socket, address.ip().to_canonical(), &name)?;
    }
    Ok(())
}

/// Windows reports a peer that refused a datagram as an error of the whole UDP socket, which
/// would end all other sessions on it.
pub(crate) fn ignore_unreachable_peers(socket: &SockRef<'_>) {
    #[cfg(windows)]
    platform::ignore_unreachable_peers(socket);
    #[cfg(not(windows))]
    let _ = socket;
}

/// The largest UDP payload that the route to `address` carries in one piece, if known.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn route_payload(address: SocketAddr, options: SocketOptions<'_>) -> Option<usize> {
    let socket = std::net::UdpSocket::bind(udp_address(address, options)).ok()?;
    configure_socket(SockRef::from(&socket), address, options).ok()?;
    socket.connect(address).ok()?;
    let (mtu, headers) = if address.is_ipv4() {
        (rustix::net::sockopt::ip_mtu(&socket).ok()?, 28)
    } else {
        (rustix::net::sockopt::ipv6_mtu(&socket).ok()?, 48)
    };
    (mtu as usize).checked_sub(headers)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn route_payload(_: SocketAddr, _: SocketOptions<'_>) -> Option<usize> {
    None
}

/// The interfaces that traffic of the proxy itself leaves through while a TUN takes over the
/// default route.
static INTERFACES: RwLock<Monitors> = RwLock::new(Monitors {
    devices: Vec::new(),
    active: None,
});
/// Counts the changes of the default interface.
static NETWORK: AtomicUsize = AtomicUsize::new(0);

/// Connections that outlive a change of this number may be tied to an interface that is gone.
pub(crate) fn network_generation() -> usize {
    NETWORK.load(Ordering::Relaxed)
}

struct Interfaces {
    routes: Vec<Route>,
}

/// A usable route that does not lead into the TUN or the loopback device.
struct Route {
    network: IpNet,
    device: Arc<str>,
    metric: u32,
}

pub(crate) struct Monitor {
    tun: Arc<str>,
    detect: bool,
}

/// 顶层 TUN 和具名 TUN 共用出口。只要还有监听器需要自动选路，就不能在其他监听器
/// 退出时清空路由表。每次刷新都排除全部自有网卡，避免两个 TUN 互选为出口。
struct Monitors {
    devices: Vec<(Arc<str>, bool)>,
    active: Option<Interfaces>,
}

impl Monitors {
    fn register(&mut self, tun: &Arc<str>, routes: Option<Interfaces>) {
        self.devices.push((Arc::clone(tun), routes.is_some()));
        if let Some(routes) = routes {
            self.update(routes);
        } else if let Some(active) = &mut self.active {
            active.routes.retain(|route| &route.device != tun);
        }
    }

    fn update(&mut self, mut routes: Interfaces) {
        routes
            .routes
            .retain(|route| !self.devices.iter().any(|(tun, _)| *tun == route.device));
        self.active = Some(routes);
    }

    fn unregister(&mut self, tun: &Arc<str>) {
        self.devices.retain(|(device, _)| !Arc::ptr_eq(tun, device));
        if !self.devices.iter().any(|(_, detect)| *detect) {
            self.active = None;
        }
    }
}

impl Interfaces {
    fn read(tun: &str) -> io::Result<Self> {
        let mut routes = platform::routes(tun)?;
        routes.sort_by_key(|route| (std::cmp::Reverse(route.network.prefix_len()), route.metric));
        Ok(Self { routes })
    }

    fn device(&self, address: IpAddr) -> Option<Arc<str>> {
        self.routes
            .iter()
            .find(|route| route.network.contains(&address))
            .or_else(|| {
                self.routes
                    .iter()
                    .find(|route| route.network.prefix_len() == 0)
            })
            .map(|route| Arc::clone(&route.device))
    }

    fn default_device(&self) -> Option<Arc<str>> {
        default_route(&self.routes).map(|route| Arc::clone(&route.device))
    }
}

/// 优先选 IPv4，再选度量最小的默认路由。
fn default_route(routes: &[Route]) -> Option<&Route> {
    routes
        .iter()
        .filter(|route| route.network.prefix_len() == 0)
        .min_by_key(|route| (route.network.addr().is_ipv6(), route.metric))
}

pub(crate) fn log_default_interface(name: Option<&str>) {
    match name {
        Some(name) => crate::logging::print(
            crate::config::LogLevel::Warning,
            &format!("[TUN] default interface changed by monitor, => {name}"),
        ),
        None => crate::logging::print(
            crate::config::LogLevel::Error,
            "[TUN] default interface lost by monitor",
        ),
    }
}

/// 主路由表中 IPv4 优先、度量最小的默认路由出口，排除 TUN 自身和断开的网卡。
pub(crate) fn default_interface_name(tun: &str) -> Option<String> {
    default_route(&platform::routes(tun).ok()?).map(|route| route.device.to_string())
}

impl Monitor {
    pub(crate) fn start(tun: &str, detect: bool) -> io::Result<Self> {
        let routes = detect.then(|| Interfaces::read(tun)).transpose()?;
        let tun = Arc::from(tun);
        INTERFACES.write().unwrap().register(&tun, routes);
        NETWORK.fetch_add(1, Ordering::Relaxed);
        Ok(Self { tun, detect })
    }

    pub(crate) async fn refresh(&self) {
        if !self.detect {
            return std::future::pending().await;
        }
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.reset();
        loop {
            interval.tick().await;
            let tun = self.tun.clone();
            if let Ok(Ok(interfaces)) =
                tokio::task::spawn_blocking(move || Interfaces::read(&tun)).await
            {
                let (previous, current) = {
                    let mut monitors = INTERFACES.write().unwrap();
                    let previous = monitors
                        .active
                        .as_ref()
                        .and_then(Interfaces::default_device);
                    monitors.update(interfaces);
                    let current = monitors
                        .active
                        .as_ref()
                        .and_then(Interfaces::default_device);
                    (previous, current)
                };
                if previous != current {
                    log_default_interface(current.as_deref());
                    NETWORK.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        INTERFACES.write().unwrap().unregister(&self.tun);
        NETWORK.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn uses_socket_options() -> bool {
    platform::uses_mark()
        || default_interface().is_some()
        || INTERFACES.read().unwrap().active.is_some()
}

pub(crate) fn interface(address: IpAddr) -> Option<Arc<str>> {
    let address = address.to_canonical();
    if !crate::dns::is_unicast(address) {
        return None;
    }
    INTERFACES.read().unwrap().active.as_ref()?.device(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockets_need_an_interface_while_a_tun_takes_over() {
        let route = |network: &str, device: &str| Route {
            network: network.parse().unwrap(),
            device: device.into(),
            metric: 0,
        };
        let public: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let device = |address: SocketAddr| device_for(address.ip(), SocketOptions::default());
        assert!(device(public).unwrap().is_none());

        let tun = Arc::from("tun0");
        INTERFACES.write().unwrap().register(
            &tun,
            Some(Interfaces {
                routes: vec![route("10.0.0.0/8", "lan")],
            }),
        );
        let lost = device(public);
        let loopback = device(local);
        let lan = device("10.1.2.3:53".parse().unwrap());
        INTERFACES.write().unwrap().unregister(&tun);
        assert_eq!(lost.unwrap_err().kind(), io::ErrorKind::NetworkUnreachable);
        assert!(loopback.unwrap().is_none());
        assert_eq!(lan.unwrap().as_deref(), Some("lan"));
    }

    #[test]
    fn removing_one_tun_preserves_other_monitors() {
        let mut monitors = Monitors {
            devices: Vec::new(),
            active: None,
        };
        let routes = || Interfaces {
            routes: ["tun0", "tun1", "tun2", "wan"]
                .map(|device| Route {
                    network: "0.0.0.0/0".parse().unwrap(),
                    device: device.into(),
                    metric: 0,
                })
                .into(),
        };
        let [first, second, passive] = ["tun0", "tun1", "tun2"].map(Arc::from);
        monitors.register(&first, Some(routes()));
        monitors.register(&second, Some(routes()));
        monitors.register(&passive, None);
        let check = |state: &Monitors| {
            assert_eq!(
                state.active.as_ref().unwrap().default_device().as_deref(),
                Some("wan")
            );
        };
        check(&monitors);
        monitors.update(routes());
        check(&monitors);
        monitors.unregister(&first);
        check(&monitors);
        monitors.unregister(&second);
        assert!(monitors.active.is_none());
    }

    #[test]
    fn ip4p_converts_when_enabled_and_preserves_other_addresses() {
        let encoded: SocketAddr = "[2001:0:0:0:0:1f90:7f00:1]:9".parse().unwrap();
        let plain_v6: SocketAddr = "[::1]:443".parse().unwrap();
        let plain_v4: SocketAddr = "127.0.0.1:443".parse().unwrap();

        IP4P_CONVERT.store(false, Ordering::Relaxed);
        assert_eq!(convert_ip4p(encoded), encoded);

        IP4P_CONVERT.store(true, Ordering::Relaxed);
        assert_eq!(convert_ip4p(encoded), "127.0.0.1:8080".parse().unwrap());
        assert_eq!(convert_ip4p(plain_v6), plain_v6);
        assert_eq!(convert_ip4p(plain_v4), plain_v4);
        IP4P_CONVERT.store(false, Ordering::Relaxed);
    }
}
