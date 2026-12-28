use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use socket2::{Domain, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, interval_at};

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
    if KEEP_ALIVE_DISABLED.load(Ordering::Relaxed) {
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
    #[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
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
    #[cfg(target_os = "linux")]
    if multipath
        && let Ok(socket) = Socket::new(
            domain,
            Type::STREAM,
            Some(socket2::Protocol::from(libc::IPPROTO_MPTCP)),
        )
    {
        return Ok(socket);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = multipath;
    Socket::new(domain, Type::STREAM, None)
}

#[cfg(target_os = "linux")]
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
    let socket = UdpSocket::bind(udp_address(address)).await?;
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
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(socket2::Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        UdpSocket::from_std(socket.into())
    })();
    let socket = match dual {
        Ok(socket) => socket,
        Err(_) => UdpSocket::bind(udp_address(address)).await?,
    };
    configure_socket(SockRef::from(&socket), address, options)?;
    Ok(socket)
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
    let (domain, local): (_, IpAddr) = if ipv6 {
        (Domain::IPV6, Ipv6Addr::UNSPECIFIED.into())
    } else {
        (Domain::IPV4, Ipv4Addr::UNSPECIFIED.into())
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if ipv6 {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    // 系统可能拒绝或缩小缓冲区，不影响使用。
    let _ = socket.set_recv_buffer_size(BUFFER_SIZE);
    let _ = socket.set_send_buffer_size(BUFFER_SIZE);
    configure_socket(
        SockRef::from(&socket),
        SocketAddr::new(public_address(ipv6), port),
        options,
    )?;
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
    #[cfg(target_os = "linux")]
    let configured = configured.or_else(|| interface(public_address(false)));
    configured
}

/// 已启用网卡的名称、地址和前缀。
#[cfg(unix)]
pub(crate) fn interface_networks() -> Vec<(String, ipnet::IpNet)> {
    use std::{ffi::CStr, ptr};

    // SAFETY: 地址族决定 address 实际指向的结构。
    unsafe fn read(address: *const libc::sockaddr) -> Option<IpAddr> {
        if address.is_null() {
            return None;
        }
        match i32::from(unsafe { (*address).sa_family }) {
            libc::AF_INET => {
                let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
                Some(IpAddr::from(address.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 => {
                let address = unsafe { &*address.cast::<libc::sockaddr_in6>() };
                Some(IpAddr::from(address.sin6_addr.s6_addr))
            }
            _ => None,
        }
    }

    let mut list = ptr::null_mut();
    // SAFETY: getifaddrs 成功时返回的链表由 freeifaddrs 释放。
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Vec::new();
    }
    let mut networks = Vec::new();
    let mut current = list;
    while !current.is_null() {
        // SAFETY: current 指向 getifaddrs 返回的有效节点。
        let entry = unsafe { &*current };
        current = entry.ifa_next;
        if entry.ifa_flags & libc::IFF_UP as libc::c_uint == 0 {
            continue;
        }
        // SAFETY: 两个指针由 getifaddrs 填写，可能为空。
        let (address, mask) = unsafe { (read(entry.ifa_addr), read(entry.ifa_netmask)) };
        let Some(address) = address else {
            continue;
        };
        let network = mask
            .and_then(|mask| ipnet::IpNet::with_netmask(address, mask).ok())
            .unwrap_or_else(|| address.into());
        // SAFETY: ifa_name 是以 NUL 结尾的网卡名。
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        networks.push((name.into_owned(), network));
    }
    // SAFETY: list 由上面的 getifaddrs 分配。
    unsafe { libc::freeifaddrs(list) };
    networks
}

#[cfg(not(unix))]
pub(crate) fn interface_networks() -> Vec<(String, ipnet::IpNet)> {
    Vec::new()
}

pub(crate) fn udp_address(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    }
}

pub(crate) fn configure_socket(
    socket: SockRef<'_>,
    address: SocketAddr,
    options: SocketOptions<'_>,
) -> io::Result<()> {
    if !crate::dns::is_unicast(address.ip().to_canonical()) {
        return Ok(());
    }
    let configured = options
        .interface
        .filter(|name| !name.is_empty())
        .map(Arc::from)
        .or_else(default_interface);
    #[cfg(target_os = "linux")]
    {
        let mark = match (options.mark, linux::routing_mark()) {
            (0, 0) => default_mark(),
            (0, mark) | (mark, _) => mark,
        };
        if mark != 0 {
            socket.set_mark(mark)?;
        }
        if let Some(name) = configured.or_else(|| interface(address.ip())) {
            socket.bind_device(Some(name.as_bytes()))?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        if configured.is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
    }
    Ok(())
}

/// The largest UDP payload that the route to `address` carries in one piece, if known.
#[cfg(target_os = "linux")]
pub(crate) fn route_payload(address: SocketAddr, options: SocketOptions<'_>) -> Option<usize> {
    let socket = std::net::UdpSocket::bind(udp_address(address)).ok()?;
    configure_socket(SockRef::from(&socket), address, options).ok()?;
    socket.connect(address).ok()?;
    let (mtu, headers) = if address.is_ipv4() {
        (rustix::net::sockopt::ip_mtu(&socket).ok()?, 28)
    } else {
        (rustix::net::sockopt::ipv6_mtu(&socket).ok()?, 48)
    };
    (mtu as usize).checked_sub(headers)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn route_payload(_: SocketAddr, _: SocketOptions<'_>) -> Option<usize> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn uses_socket_options() -> bool {
    default_interface().is_some()
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{
    Monitor, RoutingMark, default_interface_name, interface, ip, ip_json, uses_socket_options,
};

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        net::IpAddr,
        process::{Command, Output},
        sync::{
            Arc, RwLock,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use ipnet::IpNet;
    use serde::{Deserialize, de::DeserializeOwned};

    use super::*;

    static INTERFACES: RwLock<Option<Interfaces>> = RwLock::new(None);
    static ROUTING_MARK: AtomicU32 = AtomicU32::new(0);

    pub(crate) struct RoutingMark;

    impl RoutingMark {
        pub(crate) fn new(mark: u32) -> Self {
            ROUTING_MARK.store(mark, Ordering::Relaxed);
            Self
        }
    }

    impl Drop for RoutingMark {
        fn drop(&mut self) {
            ROUTING_MARK.store(0, Ordering::Relaxed);
        }
    }

    pub(super) fn routing_mark() -> u32 {
        ROUTING_MARK.load(Ordering::Relaxed)
    }

    pub(crate) struct Monitor {
        tun: String,
    }

    struct Interfaces {
        routes: Vec<Route>,
    }

    struct Route {
        network: IpNet,
        device: Arc<str>,
        metric: u32,
    }

    #[derive(Deserialize)]
    struct IpRoute {
        dst: String,
        dev: Option<String>,
        #[serde(default)]
        metric: u32,
        #[serde(default)]
        flags: Vec<String>,
    }

    pub(crate) fn ip(family: &str, arguments: &[&str]) -> io::Result<()> {
        let output = Command::new("ip").arg(family).args(arguments).output()?;
        if !output.status.success() {
            return Err(ip_error(family, arguments, &output));
        }
        Ok(())
    }

    pub(crate) fn ip_json<T: DeserializeOwned>(
        family: &str,
        arguments: &[&str],
    ) -> io::Result<Vec<T>> {
        let output = Command::new("ip")
            .args([family, "-j"])
            .args(arguments)
            .env("LC_ALL", "C")
            .output()?;
        if output.status.success() {
            return serde_json::from_slice(&output.stdout).map_err(io::Error::other);
        }
        if arguments.starts_with(&["route", "show"])
            && String::from_utf8_lossy(&output.stderr).contains("FIB table does not exist")
        {
            return Ok(Vec::new());
        }
        Err(ip_error(family, arguments, &output))
    }

    fn ip_error(family: &str, arguments: &[&str], output: &Output) -> io::Error {
        io::Error::other(format!(
            "ip {family} {}: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    impl Interfaces {
        fn read(tun: &str) -> io::Result<Self> {
            let mut routes = Vec::new();
            for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
                for route in ip_json::<IpRoute>(family, &["route", "show", "table", "main"])? {
                    let Some(device) = route.dev else { continue };
                    if device == tun
                        || device == "lo"
                        || route.flags.iter().any(|flag| flag == "linkdown")
                    {
                        continue;
                    }
                    let network = if route.dst == "default" {
                        default.parse().ok()
                    } else {
                        route
                            .dst
                            .parse()
                            .ok()
                            .or_else(|| route.dst.parse::<IpAddr>().ok().map(IpNet::from))
                    };
                    if let Some(network) = network {
                        routes.push(Route {
                            network,
                            device: device.into(),
                            metric: route.metric,
                        });
                    }
                }
            }
            routes
                .sort_by_key(|route| (std::cmp::Reverse(route.network.prefix_len()), route.metric));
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
    }

    /// 主路由表中 IPv4 优先、度量最小的默认路由出口，排除 TUN 自身和断开的网卡。
    pub(crate) fn default_interface_name(tun: &str) -> Option<String> {
        ["-4", "-6"].into_iter().find_map(|family| {
            ip_json::<IpRoute>(family, &["route", "show", "table", "main", "default"])
                .ok()?
                .into_iter()
                .filter(|route| route.dst == "default")
                .filter(|route| !route.flags.iter().any(|flag| flag == "linkdown"))
                .filter_map(|route| Some((route.metric, route.dev?)))
                .filter(|(_, device)| device != tun)
                .min_by_key(|(metric, _)| *metric)
                .map(|(_, device)| device)
        })
    }

    impl Monitor {
        pub(crate) fn start(tun: String) -> io::Result<Self> {
            let interfaces = Interfaces::read(&tun)?;
            *INTERFACES.write().unwrap() = Some(interfaces);
            Ok(Self { tun })
        }

        pub(crate) async fn refresh(&self) {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.reset();
            loop {
                interval.tick().await;
                let tun = self.tun.clone();
                if let Ok(Ok(interfaces)) =
                    tokio::task::spawn_blocking(move || Interfaces::read(&tun)).await
                {
                    *INTERFACES.write().unwrap() = Some(interfaces);
                }
            }
        }
    }

    impl Drop for Monitor {
        fn drop(&mut self) {
            *INTERFACES.write().unwrap() = None;
        }
    }

    pub(crate) fn uses_socket_options() -> bool {
        routing_mark() != 0
            || default_mark() != 0
            || default_interface().is_some()
            || INTERFACES.read().unwrap().is_some()
    }

    pub(crate) fn interface(address: IpAddr) -> Option<Arc<str>> {
        let address = address.to_canonical();
        if !crate::dns::is_unicast(address) {
            return None;
        }
        INTERFACES.read().unwrap().as_ref()?.device(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
