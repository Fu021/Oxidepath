use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(15);

static TCP_CONCURRENT: AtomicBool = AtomicBool::new(false);
static KEEP_ALIVE_IDLE: AtomicI64 = AtomicI64::new(0);
static KEEP_ALIVE_INTERVAL: AtomicI64 = AtomicI64::new(0);
static KEEP_ALIVE_DISABLED: AtomicBool = AtomicBool::new(false);
static DEFAULT_MARK: AtomicU32 = AtomicU32::new(0);
static DEFAULT_INTERFACE: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// Process-wide dialing defaults taken from the top-level configuration.
#[derive(Clone, Default)]
pub(crate) struct Defaults {
    pub(crate) tcp_concurrent: bool,
    pub(crate) keep_alive_idle: i64,
    pub(crate) keep_alive_interval: i64,
    pub(crate) disable_keep_alive: bool,
    pub(crate) interface: String,
    pub(crate) routing_mark: i64,
}

pub(crate) fn configure(defaults: &Defaults) {
    set_tcp_concurrent(defaults.tcp_concurrent);
    KEEP_ALIVE_IDLE.store(defaults.keep_alive_idle, Ordering::Relaxed);
    KEEP_ALIVE_INTERVAL.store(defaults.keep_alive_interval, Ordering::Relaxed);
    KEEP_ALIVE_DISABLED.store(defaults.disable_keep_alive, Ordering::Relaxed);
    set_default_interface(&defaults.interface);
    // mihomo stores the mark as a 32-bit integer.
    DEFAULT_MARK.store(defaults.routing_mark as u32, Ordering::Relaxed);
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
    let addresses = if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(address.to_canonical(), port)]);
    } else if uses_socket_options() {
        crate::dns::lookup_system(host, ipv6)
            .await
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()
    } else {
        tokio::net::lookup_host((host, port))
            .await?
            .map(|address| SocketAddr::new(address.ip().to_canonical(), address.port()))
            .filter(|address| ipv6 || address.is_ipv4())
            .collect()
    };
    Ok(addresses)
}

pub(crate) async fn connect(
    addresses: &[SocketAddr],
    interface: Option<&str>,
) -> io::Result<TcpStream> {
    let stream = if addresses.len() > 1 && TCP_CONCURRENT.load(Ordering::Relaxed) {
        let mut attempts = addresses
            .iter()
            .map(|address| connect_one(*address, interface))
            .collect::<FuturesUnordered<_>>();
        let mut error = io::ErrorKind::AddrNotAvailable.into();
        loop {
            match attempts.next().await {
                Some(Ok(stream)) => break stream,
                Some(Err(failure)) => error = failure,
                None => return Err(error),
            }
        }
    } else if interface.is_none() && !uses_socket_options() {
        TcpStream::connect(addresses).await?
    } else {
        let mut error = io::ErrorKind::AddrNotAvailable.into();
        let mut connected = None;
        for address in addresses {
            match connect_one(*address, interface).await {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(failure) => error = failure,
            }
        }
        connected.ok_or(error)?
    };
    keep_alive(SockRef::from(&stream));
    Ok(stream)
}

async fn connect_one(address: SocketAddr, interface: Option<&str>) -> io::Result<TcpStream> {
    if interface.is_none() && !uses_socket_options() {
        return TcpStream::connect(address).await;
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_interface(SockRef::from(&socket), address, interface)?;
    socket.connect(address).await
}

pub(crate) async fn udp(address: SocketAddr, interface: Option<&str>) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(udp_address(address)).await?;
    bind_interface(SockRef::from(&socket), address, interface)?;
    Ok(socket)
}

pub(crate) fn udp_address(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    }
}

pub(crate) fn bind_interface(
    socket: SockRef<'_>,
    address: SocketAddr,
    explicit: Option<&str>,
) -> io::Result<()> {
    if !crate::dns::is_unicast(address.ip().to_canonical()) {
        return Ok(());
    }
    let configured = explicit
        .filter(|name| !name.is_empty())
        .map(Arc::from)
        .or_else(default_interface);
    #[cfg(target_os = "linux")]
    {
        let mark = match linux::routing_mark() {
            0 => default_mark(),
            mark => mark,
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

#[cfg(not(target_os = "linux"))]
pub(crate) fn uses_socket_options() -> bool {
    default_interface().is_some()
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{Monitor, RoutingMark, interface, ip, ip_json, uses_socket_options};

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
