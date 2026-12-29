//! 直连出站的回环检测。
//!
//! 每个直连实例记录自己发起的 TCP 连接两端和 UDP 本地端口。入站连接与同一实例
//! 的记录相同时拒绝再次直连，以免形成环路。环境变量 `DISABLE_LOOPBACK_DETECTOR`
//! 按 Go `strconv.ParseBool` 的规则解析，为真时关闭检测。

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{Arc, LazyLock, Mutex},
};

static DISABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("DISABLE_LOOPBACK_DETECTOR")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
});

#[derive(Default)]
pub(crate) struct Detector {
    // 按来源排序，透明入站没有可靠的监听地址时也能按来源查找。
    connections: Mutex<BTreeMap<Connection, usize>>,
    // 同一端口可能同时被 IPv4 和 IPv6 套接字占用，按引用计数删除。
    ports: Mutex<HashMap<u16, usize>>,
}

/// 登记的生命周期与出站套接字一致，释放时撤销登记。
pub(crate) struct Registration {
    detector: Arc<Detector>,
    key: Key,
}

enum Key {
    Connection(Connection),
    Port(u16),
}

// 将 IPv4 统一成映射地址，和原来的匹配规则一样忽略 IPv6 流标签和作用域。
type Endpoint = (Ipv6Addr, u16);

fn endpoint(address: SocketAddr) -> Endpoint {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    (ip, address.port())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Connection {
    source: Endpoint,
    destination: Option<Endpoint>,
}

impl Connection {
    pub(crate) fn new(source: SocketAddr, destination: Option<SocketAddr>) -> Self {
        Self {
            source: endpoint(source),
            destination: destination.map(endpoint),
        }
    }
}

const REJECTION: &str = "reject loopback connection to: ";

fn rejected(target: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{REJECTION}{target}"),
    )
}

/// 判断拨号是否因回环而被拒绝。错误可能已经过出站包装，因此按文本识别。
pub(crate) fn is_rejection(error: &io::Error) -> bool {
    error.to_string().contains(REJECTION)
}

/// 判断地址是否属于本机网卡。能绑定说明地址已配置在本机接口上。
fn is_local(address: IpAddr) -> bool {
    UdpSocket::bind(SocketAddr::new(address, 0)).is_ok()
}

impl Detector {
    pub(crate) fn new() -> Option<Arc<Self>> {
        (!*DISABLED).then(Arc::default)
    }

    pub(crate) fn register_connection(
        self: &Arc<Self>,
        local: io::Result<SocketAddr>,
        peer: io::Result<SocketAddr>,
    ) -> Option<Registration> {
        let connection = Connection::new(local.ok()?, peer.ok());
        let mut connections = self.connections.lock().unwrap();
        *connections.entry(connection).or_default() += 1;
        Some(Registration {
            detector: Arc::clone(self),
            key: Key::Connection(connection),
        })
    }

    pub(crate) fn register_port(
        self: &Arc<Self>,
        local: io::Result<SocketAddr>,
    ) -> Option<Registration> {
        let port = local.ok()?.port();
        *self.ports.lock().unwrap().entry(port).or_default() += 1;
        Some(Registration {
            detector: Arc::clone(self),
            key: Key::Port(port),
        })
    }

    pub(crate) fn check_connection(&self, incoming: Connection, target: &str) -> io::Result<()> {
        let connections = self.connections.lock().unwrap();
        // 内核允许多个 TCP 连接共享一个临时端口。若入站监听地址或出站对端
        // 不可知，仍按来源保守拒绝。未知对端（None）排在同一来源的首位。
        let start = Connection {
            destination: None,
            ..incoming
        };
        if let Some((first, _)) = connections.range(start..).next()
            && first.source == incoming.source
            && (first.destination.is_none()
                || incoming.destination.is_none()
                || *first == incoming
                || connections.contains_key(&incoming))
        {
            return Err(rejected(target));
        }
        Ok(())
    }

    pub(crate) fn check_packet(&self, source: SocketAddr, target: &str) -> io::Result<()> {
        if !self.ports.lock().unwrap().contains_key(&source.port()) {
            return Ok(());
        }
        let address = source.ip().to_canonical();
        if address.is_loopback() || is_local(address) {
            return Err(rejected(target));
        }
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        match self.key {
            Key::Connection(connection) => {
                let mut connections = self.detector.connections.lock().unwrap();
                if let Some(count) = connections.get_mut(&connection) {
                    *count -= 1;
                    if *count == 0 {
                        connections.remove(&connection);
                    }
                }
            }
            Key::Port(port) => {
                let mut ports = self.detector.ports.lock().unwrap();
                if let Some(count) = ports.get_mut(&port) {
                    *count -= 1;
                    if *count == 0 {
                        ports.remove(&port);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations_expire_with_their_socket() {
        let detector = Arc::new(Detector::default());
        let local: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:40000".parse().unwrap();
        let peer = "127.0.0.1:7890".parse().unwrap();
        let mapped_peer = "[::ffff:127.0.0.1]:7890".parse().unwrap();
        let registration = detector.register_connection(Ok(local), Ok(peer)).unwrap();
        let incoming = Connection::new(mapped, Some(mapped_peer));
        assert!(detector.check_connection(incoming, "t").is_err());
        assert!(
            detector
                .check_connection(
                    Connection::new("127.0.0.1:40001".parse().unwrap(), Some(peer)),
                    "t"
                )
                .is_ok()
        );
        drop(registration);
        assert!(detector.check_connection(incoming, "t").is_ok());
    }

    #[test]
    fn tcp_port_reuse_matches_both_endpoints_until_the_last_registration_expires() {
        let detector = Arc::new(Detector::default());
        let local = "127.0.0.1:40000".parse().unwrap();
        let first = "127.0.0.1:7890".parse().unwrap();
        let second = "127.0.0.1:7891".parse().unwrap();
        let third = "127.0.0.2:7890".parse().unwrap();
        let register = |peer| detector.register_connection(Ok(local), Ok(peer)).unwrap();
        let blocked = |peer| {
            detector
                .check_connection(Connection::new(local, peer), "t")
                .is_err()
        };
        let first_one = register(first);
        assert!(!blocked(Some(second)));
        assert!(!blocked(Some(third)));
        let first_two = register(first);
        let other = register(second);
        drop(first_one);
        assert!(blocked(Some(first)));
        assert!(blocked(Some(second)));
        assert!(blocked(None));
        drop(first_two);
        assert!(!blocked(Some(first)));
        assert!(blocked(Some(second)));
        assert!(blocked(None));
        let unknown = detector
            .register_connection(Ok(local), Err(io::ErrorKind::NotConnected.into()))
            .unwrap();
        assert!(blocked(Some(first)));
        drop(unknown);
        assert!(!blocked(Some(first)));
        drop(other);
        assert!(!blocked(None));
    }

    #[test]
    fn packets_match_local_sources_by_port() {
        let detector = Arc::new(Detector::default());
        let first = detector
            .register_port(Ok("0.0.0.0:40002".parse().unwrap()))
            .unwrap();
        let second = detector
            .register_port(Ok("[::]:40002".parse().unwrap()))
            .unwrap();
        assert!(
            detector
                .check_packet("127.0.0.1:40002".parse().unwrap(), "t")
                .is_err()
        );
        assert!(
            detector
                .check_packet("192.0.2.1:40002".parse().unwrap(), "t")
                .is_ok()
        );
        drop(first);
        assert!(
            detector
                .check_packet("[::1]:40002".parse().unwrap(), "t")
                .is_err()
        );
        drop(second);
        assert!(
            detector
                .check_packet("127.0.0.1:40002".parse().unwrap(), "t")
                .is_ok()
        );
    }
}
