//! 直连出站的回环检测。
//!
//! 每个直连实例记录自己发起的 TCP 本地地址和 UDP 本地端口。入站连接的来源与
//! 同一实例的记录相同时，说明该实例的出站连回了本进程，拒绝再次直连以免形成
//! 环路。环境变量 `DISABLE_LOOPBACK_DETECTOR` 按 Go `strconv.ParseBool` 的规则
//! 解析，为真时关闭检测。

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, LazyLock, Mutex},
};

static DISABLED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("DISABLE_LOOPBACK_DETECTOR")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
});

#[derive(Default)]
pub(crate) struct Detector {
    connections: Mutex<HashSet<SocketAddr>>,
    // 同一端口可能同时被 IPv4 和 IPv6 套接字占用，按引用计数删除。
    ports: Mutex<HashMap<u16, usize>>,
}

/// 登记的生命周期与出站套接字一致，释放时撤销登记。
pub(crate) struct Registration {
    detector: Arc<Detector>,
    key: Key,
}

enum Key {
    Connection(SocketAddr),
    Port(u16),
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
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
    ) -> Option<Registration> {
        let local = canonical(local.ok()?);
        self.connections.lock().unwrap().insert(local);
        Some(Registration {
            detector: Arc::clone(self),
            key: Key::Connection(local),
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

    pub(crate) fn check_connection(&self, source: SocketAddr, target: &str) -> io::Result<()> {
        if self
            .connections
            .lock()
            .unwrap()
            .contains(&canonical(source))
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
            Key::Connection(address) => {
                self.detector.connections.lock().unwrap().remove(&address);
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
        let registration = detector.register_connection(Ok(local)).unwrap();
        assert!(detector.check_connection(mapped, "t").is_err());
        assert!(
            detector
                .check_connection("127.0.0.1:40001".parse().unwrap(), "t")
                .is_ok()
        );
        drop(registration);
        assert!(detector.check_connection(local, "t").is_ok());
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
