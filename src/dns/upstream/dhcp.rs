//! `dhcp://网卡`：在指定网卡上广播 DHCPv4 DISCOVER，用 OFFER 中的 DNS 服务器查询。
//!
//! 与 mihomo 相同，网卡地址每 20 秒检查一次，地址变化或获取结果超过一小时后重新
//! 发现。同一时间只进行一次发现，最长等待一分钟；查询在发现期间等待，超过查询
//! 期限即失败。得到的服务器经该网卡发送 UDP 查询，若存在同名出站则改用该出站。

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::watch,
    time::{Instant, timeout},
};

const INTERFACE_TTL: Duration = Duration::from_secs(20);
const DHCP_TTL: Duration = Duration::from_secs(3600);
const DHCP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    interface_expires: Option<Instant>,
    servers_expire: Option<Instant>,
    address: Option<Ipv4Addr>,
    pending: Option<watch::Receiver<bool>>,
    servers: Option<Vec<SocketAddr>>,
    error: Option<(io::ErrorKind, String)>,
}

pub(crate) struct DhcpServer {
    pub(super) interface: String,
    state: Arc<Mutex<State>>,
}

impl PartialEq for DhcpServer {
    fn eq(&self, other: &Self) -> bool {
        self.interface == other.interface
    }
}

impl Eq for DhcpServer {}

impl DhcpServer {
    pub(super) fn new(interface: &str) -> Self {
        Self {
            interface: interface.to_owned(),
            state: Arc::default(),
        }
    }

    /// 返回当前的 DNS 服务器地址。与 mihomo 一样，已有结果和最近的错误同时存在时
    /// 返回错误。
    pub(super) async fn servers(&self) -> io::Result<Vec<SocketAddr>> {
        {
            let mut state = self.state.lock().unwrap();
            match self.invalidate(&mut state) {
                Err(error) => state.error = Some((error.kind(), error.to_string())),
                Ok(true) => {
                    let (sender, receiver) = watch::channel(false);
                    state.pending = Some(receiver);
                    let shared = Arc::clone(&self.state);
                    let interface = self.interface.clone();
                    tokio::spawn(async move {
                        let result = timeout(DHCP_TIMEOUT, discover(&interface))
                            .await
                            .unwrap_or_else(|_| {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "DHCP not responding",
                                ))
                            });
                        let mut state = shared.lock().unwrap();
                        state.pending = None;
                        match result {
                            Ok(servers) => {
                                state.servers = Some(servers);
                                state.error = None;
                            }
                            Err(error) => {
                                state.servers = None;
                                state.error = Some((error.kind(), error.to_string()));
                            }
                        }
                        drop(state);
                        let _ = sender.send(true);
                    });
                }
                Ok(false) => {}
            }
        }
        loop {
            let (servers, error, pending) = {
                let state = self.state.lock().unwrap();
                (
                    state.servers.clone(),
                    state.error.clone(),
                    state.pending.clone(),
                )
            };
            if let Some((kind, message)) = error {
                return Err(io::Error::new(kind, message));
            }
            if let Some(servers) = servers {
                return Ok(servers);
            }
            let Some(mut pending) = pending else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS option not found",
                ));
            };
            let _ = pending.wait_for(|done| *done).await;
        }
    }

    fn invalidate(&self, state: &mut State) -> io::Result<bool> {
        let now = Instant::now();
        if state.interface_expires.is_some_and(|expires| now < expires) {
            return Ok(false);
        }
        state.interface_expires = Some(now + INTERFACE_TTL);
        let address = interface::ipv4(&self.interface)?;
        if state.servers_expire.is_some_and(|expires| now < expires)
            && state.address == Some(address)
        {
            return Ok(false);
        }
        state.servers_expire = Some(now + DHCP_TTL);
        state.address = Some(address);
        Ok(state.pending.is_none())
    }
}

const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

fn discovery(transaction: [u8; 4], hardware: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 236];
    packet[..4].copy_from_slice(&[1, 1, hardware.len().min(16) as u8, 0]);
    packet[4..8].copy_from_slice(&transaction);
    // 请求服务器以广播回复。
    packet[10] = 0x80;
    let length = hardware.len().min(16);
    packet[28..28 + length].copy_from_slice(&hardware[..length]);
    packet.extend_from_slice(&MAGIC);
    // 选项按代码排序：报文类型 DISCOVER，参数请求：子网掩码、路由器、域名、DNS。
    packet.extend_from_slice(&[53, 1, 1, 55, 4, 1, 3, 15, 6, 255]);
    // BOOTP 报文最短 300 字节。
    packet.resize(packet.len().max(300), 0);
    packet
}

enum Offer {
    Ignored,
    Servers(Vec<SocketAddr>),
    Empty,
}

fn parse_offer(packet: &[u8], transaction: [u8; 4]) -> Offer {
    if packet.len() < 240 || packet[236..240] != MAGIC || packet[4..8] != transaction {
        return Offer::Ignored;
    }
    let mut message_type = None;
    let mut servers = Vec::new();
    let mut options = &packet[240..];
    while let [code, rest @ ..] = options {
        match code {
            0 => options = rest,
            255 => break,
            _ => {
                let Some((&size, rest)) = rest.split_first() else {
                    return Offer::Ignored;
                };
                let Some((value, rest)) = rest.split_at_checked(usize::from(size)) else {
                    return Offer::Ignored;
                };
                match code {
                    53 if size == 1 => message_type = Some(value[0]),
                    6 => servers.extend(
                        value
                            .chunks_exact(4)
                            .map(|ip| SocketAddr::from(([ip[0], ip[1], ip[2], ip[3]], 53))),
                    ),
                    _ => {}
                }
                options = rest;
            }
        }
    }
    match message_type {
        Some(2) if servers.is_empty() => Offer::Empty,
        Some(2) => Offer::Servers(servers),
        _ => Offer::Ignored,
    }
}

async fn discover(name: &str) -> io::Result<Vec<SocketAddr>> {
    let hardware = interface::hardware(name)?;
    let socket = interface::dhcp_socket(name)?;
    let transaction: [u8; 4] = rand::random();
    socket
        .send_to(
            &discovery(transaction, &hardware),
            SocketAddr::from((Ipv4Addr::BROADCAST, 67)),
        )
        .await?;
    let mut buffer = vec![0; 1500];
    loop {
        let size = socket.recv(&mut buffer).await?;
        match parse_offer(&buffer[..size], transaction) {
            Offer::Ignored => {}
            Offer::Servers(servers) => return Ok(servers),
            Offer::Empty => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS option not found",
                ));
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod interface {
    use std::{ffi::CStr, io, net::Ipv4Addr};

    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use tokio::net::UdpSocket;

    fn with_addresses<T>(
        name: &str,
        mut visit: impl FnMut(&libc::ifaddrs) -> Option<T>,
    ) -> io::Result<Option<T>> {
        let mut list = std::ptr::null_mut();
        // SAFETY: getifaddrs 成功时返回的链表由 freeifaddrs 释放。
        if unsafe { libc::getifaddrs(&mut list) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = false;
        let mut result = None;
        let mut current = list;
        while !current.is_null() {
            // SAFETY: current 指向 getifaddrs 返回的有效节点。
            let entry = unsafe { &*current };
            current = entry.ifa_next;
            // SAFETY: ifa_name 是以 NUL 结尾的网卡名。
            if unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() != name.as_bytes() {
                continue;
            }
            found = true;
            if result.is_none() {
                result = visit(entry);
            }
        }
        // SAFETY: list 由上面的 getifaddrs 分配。
        unsafe { libc::freeifaddrs(list) };
        if !found {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface {name} not found"),
            ));
        }
        Ok(result)
    }

    pub(super) fn ipv4(name: &str) -> io::Result<Ipv4Addr> {
        with_addresses(name, |entry| {
            let address = entry.ifa_addr;
            // SAFETY: 地址族为 AF_INET 时 ifa_addr 指向 sockaddr_in。
            (!address.is_null() && i32::from(unsafe { (*address).sa_family }) == libc::AF_INET)
                .then(|| {
                    let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
                    Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr))
                })
        })?
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no IPv4 address"))
    }

    pub(super) fn hardware(name: &str) -> io::Result<Vec<u8>> {
        Ok(with_addresses(name, |entry| {
            let address = entry.ifa_addr;
            // SAFETY: 地址族为 AF_PACKET 时 ifa_addr 指向 sockaddr_ll。
            (!address.is_null() && i32::from(unsafe { (*address).sa_family }) == libc::AF_PACKET)
                .then(|| {
                    let link = unsafe { &*address.cast::<libc::sockaddr_ll>() };
                    link.sll_addr[..usize::from(link.sll_halen).min(8)].to_vec()
                })
        })?
        .unwrap_or_default())
    }

    /// 绑定网卡和 255.255.255.255:68，才能收到服务器广播的 OFFER。
    pub(super) fn dhcp_socket(name: &str) -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_broadcast(true)?;
        socket.bind_device(Some(name.as_bytes()))?;
        socket.set_nonblocking(true)?;
        socket.bind(&SockAddr::from(std::net::SocketAddr::from((
            Ipv4Addr::BROADCAST,
            68,
        ))))?;
        UdpSocket::from_std(socket.into())
    }
}

#[cfg(not(target_os = "linux"))]
mod interface {
    use std::{io, net::Ipv4Addr};

    use tokio::net::UdpSocket;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "DHCP DNS is only supported on Linux",
        )
    }

    pub(super) fn ipv4(_: &str) -> io::Result<Ipv4Addr> {
        Err(unsupported())
    }

    pub(super) fn hardware(_: &str) -> io::Result<Vec<u8>> {
        Err(unsupported())
    }

    pub(super) fn dhcp_socket(_: &str) -> io::Result<UdpSocket> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(transaction: [u8; 4], options: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 236];
        packet[0] = 2;
        packet[4..8].copy_from_slice(&transaction);
        packet.extend_from_slice(&MAGIC);
        packet.extend_from_slice(options);
        packet
    }

    #[test]
    fn discovery_matches_bootp_layout() {
        let packet = discovery([1, 2, 3, 4], &[0xaa; 6]);
        assert_eq!(packet.len(), 300);
        assert_eq!(&packet[..3], &[1, 1, 6]);
        assert_eq!(&packet[28..34], &[0xaa; 6]);
        assert_eq!(&packet[240..250], &[53, 1, 1, 55, 4, 1, 3, 15, 6, 255]);
    }

    #[test]
    fn offers_select_dns_servers() {
        let id = [9, 9, 9, 9];
        let servers = [53, 1, 2, 0, 6, 8, 10, 0, 0, 1, 10, 0, 0, 2, 255];
        assert!(matches!(
            parse_offer(&reply(id, &servers), id),
            Offer::Servers(list) if list.len() == 2
        ));
        assert!(matches!(
            parse_offer(&reply([0; 4], &servers), id),
            Offer::Ignored
        ));
        assert!(matches!(
            parse_offer(&reply(id, &[53, 1, 5, 6, 4, 1, 1, 1, 1]), id),
            Offer::Ignored
        ));
        assert!(matches!(
            parse_offer(&reply(id, &[53, 1, 2, 255]), id),
            Offer::Empty
        ));
    }
}
