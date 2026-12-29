//! 请求默认网关把一个外部 UDP 端口映射到本机，依次使用 NAT-PMP（RFC 6886）、
//! PCP（RFC 6887）和 UPnP IGD。映射得到的地址与 STUN 观测到的地址一起告知对端。
use crate::egress::{self, SocketOptions};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::{timeout, timeout_at},
};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod bsd;

const PORT: u16 = 5351;
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
/// 网关就在本地网络，无应答即视为不支持。
const SERVICE_TIMEOUT: Duration = Duration::from_millis(250);
const HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const LIFETIME: u32 = 7200;
const MAX_DOCUMENT: u64 = 256 * 1024;
/// 只有新版 IGD 支持自动选择端口，其余由我们逐个尝试。
const PORT_ATTEMPTS: usize = 5;

#[derive(Debug, Clone, PartialEq)]
enum Service {
    Pmp,
    Pcp { nonce: [u8; 12] },
    Upnp(Control),
}

/// UPnP 服务的控制地址与类型。
#[derive(Debug, Clone, PartialEq)]
struct Control {
    address: SocketAddrV4,
    path: String,
    service: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Mapping {
    service: Service,
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    pub(super) external: SocketAddrV4,
    pub(super) renew_at: Instant,
}

impl Mapping {
    fn new(
        service: Service,
        gateway: Ipv4Addr,
        local: SocketAddrV4,
        external: SocketAddrV4,
        lifetime: u32,
    ) -> Self {
        Self {
            service,
            gateway,
            local,
            external,
            renew_at: Instant::now() + Duration::from_secs(u64::from(lifetime.max(120)) / 2),
        }
    }

    /// 网关和本机端口都没有变化，只需续期。
    pub(super) fn serves(&self, gateway: Ipv4Addr, local: SocketAddrV4) -> bool {
        self.gateway == gateway && self.local == local
    }

    /// 尽力通知网关收回映射，没有应答也会按期失效。
    pub(super) async fn release(self, interface: Option<&str>) {
        match &self.service {
            Service::Pmp => {
                let request = pmp_request(self.local.port(), 0, 0);
                let _ = send(self.gateway, interface, &request).await;
            }
            Service::Pcp { nonce } => {
                let request = pcp_request(self.local, self.external, 0, nonce);
                let _ = send(self.gateway, interface, &request).await;
            }
            Service::Upnp(control) => {
                let port = self.external.port().to_string();
                let arguments = [
                    ("NewRemoteHost", ""),
                    ("NewExternalPort", &port),
                    ("NewProtocol", "UDP"),
                ];
                let _ = control
                    .call("DeletePortMapping", &arguments, interface)
                    .await;
            }
        }
    }
}

fn options(interface: Option<&str>) -> SocketOptions<'_> {
    SocketOptions {
        interface,
        ..SocketOptions::default()
    }
}

async fn open(gateway: Ipv4Addr, interface: Option<&str>) -> io::Result<UdpSocket> {
    egress::udp_with((gateway, PORT).into(), options(interface)).await
}

async fn send(gateway: Ipv4Addr, interface: Option<&str>, request: &[u8]) -> io::Result<()> {
    let socket = open(gateway, interface).await?;
    socket.send_to(request, (gateway, PORT)).await?;
    Ok(())
}

/// 通往 IPv4 外网的网关和本机在该网络上的地址。
pub(super) fn gateway(interface: Option<&str>) -> Option<(Ipv4Addr, Ipv4Addr)> {
    #[cfg(windows)]
    let (name, gateway) = adapter_gateway(interface)?;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let (name, gateway) = bsd::default_route(interface)?;
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    let (name, gateway) = default_route(&routes, interface)?;
    // 公网地址上的网关不会提供端口映射。
    if !gateway.is_private() && !gateway.is_link_local() && !shared(gateway) {
        return None;
    }
    let networks = egress::interface_networks();
    let mut own = networks
        .iter()
        .filter(|(interface, _)| *interface == name)
        .filter_map(|(_, network)| match network {
            ipnet::IpNet::V4(network) => Some(network),
            ipnet::IpNet::V6(_) => None,
        });
    let first = own.clone().next()?.addr();
    let local = own
        .find(|network| network.contains(&gateway))
        .map_or(first, |network| network.addr());
    Some((gateway, local))
}

fn shared(address: Ipv4Addr) -> bool {
    address.octets()[0] == 100 && address.octets()[1] & 0xc0 == 64
}

#[cfg(windows)]
fn adapter_gateway(interface: Option<&str>) -> Option<(String, Ipv4Addr)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST,
    };
    let name = match interface {
        Some(name) => name.to_owned(),
        None => egress::default_interface_name("")?,
    };
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_SKIP_MULTICAST;
    let mut gateway = None;
    egress::adapters(flags, |adapter| {
        if gateway.is_some() || egress::adapter_name(adapter) != name {
            return;
        }
        let mut current = adapter.FirstGatewayAddress;
        // SAFETY: the addresses are linked inside the adapter list. A socket address has the
        // size that its family requires.
        while let Some(entry) = unsafe { current.as_ref() } {
            current = entry.Next;
            if let Some(IpAddr::V4(address)) =
                unsafe { egress::socket_address(entry.Address.lpSockaddr.cast()) }
            {
                gateway = Some(address);
                break;
            }
        }
    })
    .ok()?;
    Some((name, gateway?))
}

#[cfg_attr(
    any(windows, target_os = "macos", target_os = "freebsd"),
    allow(dead_code)
)]
fn default_route(routes: &str, interface: Option<&str>) -> Option<(String, Ipv4Addr)> {
    const GATEWAY: u16 = 2;
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let name = fields.next()?;
            let hex = |field: Option<&str>| u32::from_str_radix(field?, 16).ok();
            let destination = hex(fields.next())?;
            let gateway = hex(fields.next())?;
            let flags = hex(fields.next())? as u16;
            let metric: u32 = fields.nth(2)?.parse().ok()?;
            let mask = hex(fields.next())?;
            (destination == 0
                && mask == 0
                && flags & GATEWAY != 0
                && interface.is_none_or(|only| only == name))
            // 内核按本机字节序输出网络序的地址。
            .then(|| (metric, name, Ipv4Addr::from(gateway.to_ne_bytes())))
        })
        .min_by_key(|(metric, ..)| *metric)
        .map(|(_, name, gateway)| (name.to_owned(), gateway))
}

/// 建立映射，或续期 `previous`。
pub(super) async fn map(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    previous: Option<Mapping>,
    interface: Option<&str>,
) -> Option<Mapping> {
    let wanted = previous.as_ref().map(|mapping| mapping.external);
    if let Some(mapping) = pinhole(gateway, local, previous.as_ref(), interface)
        .await
        .ok()
        .flatten()
    {
        return Some(mapping);
    }
    let control = match previous.map(|mapping| mapping.service) {
        Some(Service::Upnp(control)) => Some(control),
        _ => None,
    };
    if let Some(control) = control
        && let Some(mapping) = control.map(gateway, local, wanted, interface).await
    {
        return Some(mapping);
    }
    for location in discover(gateway, interface).await.ok()? {
        let Some(control) = describe(&location, gateway, interface).await else {
            continue;
        };
        if let Some(mapping) = control.map(gateway, local, wanted, interface).await {
            return Some(mapping);
        }
    }
    None
}

// ---- NAT-PMP 与 PCP ----

/// 两种协议共用端口，同时询问，优先采用 NAT-PMP。
async fn pinhole(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    previous: Option<&Mapping>,
    interface: Option<&str>,
) -> io::Result<Option<Mapping>> {
    let wanted = previous.map_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), |mapping| {
        mapping.external
    });
    let nonce = match previous.map(|mapping| &mapping.service) {
        // 续期须使用原来的随机数，否则网关会当作他人的映射。
        Some(Service::Pcp { nonce }) => *nonce,
        _ => rand::random(),
    };
    let socket = open(gateway, interface).await?;
    let target = SocketAddr::from((gateway, PORT));
    socket.send_to(&[0, 0], target).await?;
    socket
        .send_to(&pmp_request(local.port(), wanted.port(), LIFETIME), target)
        .await?;
    socket
        .send_to(&pcp_request(local, wanted, LIFETIME, &nonce), target)
        .await?;
    let deadline = tokio::time::Instant::now() + SERVICE_TIMEOUT;
    let mut buffer = [0; 1100];
    let (mut address, mut port, mut pcp) = (None, None, None);
    while let Ok(received) = timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        let (length, from) = received?;
        if unmapped(from) != target {
            continue;
        }
        match parse(&buffer[..length], local.port(), &nonce) {
            Some(Answer::Address(external)) => address = Some(external),
            Some(Answer::Port(external, lifetime)) => port = Some((external, lifetime)),
            Some(Answer::Pcp(external, lifetime)) => pcp = Some((external, lifetime)),
            None => {}
        }
        if let (Some(address), Some((port, lifetime))) = (address, port) {
            let external = SocketAddrV4::new(address, port);
            return Ok(Some(Mapping::new(
                Service::Pmp,
                gateway,
                local,
                external,
                lifetime,
            )));
        }
    }
    Ok(pcp.map(|(external, lifetime)| {
        Mapping::new(Service::Pcp { nonce }, gateway, local, external, lifetime)
    }))
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

fn pmp_request(local: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut request = [0; 12];
    request[1] = 1;
    request[4..6].copy_from_slice(&local.to_be_bytes());
    request[6..8].copy_from_slice(&external.to_be_bytes());
    request[8..].copy_from_slice(&lifetime.to_be_bytes());
    request
}

fn pcp_request(
    local: SocketAddrV4,
    external: SocketAddrV4,
    lifetime: u32,
    nonce: &[u8; 12],
) -> [u8; 60] {
    let mut request = [0; 60];
    request[..2].copy_from_slice(&[2, 1]);
    request[4..8].copy_from_slice(&lifetime.to_be_bytes());
    request[8..24].copy_from_slice(&local.ip().to_ipv6_mapped().octets());
    request[24..36].copy_from_slice(nonce);
    request[36] = 17;
    request[40..42].copy_from_slice(&local.port().to_be_bytes());
    request[42..44].copy_from_slice(&external.port().to_be_bytes());
    request[44..60].copy_from_slice(&external.ip().to_ipv6_mapped().octets());
    request
}

#[derive(Debug, PartialEq)]
enum Answer {
    Address(Ipv4Addr),
    Port(u16, u32),
    Pcp(SocketAddrV4, u32),
}

fn parse(data: &[u8], local: u16, nonce: &[u8; 12]) -> Option<Answer> {
    let short = |at: usize| Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    let long = |at: usize| Some(u32::from(short(at)?) << 16 | u32::from(short(at + 2)?));
    match (data.first()?, data.get(1)?) {
        (0, 128) if short(2)? == 0 => {
            let address = Ipv4Addr::from(long(8)?);
            (!address.is_unspecified()).then_some(Answer::Address(address))
        }
        (0, 129) if short(2)? == 0 && short(8)? == local => {
            let (port, lifetime) = (short(10)?, long(12)?);
            (port != 0 && lifetime != 0).then_some(Answer::Port(port, lifetime))
        }
        (2, 129) if data.len() >= 60 && data[3] == 0 && data[24..36] == *nonce => {
            let octets: [u8; 16] = data[44..60].try_into().unwrap();
            let IpAddr::V4(address) = IpAddr::from(octets).to_canonical() else {
                return None;
            };
            let (port, lifetime) = (short(42)?, long(4)?);
            (port != 0 && lifetime != 0 && !address.is_unspecified())
                .then(|| Answer::Pcp(SocketAddrV4::new(address, port), lifetime))
        }
        _ => None,
    }
}

// ---- UPnP ----

/// 询问网关的设备描述位于何处。
async fn discover(gateway: Ipv4Addr, interface: Option<&str>) -> io::Result<Vec<String>> {
    let socket = open(gateway, interface).await?;
    for kind in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "ssdp:all",
    ] {
        let request = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}\r\nST: {kind}\r\n\
             MAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n"
        );
        // 有的路由器只应答组播，有的只应答单播。
        for target in [SocketAddrV4::new(gateway, SSDP.port()), SSDP] {
            let _ = socket.send_to(request.as_bytes(), target).await;
        }
    }
    let deadline = tokio::time::Instant::now() + SERVICE_TIMEOUT;
    let mut buffer = [0; 1500];
    let mut found: Vec<(bool, String)> = Vec::new();
    while let Ok(received) = timeout_at(deadline, socket.recv_from(&mut buffer)).await {
        let (length, from) = received?;
        if unmapped(from).ip() != gateway {
            continue;
        }
        let text = String::from_utf8_lossy(&buffer[..length]);
        if let Some(location) = header(&text, "location")
            && found.len() < 8
            && found.iter().all(|(_, known)| known != location)
        {
            let kind = header(&text, "st").unwrap_or_default();
            found.push((!kind.contains("InternetGatewayDevice"), location.to_owned()));
        }
    }
    found.sort();
    Ok(found.into_iter().map(|(_, location)| location).collect())
}

/// 从设备描述中找出管理端口映射的服务。
async fn describe(location: &str, gateway: Ipv4Addr, interface: Option<&str>) -> Option<Control> {
    let (address, path) = split_url(location)?;
    // 描述地址由网络上的应答给出，只接受网关自己。
    if *address.ip() != gateway {
        return None;
    }
    let document = http(address, &format!("GET {path} HTTP/1.1\r\n"), "", interface)
        .await
        .ok()?;
    let (service, url) = control(&document)?;
    let (target, path) = if url.contains("://") {
        split_url(&url)?
    } else {
        let path = format!("/{}", url.trim_start_matches('/'));
        (address, path)
    };
    (*target.ip() == gateway).then_some(Control {
        address: target,
        path,
        service,
    })
}

fn split_url(url: &str) -> Option<(SocketAddrV4, String)> {
    let rest = url.strip_prefix("http://")?;
    let at = rest.find('/').unwrap_or(rest.len());
    let (host, path) = rest.split_at(at);
    let address = match host.parse() {
        Ok(address) => address,
        Err(_) => SocketAddrV4::new(host.parse().ok()?, 80),
    };
    if path.contains(|c: char| c.is_ascii_control() || c == ' ') {
        return None;
    }
    Some((address, if path.is_empty() { "/" } else { path }.to_owned()))
}

fn element<'a>(document: &'a str, name: &str) -> Option<&'a str> {
    let start = document.find(&format!("<{name}>"))? + name.len() + 2;
    let length = document[start..].find(&format!("</{name}>"))?;
    Some(document[start..start + length].trim())
}

fn control(document: &str) -> Option<(String, String)> {
    let services: Vec<&str> = document
        .split("<service>")
        .skip(1)
        .filter_map(|part| part.split("</service>").next())
        .collect();
    [
        "WANIPConnection:2",
        "WANIPConnection:1",
        "WANPPPConnection:1",
    ]
    .iter()
    .find_map(|wanted| {
        services.iter().find_map(|service| {
            let kind = element(service, "serviceType")?;
            let url = element(service, "controlURL")?;
            let printable = |text: &str| !text.contains(|c: char| c.is_control() || c == ' ');
            (kind.ends_with(wanted) && printable(kind) && printable(url))
                .then(|| (kind.to_owned(), url.replace("&amp;", "&")))
        })
    })
}

impl Control {
    async fn call(
        &self,
        action: &str,
        arguments: &[(&str, &str)],
        interface: Option<&str>,
    ) -> io::Result<String> {
        let service = &self.service;
        let arguments: String = arguments
            .iter()
            .map(|(name, value)| format!("<{name}>{value}</{name}>"))
            .collect();
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{service}\">{arguments}</u:{action}>\
             </s:Body></s:Envelope>"
        );
        let head = format!(
            "POST {} HTTP/1.1\r\nSOAPAction: \"{service}#{action}\"\r\n\
             Content-Type: text/xml; charset=\"utf-8\"\r\n",
            self.path
        );
        http(self.address, &head, &body, interface).await
    }

    async fn map(
        self,
        gateway: Ipv4Addr,
        local: SocketAddrV4,
        wanted: Option<SocketAddrV4>,
        interface: Option<&str>,
    ) -> Option<Mapping> {
        let address = self
            .call("GetExternalIPAddress", &[], interface)
            .await
            .ok()?;
        let address: Ipv4Addr = element(&address, "NewExternalIPAddress")?.parse().ok()?;
        if address.is_unspecified() {
            return None;
        }
        let (client, internal) = (local.ip().to_string(), local.port().to_string());
        let automatic = self.service.ends_with("WANIPConnection:2");
        // 旧网关只接受永久租期，成功时由退出时的删除来收回。
        for lifetime in [LIFETIME, 0] {
            let lease = lifetime.to_string();
            for attempt in 0..PORT_ATTEMPTS {
                let port = match wanted {
                    Some(wanted) if attempt == 0 => wanted.port(),
                    _ => rand::random_range(1024..=u16::MAX),
                };
                let external = port.to_string();
                let arguments = [
                    ("NewRemoteHost", ""),
                    ("NewExternalPort", &*external),
                    ("NewProtocol", "UDP"),
                    ("NewInternalPort", &*internal),
                    ("NewInternalClient", &*client),
                    ("NewEnabled", "1"),
                    ("NewPortMappingDescription", "oxidepath-portmap"),
                    ("NewLeaseDuration", &*lease),
                ];
                let port = if automatic && attempt == 0 {
                    self.call("AddAnyPortMapping", &arguments, interface)
                        .await
                        .ok()
                        .and_then(|reply| element(&reply, "NewReservedPort")?.parse().ok())
                } else {
                    self.call("AddPortMapping", &arguments, interface)
                        .await
                        .ok()
                        .map(|_| port)
                };
                if let Some(port) = port {
                    let external = SocketAddrV4::new(address, port);
                    return Some(Mapping::new(
                        Service::Upnp(self),
                        gateway,
                        local,
                        external,
                        LIFETIME,
                    ));
                }
            }
        }
        None
    }
}

/// `head` 含请求行和额外标头。应答不是 200 时报错。
async fn http(
    address: SocketAddrV4,
    head: &str,
    body: &str,
    interface: Option<&str>,
) -> io::Result<String> {
    timeout(HTTP_TIMEOUT, async {
        let (mut stream, _) = egress::connect_with(&[address.into()], options(interface)).await?;
        let request = format!(
            "{head}Host: {address}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await?;
        let mut reply = Vec::new();
        let mut limited = stream.take(MAX_DOCUMENT);
        // 不少路由器忽略 Connection: close，按长度读完即可。
        while !complete(&reply) {
            if limited.read_buf(&mut reply).await? == 0 {
                break;
            }
        }
        let end = head_end(&reply).ok_or(io::ErrorKind::InvalidData)?;
        let head = String::from_utf8_lossy(&reply[..end]);
        if head.split_ascii_whitespace().nth(1) != Some("200") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let body = &reply[end + 4..];
        let body = match header(&head, "transfer-encoding") {
            Some(_) => join_chunks(body).ok_or(io::ErrorKind::InvalidData)?,
            None => body.to_vec(),
        };
        Ok(String::from_utf8_lossy(&body).into_owned())
    })
    .await?
}

fn head_end(reply: &[u8]) -> Option<usize> {
    reply.windows(4).position(|window| window == b"\r\n\r\n")
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn complete(reply: &[u8]) -> bool {
    let Some(end) = head_end(reply) else {
        return false;
    };
    let head = String::from_utf8_lossy(&reply[..end]);
    match header(&head, "content-length").and_then(|length| length.parse::<usize>().ok()) {
        Some(length) => reply.len() - end - 4 >= length,
        None => {
            header(&head, "transfer-encoding").is_some() && join_chunks(&reply[end + 4..]).is_some()
        }
    }
}

/// 分块传输的完整正文，尚未收齐时返回 `None`。
fn join_chunks(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut joined = Vec::new();
    loop {
        let line = body.windows(2).position(|window| window == b"\r\n")?;
        let size = std::str::from_utf8(&body[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(joined);
        }
        let start = line + 2;
        joined.extend_from_slice(body.get(start..start.checked_add(size)?)?);
        body = body.get(start + size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cheapest_default_route_is_used() {
        let routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        if cfg!(target_endian = "little") {
            let route = |only| default_route(routes, only);
            assert_eq!(
                route(None),
                Some(("eth0".into(), Ipv4Addr::new(192, 168, 1, 254)))
            );
            assert_eq!(
                route(Some("wlan0")),
                Some(("wlan0".into(), Ipv4Addr::new(192, 168, 1, 1)))
            );
            assert_eq!(route(Some("tun0")), None);
        }
    }

    #[test]
    fn answers_must_match_the_request() {
        let nonce = [7; 12];
        let parse = |data: &[u8]| parse(data, 4000, &nonce);
        let address = [0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 5];
        assert_eq!(
            parse(&address),
            Some(Answer::Address(Ipv4Addr::new(203, 0, 113, 5)))
        );
        let mut port = [0, 129, 0, 0, 0, 0, 0, 1, 15, 160, 39, 16, 0, 0, 28, 32];
        assert_eq!(parse(&port), Some(Answer::Port(10_000, 7200)));
        port[9] = 161;
        assert_eq!(parse(&port), None);
        let local = "192.168.1.2:4000".parse().unwrap();
        let external = "203.0.113.5:10000".parse().unwrap();
        let mut reply = pcp_request(local, external, 7200, &nonce);
        reply[1] |= 0x80;
        assert_eq!(parse(&reply), Some(Answer::Pcp(external, 7200)));
        assert_eq!(parse(&reply[..59]), None);
        reply[3] = 2;
        assert_eq!(parse(&reply), None);
    }

    #[test]
    fn the_port_mapping_service_is_found_in_a_description() {
        let service = |kind: &str, url: &str| {
            format!(
                "<service><serviceType>urn:schemas-upnp-org:service:{kind}</serviceType>\
                 <controlURL>{url}</controlURL></service>"
            )
        };
        let document = [
            service("WANCommonInterfaceConfig:1", "/a"),
            service("WANPPPConnection:1", "/b"),
            service("WANIPConnection:1", "/c?x=1&amp;y=2"),
        ]
        .concat();
        assert_eq!(
            control(&document),
            Some((
                "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
                "/c?x=1&y=2".into()
            ))
        );
        assert_eq!(control(&service("Layer3Forwarding:1", "/a")), None);
        assert_eq!(
            split_url("http://192.168.1.1:5000/desc.xml"),
            Some(("192.168.1.1:5000".parse().unwrap(), "/desc.xml".into()))
        );
        assert_eq!(
            split_url("http://192.168.1.1"),
            Some(("192.168.1.1:80".parse().unwrap(), "/".into()))
        );
        assert_eq!(split_url("http://router.example/"), None);
    }

    #[test]
    fn replies_end_by_length_or_last_chunk() {
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"));
        assert!(complete(
            b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nabcd"
        ));
        assert!(!complete(b"HTTP/1.1 200 OK\r\n\r\nabcd"));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
            2\r\nab\r\n3;x\r\n\r\nc\r\n0\r\n\r\n";
        assert!(complete(chunked));
        assert!(!complete(&chunked[..chunked.len() - 6]));
        let body = &chunked[head_end(chunked).unwrap() + 4..];
        assert_eq!(join_chunks(body), Some(b"ab\r\nc".to_vec()));
    }
}
