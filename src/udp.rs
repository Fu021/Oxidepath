use std::{
    collections::HashMap,
    future, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout_at},
};

use crate::{
    config::{Config, Protocol},
    dns::Resolver,
    proxy::{Route, Target, route_target},
    runtime::Runtime,
    statistics::{Guard, Manager, Metadata},
};

const MAX_PACKET: usize = u16::MAX as usize;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const QUEUE_SIZE: usize = 128;
const MAX_CLIENTS: usize = 1024;

struct Packet {
    target: Target,
    payload: Vec<u8>,
}

fn parse(packet: &[u8]) -> Option<Packet> {
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let mut offset = 4;
    let host = match *packet.get(3)? {
        1 => {
            let address: [u8; 4] = packet.get(offset..offset + 4)?.try_into().ok()?;
            offset += 4;
            Ipv4Addr::from(address).to_string()
        }
        4 => {
            let address: [u8; 16] = packet.get(offset..offset + 16)?.try_into().ok()?;
            offset += 16;
            Ipv6Addr::from(address).to_string()
        }
        3 => {
            let length = usize::from(*packet.get(offset)?);
            offset += 1;
            let host = std::str::from_utf8(packet.get(offset..offset + length)?).ok()?;
            offset += length;
            if host.is_empty() {
                return None;
            }
            host.to_owned()
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    offset += 2;
    Some(Packet {
        target: Target { host, port },
        payload: packet[offset..].to_vec(),
    })
}

fn encode(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0];
    match source.ip().to_canonical() {
        IpAddr::V4(address) => {
            packet.push(1);
            packet.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            packet.push(4);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&source.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

type Sessions = Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>;

struct Relay {
    sessions: Arc<Sessions>,
    slots: Arc<Semaphore>,
    listener: Arc<UdpSocket>,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
}

pub async fn listen(
    socket: UdpSocket,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let relay = Relay {
        sessions: Arc::default(),
        slots: Arc::new(Semaphore::new(MAX_CLIENTS)),
        listener: Arc::new(socket),
        runtime,
        manager,
    };
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; MAX_PACKET];
    loop {
        let (size, peer) = relay.listener.recv_from(&mut buffer).await?;
        let Some(packet) = parse(&buffer[..size]) else {
            continue;
        };
        let mut session_map = relay.sessions.lock().await;
        if let Some(sender) = session_map.get(&peer) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    session_map.remove(&peer);
                    relay.start_session(packet, peer, &mut session_map, &mut tasks);
                }
            }
        } else {
            relay.start_session(packet, peer, &mut session_map, &mut tasks);
        }
    }
}

impl Relay {
    fn start_session(
        &self,
        packet: Packet,
        peer: SocketAddr,
        session_map: &mut HashMap<SocketAddr, mpsc::Sender<Packet>>,
        tasks: &mut JoinSet<()>,
    ) {
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            return;
        };
        let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
        let _ = sender.try_send(packet);
        session_map.insert(peer, sender.clone());
        let sessions = Arc::clone(&self.sessions);
        let listener = Arc::clone(&self.listener);
        let snapshot = self.runtime.snapshot();
        let manager = Arc::clone(&self.manager);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _permit = permit;
            run_session(
                peer,
                receiver,
                listener,
                Arc::clone(&snapshot.config),
                snapshot.resolver.clone(),
                manager,
            )
            .await;
            let mut sessions = sessions.lock().await;
            if sessions
                .get(&peer)
                .is_some_and(|current| current.same_channel(&sender))
            {
                sessions.remove(&peer);
            }
        });
    }
}

async fn receive(socket: &Option<UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => future::pending().await,
    }
}

async fn cancelled(guard: &mut Option<Guard>) {
    match guard {
        Some(guard) => {
            let _ = guard.cancelled.changed().await;
        }
        None => future::pending().await,
    }
}

async fn run_session(
    peer: SocketAddr,
    mut receiver: mpsc::Receiver<Packet>,
    listener: Arc<UdpSocket>,
    config: Arc<Config>,
    resolver: Option<Arc<Resolver>>,
    manager: Arc<Manager>,
) {
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut first = true;
    let mut destinations = HashMap::<String, IpAddr>::new();
    let mut reverse = HashMap::<IpAddr, IpAddr>::new();
    let mut buffer4 = vec![0; MAX_PACKET];
    let mut buffer6 = vec![0; MAX_PACKET];
    let mut expires = Instant::now() + IDLE_TIMEOUT;
    let mut guard: Option<Guard> = None;
    loop {
        tokio::select! {
            _ = cancelled(&mut guard) => break,
            result = timeout_at(expires, receiver.recv()) => {
                let Ok(Some(packet)) = result else { break };
                let original_ip = packet.target.host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
                let destination_key = packet.target.host.clone();
                let mut target = packet.target;
                let mut route_info = None;
                if first {
                    let Ok(Ok(Some(Route {target: routed, host, dns_mode, rule, ..}))) = tokio::time::timeout(
                        Duration::from_secs(10),
                        route_target(target, peer, &config, resolver.as_deref()),
                    ).await else { break };
                    target = routed;
                    route_info = Some((host, dns_mode, rule));
                } else if let Some(ip) = destinations.get(&destination_key) {
                    target.host = ip.to_string();
                } else if let Some(ip) = original_ip
                    && let Some(resolver) = &resolver
                {
                    match resolver.recover_host(ip) {
                        Ok(Some(crate::dns::MappedHost::Fake(host))) => target.host = host,
                        Ok(Some(crate::dns::MappedHost::Real(host))) => {
                            let (_, mapped) = config.hosts.resolve(&host);
                            if let Some(mapped) = mapped {
                                target.host = mapped.to_string();
                            }
                        }
                        Ok(None) => {}
                        Err(_) => continue,
                    }
                }
                let (_, static_ip) = config.hosts.resolve(&target.host);
                if let Some(ip) = static_ip {
                    target.host = ip.to_string();
                }
                let lookup = tokio::time::timeout(Duration::from_secs(10), config.lookup(&target.host, target.port, resolver.as_deref()));
                let addresses = match tokio::select! {
                    biased;
                    _ = cancelled(&mut guard) => break,
                    result = lookup => result,
                } {
                    Ok(Ok(addresses)) => addresses,
                    _ => continue,
                };
                let Some(address) = addresses.into_iter().find(|address| {
                    !config.listeners.iter().any(|(local, protocol)| {
                        *local == *address && matches!(protocol, Protocol::Mixed | Protocol::Socks5)
                    }) && config.dns.as_ref().and_then(|dns| dns.listen) != Some(*address)
                }) else { continue };
                let socket = if address.is_ipv4() { &mut ipv4 } else { &mut ipv6 };
                if socket.is_none() {
                    let bind = if address.is_ipv4() {
                        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                    } else {
                        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                    };
                    *socket = UdpSocket::bind(bind).await.ok();
                }
                if let Some(socket) = socket
                    && socket.send_to(&packet.payload, address).await.is_ok()
                {
                    if let Some((host, dns_mode, rule)) = route_info {
                        let Ok(inbound) = listener.local_addr() else { break };
                        guard = Some(manager.register(Metadata {
                            source: peer, inbound, destination: Some(address.ip()), destination_port: address.port(), remote: None,
                            network: "udp", inbound_type: "Socks5", inbound_name: Protocol::Socks5.inbound_name(),
                            host, dns_mode, rule,
                        }));
                    }
                    if let Some(guard) = &guard {
                        guard.uploaded(packet.payload.len());
                    }
                    destinations.entry(destination_key).or_insert(address.ip());
                    if let Some(original_ip) = original_ip {
                        reverse.entry(address.ip()).or_insert(original_ip);
                    }
                    first = false;
                    expires = Instant::now() + IDLE_TIMEOUT;
                }
            }
            result = receive(&ipv4, &mut buffer4) => {
                let Ok((size, source)) = result else { break };
                if let Some(guard) = &guard { guard.downloaded(size); }
                let source = SocketAddr::new(*reverse.get(&source.ip()).unwrap_or(&source.ip()), source.port());
                let _ = listener.send_to(&encode(source, &buffer4[..size]), peer).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
            result = receive(&ipv6, &mut buffer6) => {
                let Ok((size, source)) = result else { break };
                if let Some(guard) = &guard { guard.downloaded(size); }
                let source = SocketAddr::new(*reverse.get(&source.ip()).unwrap_or(&source.ip()), source.port());
                let _ = listener.send_to(&encode(source, &buffer6[..size]), peer).await;
                expires = Instant::now() + IDLE_TIMEOUT;
            }
        }
    }
}
