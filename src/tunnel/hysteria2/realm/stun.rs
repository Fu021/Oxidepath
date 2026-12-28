use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{Instant, timeout_at},
};

const COOKIE: [u8; 4] = 0x2112a442_u32.to_be_bytes();
const HEADER: usize = 20;
const XOR_MAPPED_ADDRESS: [u8; 2] = 0x0020_u16.to_be_bytes();

pub(crate) struct Observation {
    pub(crate) id: [u8; 12],
    pub(crate) address: Option<SocketAddr>,
}

impl Observation {
    pub(crate) fn parse(packet: &[u8]) -> Option<Self> {
        let id = transaction_id(packet)?;
        Some(Self {
            id,
            address: mapped_address(packet, &id),
        })
    }
}

pub(super) async fn discover(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    mut inbox: Option<&mut mpsc::Receiver<Observation>>,
) -> io::Result<Vec<SocketAddr>> {
    let mut pending = HashMap::new();
    for server in servers {
        let id: [u8; 12] = rand::random();
        let mut request = [0; HEADER];
        request[1] = 1;
        request[4..8].copy_from_slice(&COOKIE);
        request[8..].copy_from_slice(&id);
        pending.insert(id, (*server, request));
    }
    let mut seen = HashSet::new();
    let mut addresses = Vec::new();
    let mut buffer = [0; 1500];
    for wait in [500, 2000, 4000].map(Duration::from_millis) {
        if pending.is_empty() {
            break;
        }
        let mut sent = false;
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for (server, request) in pending.values() {
            match socket.send_to(request, server).await {
                Ok(_) => sent = true,
                Err(error) => failure = error,
            }
        }
        if !sent {
            return Err(failure);
        }
        let deadline = Instant::now() + wait;
        while !pending.is_empty() {
            let received = timeout_at(deadline, async {
                if let Some(inbox) = inbox.as_mut() {
                    return inbox.recv().await.ok_or(io::ErrorKind::BrokenPipe.into());
                }
                loop {
                    let (size, _) = socket.recv_from(&mut buffer).await?;
                    if let Some(reply) = Observation::parse(&buffer[..size]) {
                        return Ok::<_, io::Error>(reply);
                    }
                }
            })
            .await;
            let Ok(reply) = received else {
                break;
            };
            let reply = reply?;
            if pending.remove(&reply.id).is_some()
                && let Some(address) = reply.address
                && seen.insert(address)
            {
                addresses.push(address);
            }
        }
    }
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no STUN responses received",
        ));
    }
    Ok(addresses)
}

fn transaction_id(packet: &[u8]) -> Option<[u8; 12]> {
    if packet.get(4..8)? != COOKIE {
        return None;
    }
    let attributes = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?) as usize;
    packet.get(HEADER..HEADER + attributes)?;
    packet.get(8..HEADER)?.try_into().ok()
}

fn mapped_address(packet: &[u8], id: &[u8; 12]) -> Option<SocketAddr> {
    let size = usize::from(u16::from_be_bytes(packet[2..4].try_into().unwrap()));
    let mut attributes = &packet[HEADER..HEADER + size];
    while let Some(header) = attributes.get(..4) {
        let len = usize::from(u16::from_be_bytes(header[2..4].try_into().unwrap()));
        if header[..2] == XOR_MAPPED_ADDRESS {
            return xor_address(attributes.get(4..4 + len)?, id);
        }
        attributes = attributes.get(4 + len.next_multiple_of(4)..)?;
    }
    None
}

fn xor_address(data: &[u8], id: &[u8; 12]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes(data.get(2..4)?.try_into().ok()?)
        ^ u16::from_be_bytes(COOKIE[..2].try_into().unwrap());
    let bytes = data.get(4..)?;
    let address = match (data[1], bytes.len()) {
        (1, 4) => {
            let mut ip = [0; 4];
            for ((output, byte), mask) in ip.iter_mut().zip(bytes).zip(COOKIE) {
                *output = byte ^ mask;
            }
            IpAddr::V4(Ipv4Addr::from(ip))
        }
        (2, 16) => {
            let mut ip = [0; 16];
            for ((output, byte), mask) in ip.iter_mut().zip(bytes).zip(COOKIE.iter().chain(id)) {
                *output = byte ^ mask;
            }
            Ipv6Addr::from(ip).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(address, port))
}
