mod socket;
mod stun;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use aws_lc_rs::digest::{Context, SHA256};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::{net::UdpSocket, sync::mpsc, time};

use crate::egress;
pub(crate) use socket::ServerSocket;
pub(crate) use stun::Observation as StunReply;

const SALT_LEN: usize = 8;
const MAGIC: &[u8; 8] = b"HYRLMv1\0";
const PREFIX_LEN: usize = MAGIC.len() + 1 + 16;
const MAX_PADDING: usize = 1024;
const HELLO: u8 = 1;
const ACK: u8 = 2;

#[derive(Clone, Copy)]
pub(crate) struct Metadata {
    nonce: [u8; 16],
    key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ConnectionInfo {
    pub addresses: Vec<SocketAddr>,
    pub nonce: String,
    pub obfs: String,
}

impl ConnectionInfo {
    pub fn new(addresses: Vec<SocketAddr>) -> Self {
        Self {
            addresses,
            nonce: format!("{:032x}", rand::random::<u128>()),
            obfs: format!(
                "{:032x}{:032x}",
                rand::random::<u128>(),
                rand::random::<u128>()
            ),
        }
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        fn hex<const N: usize>(input: &str) -> Option<[u8; N]> {
            if input.len() != 2 * N || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let mut decoded = [0; N];
            for (index, byte) in decoded.iter_mut().enumerate() {
                *byte = u8::from_str_radix(input.get(2 * index..2 * index + 2)?, 16).ok()?;
            }
            Some(decoded)
        }

        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid Realm punch metadata");
        Ok(Metadata {
            nonce: hex(&self.nonce).ok_or_else(invalid)?,
            key: hex(&self.obfs).ok_or_else(invalid)?,
        })
    }
}

impl Metadata {
    fn mask(self, salt: &[u8]) -> aws_lc_rs::digest::Digest {
        let mut context = Context::new(&SHA256);
        context.update(&self.key);
        context.update(salt);
        context.finish()
    }

    fn packet(self, kind: u8) -> Vec<u8> {
        let mut rng = rand::rng();
        let padding = usize::from(rng.random::<u16>()) % (MAX_PADDING + 1);
        let mut packet = vec![0; SALT_LEN + PREFIX_LEN + padding];
        rng.fill(&mut packet[..SALT_LEN]);
        rng.fill(&mut packet[SALT_LEN + PREFIX_LEN..]);
        let (salt, body) = packet.split_at_mut(SALT_LEN);
        body[..MAGIC.len()].copy_from_slice(MAGIC);
        body[MAGIC.len()] = kind;
        body[MAGIC.len() + 1..PREFIX_LEN].copy_from_slice(&self.nonce);
        for (byte, mask) in body.iter_mut().zip(self.mask(salt).as_ref().iter().cycle()) {
            *byte ^= mask;
        }
        packet
    }

    fn decode(self, packet: &[u8]) -> Option<u8> {
        if !(SALT_LEN + PREFIX_LEN..=SALT_LEN + PREFIX_LEN + MAX_PADDING).contains(&packet.len()) {
            return None;
        }
        let (salt, body) = packet.split_at(SALT_LEN);
        let mut decoded = [0; PREFIX_LEN];
        for ((output, byte), mask) in decoded.iter_mut().zip(body).zip(self.mask(salt).as_ref()) {
            *output = byte ^ mask;
        }
        if &decoded[..MAGIC.len()] != MAGIC || decoded[MAGIC.len() + 1..] != self.nonce {
            return None;
        }
        let kind = decoded[MAGIC.len()];
        matches!(kind, HELLO | ACK).then_some(kind)
    }
}

pub(crate) struct LocalSocket {
    pub socket: UdpSocket,
    pub addresses: Vec<SocketAddr>,
}

impl LocalSocket {
    pub async fn discover(servers: &[SocketAddr]) -> io::Result<Self> {
        let server = *servers.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no STUN servers resolved")
        })?;
        let socket = egress::udp(server, None).await?;
        let addresses = stun::discover(&socket, servers, None).await?;
        Ok(Self { socket, addresses })
    }

    pub async fn punch(
        self,
        addresses: Vec<SocketAddr>,
        metadata: Metadata,
    ) -> io::Result<(UdpSocket, SocketAddr)> {
        let remote = punch(&self.socket, addresses, metadata, None).await?;
        Ok((self.socket, remote))
    }
}

async fn punch(
    socket: &UdpSocket,
    addresses: Vec<SocketAddr>,
    metadata: Metadata,
    mut inbox: Option<mpsc::Receiver<(u8, SocketAddr)>>,
) -> io::Result<SocketAddr> {
    let peers = candidates(addresses, socket.local_addr()?.is_ipv4());
    if peers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no compatible Realm peers",
        ));
    }
    let mut timer = time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut buffer = [0; SALT_LEN + PREFIX_LEN + MAX_PADDING + 1];
    time::timeout(Duration::from_secs(10), async {
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    for &peer in &peers {
                        let _ = socket.send_to(&metadata.packet(HELLO), peer).await;
                    }
                },
                received = async {
                    if let Some(inbox) = inbox.as_mut() {
                        return inbox.recv().await.ok_or(io::ErrorKind::BrokenPipe.into());
                    }
                    loop {
                        let (len, remote) = socket.recv_from(&mut buffer).await?;
                        if let Some(kind) = metadata.decode(&buffer[..len]) {
                            return Ok::<_, io::Error>((kind, remote));
                        }
                    }
                } => {
                    let (kind, remote) = received?;
                    if kind == HELLO {
                        let _ = socket.send_to(&metadata.packet(ACK), remote).await;
                    }
                    return Ok(remote);
                },
            }
        }
    })
    .await?
}

fn candidates(addresses: Vec<SocketAddr>, ipv4: bool) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut addresses: Vec<_> = addresses
        .into_iter()
        .filter(|address| address.is_ipv4() == ipv4 && address.port() != 0 && seen.insert(*address))
        .collect();
    if !ipv4 {
        return addresses;
    }
    let mut grouped = HashMap::<IpAddr, Vec<u16>>::new();
    for address in &addresses {
        grouped
            .entry(address.ip())
            .or_default()
            .push(address.port());
    }
    for (address, mut ports) in grouped {
        ports.sort_unstable();
        if ports.len() < 2 || ports.windows(2).any(|ports| ports[1] - ports[0] > 4) {
            continue;
        }
        let end = ports.last().unwrap().saturating_add(4);
        addresses.extend(
            (ports[0]..=end)
                .map(|port| SocketAddr::new(address, port))
                .filter(|address| seen.insert(*address))
                .take(32),
        );
    }
    addresses
}
