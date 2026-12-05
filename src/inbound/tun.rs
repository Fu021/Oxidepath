use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use etherparse::PacketBuilder;
use futures_util::{SinkExt, StreamExt};
use ipnet::Ipv6Net;
use netstack_smoltcp::{Runner, Stack, StackBuilder, TcpListener, TcpStream, UdpSocket};
use serde::Deserialize;
use tokio::{
    io::{BufReader, copy_bidirectional},
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
};
use tun_rs::{AsyncDevice, DeviceBuilder};

use super::{
    Listener, Peer, Protocol, RelayStream, relay,
    socks5_udp::{DatagramReply, Packet, run_session},
    transparent,
};
use crate::{
    dns::RawDnsConfig,
    runtime::Runtime,
    tunnel::{
        TcpTunnel,
        statistics::{Manager, Metered},
    },
};

const MAX_CLIENTS: usize = 1024;
const QUEUE_SIZE: usize = 128;

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum StackMode {
    System,
    Gvisor,
    Mixed,
    #[default]
    Mips,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct RawTun {
    enable: bool,
    device: String,
    stack: StackMode,
    mtu: u32,
    auto_route: Option<bool>,
    auto_detect_interface: Option<bool>,
    dns_hijack: Option<Vec<String>>,
    inet6_address: Option<Vec<Ipv6Net>>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Config {
    device: String,
    stack: StackMode,
    mtu: u16,
    ipv4: Ipv4Addr,
    ipv6: Vec<Ipv6Net>,
}

impl Config {
    pub(crate) fn controller(&self) -> serde_json::Value {
        let stack = match self.stack {
            StackMode::System => "System",
            StackMode::Gvisor => "gVisor",
            StackMode::Mixed => "Mixed",
            StackMode::Mips => "Mips",
        };
        serde_json::json!({
            "enable": true,
            "device": self.device,
            "stack": stack,
            "auto-route": false,
            "auto-detect-interface": false,
            "dns-hijack": [],
        })
    }
}

impl RawTun {
    pub(crate) fn parse(
        self,
        dns: &RawDnsConfig,
        ipv6_enabled: bool,
    ) -> Result<Option<Config>, String> {
        if !self.enable {
            return Ok(None);
        }
        if self.auto_route != Some(false) || self.auto_detect_interface != Some(false) {
            return Err("TUN requires auto-route and auto-detect-interface to be false".into());
        }
        if !self.dns_hijack.as_ref().is_some_and(Vec::is_empty) {
            return Err("TUN requires an empty dns-hijack list".into());
        }
        let mtu = if self.mtu == 0 {
            9000
        } else {
            u16::try_from(self.mtu).map_err(|_| "invalid TUN MTU")?
        };
        if mtu < 576 {
            return Err("invalid TUN MTU".into());
        }
        let ipv6 = if ipv6_enabled {
            self.inet6_address
                .unwrap_or_else(|| vec!["fdfe:dcba:9876::1/126".parse().unwrap()])
        } else {
            Vec::new()
        };
        Ok(Some(Config {
            device: self.device,
            stack: self.stack,
            mtu,
            ipv4: dns.tun_address()?,
            ipv6,
        }))
    }
}

pub(crate) struct Bound {
    device: Arc<AsyncDevice>,
    stack: Stack,
    runner: Runner,
    udp: UdpSocket,
    tcp: TcpListener,
    mtu: usize,
    drop_empty_udp: bool,
}

pub(crate) fn bind(config: &Config) -> io::Result<Bound> {
    let name = if config.device.is_empty() {
        "Meta%d"
    } else {
        &config.device
    };
    let mut builder = DeviceBuilder::new()
        .name(name)
        .mtu(config.mtu)
        .ipv4(config.ipv4, 30u8, None);
    for network in &config.ipv6 {
        builder = builder.ipv6(network.addr(), network.prefix_len());
    }
    let device = Arc::new(builder.build_async()?);
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(usize::from(config.mtu))
        .tcp_recv_buffer_size(64 * 1024)
        .tcp_send_buffer_size(64 * 1024)
        .build()?;
    Ok(Bound {
        device,
        stack,
        runner: runner.ok_or_else(|| io::Error::other("missing TUN stack runner"))?,
        udp: udp.ok_or_else(|| io::Error::other("missing TUN UDP listener"))?,
        tcp: tcp.ok_or_else(|| io::Error::other("missing TUN TCP listener"))?,
        mtu: usize::from(config.mtu),
        drop_empty_udp: config.stack == StackMode::System,
    })
}

impl RelayStream for TcpStream {
    async fn transfer(
        mut client: BufReader<Self>,
        mut origin: Metered<TcpTunnel>,
    ) -> io::Result<()> {
        copy_bidirectional(&mut client, &mut origin).await?;
        Ok(())
    }
}

pub(crate) async fn serve(
    bound: Bound,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let (mut input, mut output) = bound.stack.split();
    let mut tasks = JoinSet::new();
    let device = Arc::clone(&bound.device);
    tasks.spawn(async move {
        let mut buffer = vec![0; bound.mtu];
        loop {
            let size = device.recv(&mut buffer).await?;
            input.send(buffer[..size].to_vec()).await?;
        }
    });
    let device = Arc::clone(&bound.device);
    tasks.spawn(async move {
        while let Some(packet) = output.next().await {
            let packet = packet?;
            if device.send(&packet).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    });
    tasks.spawn(bound.runner);
    tasks.spawn(serve_tcp(
        bound.tcp,
        Arc::clone(&runtime),
        Arc::clone(&manager),
    ));
    tasks.spawn(serve_udp(
        bound.udp,
        bound.device,
        runtime,
        manager,
        bound.drop_empty_udp,
    ));
    match tasks.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(io::Error::other(error)),
        None => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

fn peer(source: SocketAddr) -> Peer {
    Peer {
        source,
        inbound: SocketAddr::from(([0, 0, 0, 0], 0)),
        listener: Listener::Default(Protocol::Tun),
    }
}

async fn serve_tcp(
    mut listener: TcpListener,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    while let Some((stream, source, target)) = listener.next().await {
        while tasks.try_join_next().is_some() {}
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let snapshot = runtime.snapshot();
        let manager = Arc::clone(&manager);
        tasks.spawn(async move {
            let _permit = permit;
            let inbound = peer(source);
            if let Ok(origin) = inbound
                .open(transparent::target(target), &snapshot, &manager, "Tun", "")
                .await
            {
                let _ = relay(BufReader::new(stream), origin, &[]).await;
            }
        });
    }
    Err(io::ErrorKind::BrokenPipe.into())
}

struct Reply {
    device: Arc<AsyncDevice>,
    peer: SocketAddr,
}

impl DatagramReply for Reply {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let builder = match (source, self.peer) {
            (SocketAddr::V4(source), SocketAddr::V4(peer)) => {
                PacketBuilder::ipv4(source.ip().octets(), peer.ip().octets(), 64)
                    .udp(source.port(), peer.port())
            }
            (SocketAddr::V6(source), SocketAddr::V6(peer)) => {
                PacketBuilder::ipv6(source.ip().octets(), peer.ip().octets(), 64)
                    .udp(source.port(), peer.port())
            }
            _ => return,
        };
        buffer.clear();
        if builder.write(buffer, payload).is_ok() {
            let _ = self.device.send(buffer).await;
        }
    }
}

async fn serve_udp(
    socket: UdpSocket,
    device: Arc<AsyncDevice>,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    drop_empty: bool,
) -> io::Result<()> {
    let (mut receiver, _writer) = socket.split();
    let sessions = Arc::new(Mutex::new(
        HashMap::<SocketAddr, mpsc::Sender<Packet>>::new(),
    ));
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    while let Some((payload, source, target)) = receiver.next().await {
        if drop_empty && payload.is_empty() {
            continue;
        }
        let packet = Packet {
            target: transparent::target(target),
            payload,
        };
        let mut session_map = sessions.lock().await;
        let packet = if let Some(sender) = session_map.get(&source) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            }
        } else {
            packet
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let (sender, receiver) = mpsc::channel(QUEUE_SIZE);
        let _ = sender.try_send(packet);
        session_map.insert(source, sender.clone());
        let sessions = Arc::clone(&sessions);
        let device = Arc::clone(&device);
        let snapshot = runtime.snapshot();
        let manager = Arc::clone(&manager);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _permit = permit;
            let reply = Reply {
                device,
                peer: source,
            };
            run_session(
                receiver,
                reply,
                &snapshot,
                &peer(source),
                &manager,
                ("Tun", ""),
            )
            .await;
            let mut sessions = sessions.lock().await;
            if sessions
                .get(&source)
                .is_some_and(|current| current.same_channel(&sender))
            {
                sessions.remove(&source);
            }
        });
    }
    Err(io::ErrorKind::BrokenPipe.into())
}
