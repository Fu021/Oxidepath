//! 直连用的 UDP 套接字。IPv4 和 IPv6 各一个，设置了 `dialer-proxy` 时改由前置代理的一条关联承担。
use std::{io, net::SocketAddr, sync::Arc, time::Instant};

use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::task::AbortOnDropHandle;

use super::control::Dial;
use crate::{egress, outbound::socks5::shared_datagrams};

const PROXY_QUEUE: usize = 256;
const MAX_DATAGRAM: usize = 65535;

pub(super) struct Datagram {
    pub(super) source: SocketAddr,
    pub(super) data: Vec<u8>,
    pub(super) at: Instant,
}

pub(super) enum Udp {
    Direct {
        sockets: [Option<(Arc<UdpSocket>, AbortOnDropHandle<()>)>; 2],
    },
    Proxied {
        queue: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        _task: AbortOnDropHandle<()>,
    },
}

impl Udp {
    /// 两个地址族都打不开时返回空，此后只用 DERP。
    pub(super) fn open(dial: &Dial, inbound: &mpsc::Sender<Datagram>) -> Option<Self> {
        if !dial.dialer_proxy.is_empty() {
            let (queue, requests) = mpsc::channel(PROXY_QUEUE);
            let task = tokio::spawn(relay(dial.clone(), requests, inbound.clone()));
            return Some(Self::Proxied {
                queue,
                _task: AbortOnDropHandle::new(task),
            });
        }
        let sockets = [false, true].map(|ipv6| {
            let socket = egress::udp_single_stack(ipv6, 0, dial.dialing.socket_options()).ok()?;
            let socket = Arc::new(socket);
            let task = tokio::spawn(read(Arc::clone(&socket), inbound.clone()));
            Some((socket, AbortOnDropHandle::new(task)))
        });
        sockets
            .iter()
            .any(Option::is_some)
            .then_some(Self::Direct { sockets })
    }

    /// 本机端口，按 IPv4、IPv6 排列。经代理时没有可告知对端的本机地址。
    pub(super) fn ports(&self) -> [Option<u16>; 2] {
        match self {
            Self::Direct { sockets } => [0, 1].map(|family| {
                let (socket, _) = sockets[family].as_ref()?;
                Some(socket.local_addr().ok()?.port())
            }),
            Self::Proxied { .. } => [None, None],
        }
    }

    pub(super) async fn send(&self, target: SocketAddr, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct { sockets } => {
                let (socket, _) = sockets[usize::from(target.is_ipv6())]
                    .as_ref()
                    .ok_or(io::ErrorKind::AddrNotAvailable)?;
                socket.send_to(data, target).await?;
            }
            Self::Proxied { queue, .. } => {
                // 队列满时按丢包处理，由 WireGuard 内的传输层重传。
                let _ = queue.try_send((target, data.to_vec()));
            }
        }
        Ok(())
    }
}

/// 目标确实不可达，应当换用其他路径。其余错误按丢包处理。
pub(super) fn unusable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
    )
}

async fn read(socket: Arc<UdpSocket>, inbound: mpsc::Sender<Datagram>) {
    let mut buffer = vec![0; MAX_DATAGRAM];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, source)) => {
                let datagram = Datagram {
                    source,
                    data: buffer[..size].to_vec(),
                    at: Instant::now(),
                };
                if inbound.send(datagram).await.is_err() {
                    return;
                }
            }
            // 对端端口关闭等 ICMP 错误不影响其他对端。
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
}

async fn relay(
    dial: Dial,
    mut requests: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    inbound: mpsc::Sender<Datagram>,
) {
    let mut buffer = Vec::new();
    while let Some((target, data)) = requests.recv().await {
        let opened = shared_datagrams(
            &dial.config,
            dial.resolver.as_ref(),
            target,
            &dial.dialer_proxy,
            &dial.id,
        )
        .await;
        let Ok(mut association) = opened else {
            // 建立失败期间排队的报文已经过期。
            while requests.try_recv().is_ok() {}
            continue;
        };
        if association.send(target, &data).await.is_err() {
            continue;
        }
        loop {
            tokio::select! {
                request = requests.recv() => {
                    let Some((target, data)) = request else {
                        return;
                    };
                    if association.send(target, &data).await.is_err() {
                        break;
                    }
                }
                received = association.receive(&mut buffer) => {
                    let Ok((source, data)) = received else {
                        break;
                    };
                    let datagram = Datagram { source, data, at: Instant::now() };
                    if inbound.send(datagram).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}
