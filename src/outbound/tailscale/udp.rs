//! 直连用的 UDP 套接字。IPv4 和 IPv6 各一个，设置了 `dialer-proxy` 时改由前置代理的一条关联承担。
use std::{io, net::SocketAddr, sync::Arc, time::Instant};

use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::task::AbortOnDropHandle;

use super::{control::Dial, disco::Route, keys::NodePublic};
use crate::{egress, outbound::socks5::shared_datagrams};

const PROXY_QUEUE: usize = 256;
const MAX_DATAGRAM: usize = 65535;

pub(super) struct Datagram {
    pub(super) source: SocketAddr,
    pub(super) data: Vec<u8>,
    pub(super) at: Instant,
}

/// 等待发出的 UDP 报文。
pub(super) struct Pending {
    pub(super) target: Route,
    pub(super) data: Vec<u8>,
    /// 数据报文所属的对端，地址不可用时换用其他路径。
    pub(super) peer: Option<NodePublic>,
}

pub(super) struct Socket {
    io: UdpSocket,
    #[cfg(target_os = "linux")]
    offload: Option<quinn::udp::UdpSocketState>,
}

pub(super) enum Udp {
    Direct {
        sockets: [Option<(Arc<Socket>, AbortOnDropHandle<()>)>; 2],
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
            let bind = || {
                let io = egress::udp_single_stack(ipv6, 0, dial.dialing.socket_options())?;
                // Leave room for a burst of GRO datagrams while the tunnel drains its queue.
                // Linux can cap this request or leave the existing size unchanged.
                #[cfg(target_os = "linux")]
                let _ = socket2::SockRef::from(&io).set_recv_buffer_size(4 << 20);
                Ok(io)
            };
            let socket = Socket::open(bind, ipv6).ok()?;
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
                Some(socket.io.local_addr().ok()?.port())
            }),
            Self::Proxied { .. } => [None, None],
        }
    }

    /// 一次只交付队首的连续报文。分段发送失败时按原顺序单发，路径错误只看单发结果。
    pub(super) async fn send_batch(
        &self,
        queue: &[Pending],
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        let first = &queue[0];
        let target = first.target.address;
        #[cfg(target_os = "linux")]
        if queue.len() > 1
            && let Self::Direct { sockets } = self
            && let Some((socket, _)) = &sockets[usize::from(target.is_ipv6())]
            && let Some(count) = socket.segment(queue, buffer).await
        {
            return Ok(count);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = buffer;
        self.send(target, &first.data).await?;
        Ok(1)
    }

    pub(super) async fn send(&self, target: SocketAddr, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct { sockets } => {
                let (socket, _) = sockets[usize::from(target.is_ipv6())]
                    .as_ref()
                    .ok_or(io::ErrorKind::AddrNotAvailable)?;
                socket.io.send_to(data, target).await?;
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

impl Socket {
    fn open(bind: impl Fn() -> io::Result<UdpSocket>, ipv6: bool) -> io::Result<Self> {
        let io = bind()?;
        #[cfg(target_os = "linux")]
        {
            match offload::configure(&io, ipv6) {
                Ok(state) => Ok(Self {
                    io,
                    offload: Some(state),
                }),
                Err(_) => {
                    // 初始化途中可能已启用 GRO，此时不能直接用 recv_from 读同一个套接字。
                    drop(io);
                    Ok(Self {
                        io: bind()?,
                        offload: None,
                    })
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ipv6;
            Ok(Self { io })
        }
    }

    async fn receive(&self, buffer: &mut [u8]) -> io::Result<(SocketAddr, usize, usize)> {
        #[cfg(target_os = "linux")]
        if let Some(state) = &self.offload {
            return offload::receive(&self.io, state, buffer).await;
        }
        let (len, source) = self.io.recv_from(buffer).await?;
        Ok((source, len, len))
    }
}

#[cfg(target_os = "linux")]
mod offload;

async fn read(socket: Arc<Socket>, inbound: mpsc::Sender<Datagram>) {
    let mut buffer = vec![0; MAX_DATAGRAM];
    loop {
        match socket.receive(&mut buffer).await {
            Ok((source, size, stride)) => {
                let at = Instant::now();
                for data in buffer[..size].chunks(stride.max(1)) {
                    let datagram = Datagram {
                        source,
                        data: data.to_vec(),
                        at,
                    };
                    if inbound.send(datagram).await.is_err() {
                        return;
                    }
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
