//! Linux 直连 UDP 的分段发送和合并接收。沿用 QUIC 已经使用的内核能力探测和报文边界解析。
use std::{io, net::SocketAddr};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use rustix::net::sockopt;
use tokio::{io::Interest, net::UdpSocket};

use super::{Pending, Socket};

pub(super) fn configure(io: &UdpSocket, ipv6: bool) -> io::Result<UdpSocketState> {
    // QUIC 自行探测路径 MTU。这里的 WireGuard、STUN 等仍沿用出口原有的分片策略。
    let v4 = sockopt::ip_mtu_discover(io)?;
    let v6 = ipv6.then(|| sockopt::ipv6_mtu_discover(io)).transpose()?;
    let state = UdpSocketState::new(io.into())?;
    sockopt::set_ip_mtu_discover(io, v4)?;
    if let Some(v6) = v6 {
        sockopt::set_ipv6_mtu_discover(io, v6)?;
    }
    // 受限运行环境可能允许设置 UDP 选项、却禁止 recvmmsg。在通告端口前检查一次。
    if let Err(error) = state.recv(
        io.into(),
        &mut [io::IoSliceMut::new(&mut [0])],
        &mut [RecvMeta::default()],
    ) && error.kind() != io::ErrorKind::WouldBlock
    {
        return Err(error);
    }
    Ok(state)
}

pub(super) async fn receive(
    io: &UdpSocket,
    state: &UdpSocketState,
    buffer: &mut [u8],
) -> io::Result<(SocketAddr, usize, usize)> {
    io.async_io(Interest::READABLE, || {
        let mut meta = [RecvMeta::default()];
        let n = state.recv(io.into(), &mut [io::IoSliceMut::new(buffer)], &mut meta)?;
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let packet = meta[0];
        Ok((packet.addr, packet.len, packet.stride))
    })
    .await
}

/// 只合并同一对端、同一直连路径、等长的 WireGuard 报文，保持顺序和边界。
fn group(queue: &[Pending], limit: usize, capacity: usize) -> usize {
    let first = &queue[0];
    let size = first.data.len();
    if size == 0 || first.peer.is_none() || !first.target.is_direct() {
        return 1;
    }
    queue
        .iter()
        .take(limit.min(capacity.min(65_507) / size))
        .take_while(|next| {
            next.peer == first.peer && next.target == first.target && next.data.len() == size
        })
        .count()
}

impl Socket {
    pub(super) async fn segment(&self, queue: &[Pending], buffer: &mut [u8]) -> Option<usize> {
        let state = self.offload.as_ref()?;
        let count = group(queue, state.max_gso_segments(), buffer.len());
        if count < 2 {
            return None;
        }
        let size = queue[0].data.len();
        // 复用刚刚封装报文用的暂存区，不额外保留整批载荷。
        let contents = &mut buffer[..size * count];
        for (chunk, pending) in contents.chunks_exact_mut(size).zip(queue) {
            chunk.copy_from_slice(&pending.data);
        }
        let packet = Transmit {
            destination: queue[0].target.address,
            contents,
            segment_size: Some(size),
            ecn: None,
            src_ip: None,
        };
        self.io
            .async_io(Interest::WRITABLE, || {
                state.try_send((&self.io).into(), &packet)
            })
            .await
            .ok()?;
        Some(count)
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};
    use tokio::{sync::mpsc, time::timeout};
    use tokio_util::task::AbortOnDropHandle;

    use super::*;
    use crate::outbound::tailscale::{
        disco::Route,
        keys::{NodePublic, Public},
        udp::{Udp, read},
    };

    fn packet(target: SocketAddr, byte: u8) -> Pending {
        Pending {
            target: Route::direct(target),
            data: vec![byte; 1280],
            peer: Some(NodePublic(Public([8; 32]))),
        }
    }

    #[test]
    fn segment_only_consecutive_equal_direct_packets() {
        let address = "127.0.0.1:5000".parse().unwrap();
        let mut queue = [packet(address, 0), packet(address, 1), packet(address, 2)];
        assert_eq!(group(&queue, 32, 65536), 3);
        assert_eq!(group(&queue, 2, 65536), 2);
        assert_eq!(group(&queue, 32, 2559), 1);
        queue[1].data.pop();
        assert_eq!(group(&queue, 32, 65536), 1);
        queue[1] = packet(address, 1);
        queue[1].target.address.set_port(5001);
        assert_eq!(group(&queue, 32, 65536), 1);
        queue[1] = packet(address, 1);
        queue[1].peer = Some(NodePublic(Public([7; 32])));
        assert_eq!(group(&queue, 32, 65536), 1);
        for pending in &mut queue {
            pending.peer = None;
        }
        assert_eq!(group(&queue, 32, 65536), 1);
        for pending in &mut queue {
            pending.peer = Some(NodePublic(Public([8; 32])));
            pending.target.vni = Some(100);
        }
        assert_eq!(group(&queue, 32, 65536), 1);
    }

    #[tokio::test]
    async fn direct_datagrams_keep_boundaries_with_and_without_offload() {
        for ipv6 in [false, true] {
            for plain in [false, true] {
                let bind = || {
                    let socket =
                        std::net::UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })?;
                    socket.set_nonblocking(true)?;
                    UdpSocket::from_std(socket)
                };
                let opened = if plain {
                    bind().map(|io| Socket { io, offload: None })
                } else {
                    Socket::open(bind, ipv6)
                };
                let socket = match opened {
                    Ok(socket) => Arc::new(socket),
                    Err(error)
                        if ipv6
                            && matches!(
                                error.kind(),
                                io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                            ) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                let address = socket.io.local_addr().unwrap();
                let (inbound, mut received) = mpsc::channel(8);
                let reader = tokio::spawn(read(socket.clone(), inbound));
                let mut sockets = [None, None];
                sockets[usize::from(ipv6)] = Some((socket, AbortOnDropHandle::new(reader)));
                let udp = Udp::Direct { sockets };
                let mut batch: Vec<_> = (0..6).map(|byte| packet(address, byte)).collect();
                batch[3].data.truncate(31);
                let mut buffer = vec![0; 65536];
                let mut remaining = batch.as_slice();
                while !remaining.is_empty() {
                    let count = udp.send_batch(remaining, &mut buffer).await.unwrap();
                    if plain {
                        assert_eq!(count, 1);
                    }
                    remaining = &remaining[count..];
                }
                for expected in batch {
                    let datagram = timeout(Duration::from_secs(2), received.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(datagram.source, address);
                    assert_eq!(datagram.data, expected.data);
                }
            }
        }
    }
}
