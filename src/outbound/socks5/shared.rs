//! 一个 UDP 套接字向多个目标收发，全程共用同一个代理关联。
//! 打洞依赖固定的外部端口，因此不能按目标分别建立关联。

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use tokio::net::UdpSocket;

use super::{
    Endpoint, RelayHeaders, Socks5Controls, encode_socks_address, open_datagrams, plan_chain,
};
use crate::{
    config::Config,
    dns::Resolver,
    egress,
    outbound::{Entry, PacketTransport, shadowsocks::decode_datagram},
    tunnel::{Target, check_dialer_cycle, uot, with_dialer_path},
};

enum Path {
    Direct(UdpSocket),
    /// 套接字已连接最外层中继。
    Relayed(UdpSocket),
    Proxy {
        proxy: PacketTransport,
        relay: SocketAddr,
        uot_v1: bool,
    },
}

pub(in crate::outbound) struct SharedDatagrams {
    path: Path,
    headers: RelayHeaders,
    control: Socks5Controls,
}

/// `first` 只用于必须在建立时确定目标的协议，选择节点时与 mihomo 一样不带目标。
pub(in crate::outbound) async fn shared_datagrams(
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    first: SocketAddr,
    dialer: &str,
    owner: &str,
) -> io::Result<SharedDatagrams> {
    let unspecified = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let chain = plan_chain(config, resolver, unspecified, dialer, None, true).await?;
    let (relay, headers, control) = (chain.relay, chain.headers, chain.control);
    let chained = !headers.prefix.is_empty();
    let path = match chain.endpoint {
        Endpoint::Socket(node) => {
            let dialing = node.as_deref().and_then(Entry::dialing);
            if chained {
                let association = open_datagrams(relay, headers, control, dialing, false).await?;
                return Ok(SharedDatagrams {
                    path: Path::Relayed(association.datagrams.socket),
                    headers: association.datagrams.headers,
                    control: association.control,
                });
            }
            let options = dialing.map(|d| d.socket_options()).unwrap_or_default();
            Path::Direct(egress::udp_dual_stack_with(first, options).await?)
        }
        Endpoint::Proxy(entry) => {
            let adapter = entry.udp_adapter();
            let relay = if chained { relay } else { first };
            check_dialer_cycle(owner)?;
            let proxy = with_dialer_path(
                owner,
                PacketTransport::relay(config, resolver, adapter, relay),
            )
            .await?;
            Path::Proxy {
                proxy,
                relay,
                uot_v1: matches!(
                    adapter,
                    Entry::Shadowsocks(node) if matches!(node.uot, Some(uot::Version::V1))
                ),
            }
        }
    };
    Ok(SharedDatagrams {
        path,
        headers,
        control,
    })
}

impl SharedDatagrams {
    pub(in crate::outbound) async fn send(
        &mut self,
        address: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let frame = self.headers.frame_to(address, packet)?;
        let frame = frame.as_deref().unwrap_or(packet);
        let mut overhead = 0;
        match &mut self.path {
            Path::Direct(socket) => {
                // 某个目标不可达时按丢包处理，不影响其他目标使用的端口。
                let target = egress::dual_stack_target(socket, address);
                let _ = socket.send_to(frame, target).await;
            }
            Path::Relayed(socket) => {
                socket.send(frame).await?;
            }
            Path::Proxy {
                proxy,
                relay,
                uot_v1,
            } => {
                let target = if self.headers.prefix.is_empty() {
                    address
                } else {
                    *relay
                };
                Box::pin(proxy.send(target, frame)).await?;
                if *uot_v1 {
                    overhead = if target.is_ipv4() { 9 } else { 21 };
                }
            }
        }
        self.headers.sent(frame.len(), packet.len(), overhead);
        Ok(())
    }

    /// 各层关联结束时返回错误。`buffer` 由调用方复用。
    pub(in crate::outbound) async fn receive(
        &mut self,
        buffer: &mut Vec<u8>,
    ) -> io::Result<(SocketAddr, Vec<u8>)> {
        tokio::select! {
            biased;
            () = self.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = self.path.receive(&self.headers, buffer) => result,
        }
    }
}

impl Path {
    async fn receive(
        &mut self,
        headers: &RelayHeaders,
        buffer: &mut Vec<u8>,
    ) -> io::Result<(SocketAddr, Vec<u8>)> {
        if buffer.is_empty() && !matches!(self, Self::Proxy { .. }) {
            buffer.resize(usize::from(u16::MAX), 0);
        }
        loop {
            match self {
                Self::Direct(socket) => {
                    let (size, source) = socket.recv_from(buffer).await?;
                    headers.strip_relay(&buffer[..size]);
                    let source = SocketAddr::new(source.ip().to_canonical(), source.port());
                    return Ok((source, buffer[..size].to_vec()));
                }
                Self::Relayed(socket) => {
                    let size = socket.recv(buffer).await?;
                    if let Some(reply) = headers.reply(&buffer[..size]) {
                        return Ok(reply);
                    }
                }
                Self::Proxy { proxy, relay, .. } => {
                    let (source, frame) = Box::pin(proxy.receive()).await?;
                    if headers.prefix.is_empty() {
                        headers.strip_relay(&frame);
                        return Ok((source, frame));
                    }
                    if source == *relay
                        && let Some(reply) = headers.reply(&frame)
                    {
                        return Ok(reply);
                    }
                }
            }
        }
    }
}

impl RelayHeaders {
    /// 外层头部不变，最内层按每个包的目标重写。没有头部时返回空。
    fn frame_to(&self, address: SocketAddr, packet: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.prefix.is_empty() {
            return Ok(None);
        }
        let outer = &self.prefix[..self.outer_header_len];
        let mut frame = Vec::with_capacity(outer.len() + 22 + packet.len());
        frame.extend_from_slice(outer);
        frame.extend_from_slice(&[0; 3]);
        encode_socks_address(
            &Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
            &mut frame,
        )?;
        frame.extend_from_slice(packet);
        Ok(Some(frame))
    }

    fn sent(&self, frame: usize, payload: usize, overhead: usize) {
        for relay in &self.accounting {
            relay.guard.uploaded(match relay.header_size {
                0 => frame + overhead,
                size if size <= self.outer_header_len => frame - size,
                _ => payload,
            });
        }
    }

    fn reply(&self, frame: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        let payload = self.strip_relay(frame)?;
        // `strip_relay` 已确认头部完整。
        let (source, _) = decode_datagram(&frame[self.outer_header_len + 3..])?;
        Some((source, payload.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_innermost_header_follows_the_target() {
        let mut headers = RelayHeaders::default();
        assert!(
            headers
                .frame_to(([192, 0, 2, 1], 53).into(), b"data")
                .unwrap()
                .is_none()
        );
        let outer = [0, 0, 0, 1, 127, 0, 0, 1, 4, 56];
        headers.prefix.extend_from_slice(&outer);
        headers.outer_header_len = outer.len();
        headers
            .prefix
            .extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        for address in ["192.0.2.1:53", "[2001:db8::1]:11010"] {
            let address: SocketAddr = address.parse().unwrap();
            let frame = headers.frame_to(address, b"data").unwrap().unwrap();
            assert_eq!(frame[..outer.len()], outer);
            assert_eq!(headers.reply(&frame), Some((address, b"data".to_vec())));
            for end in 0..frame.len() - 4 {
                assert!(headers.reply(&frame[..end]).is_none());
            }
        }
    }
}
