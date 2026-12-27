//! Hysteria2 在同一条 UDP 拨号链上切换目标端口，向 QUIC 保持单一逻辑对端。

use std::{io, net::SocketAddr, sync::Arc};

use quinn::AsyncUdpSocket;
use tokio::time::Instant;

use crate::{
    config::Config,
    dns::Resolver,
    outbound::socks5::{DatagramDial, Socks5Outbound, outbound_datagrams},
    tunnel::{hysteria2::PortHopping, quic},
};

pub(in crate::outbound) async fn hysteria2_socket(
    address: SocketAddr,
    owner: &str,
    dialer: &str,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    hopping: Option<&PortHopping>,
) -> io::Result<Option<Arc<dyn AsyncUdpSocket>>> {
    let Some(hopping) = hopping.filter(|_| !dialer.is_empty()) else {
        return super::quic_socket(address, owner, dialer, config, resolver).await;
    };
    let path = outbound_datagrams(
        config,
        resolver,
        address,
        dialer,
        owner,
        DatagramDial::Hysteria2Hop,
    )
    .await?;
    let datagram = Hopping {
        path,
        ports: hopping.clone(),
        next: Instant::now() + hopping.next_interval(),
        buffer: Vec::new(),
    };
    Ok(Some(quic::relayed_socket(address, datagram)))
}

struct Hopping {
    path: Socks5Outbound,
    ports: PortHopping,
    next: Instant,
    buffer: Vec<u8>,
}

impl quic::Datagram for Hopping {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        // 没有待发送的包时不唤醒转发任务。只在到期后选一次新端口。
        let now = Instant::now();
        if now >= self.next {
            self.path
                .datagrams
                .set_target_port(self.ports.choose_port());
            self.next = now + self.ports.next_interval();
        }
        tokio::select! {
            biased;
            () = self.path.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = self.path.datagrams.send(packet) => result,
        }
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let ports = &self.ports;
        tokio::select! {
            biased;
            () = self.path.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = self.path.datagrams.receive_on_ports(&mut self.buffer, |port| ports.allows(port)) => result,
        }
    }
}
