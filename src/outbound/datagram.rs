use std::{io, net::SocketAddr, sync::Arc};

use tokio::net::UdpSocket;

use crate::{config::Config, dns::Resolver, egress};

use super::socks5::{Socks5Association, chained_datagrams};

pub(super) enum DatagramTransport {
    Direct(UdpSocket),
    Socks5(Box<Socks5Association>),
}

impl DatagramTransport {
    pub(super) async fn open(
        address: SocketAddr,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Self> {
        if dialer.is_empty() {
            let socket = egress::udp(address, None).await?;
            socket.connect(address).await?;
            return Ok(Self::Direct(socket));
        }
        let association = chained_datagrams(config, resolver, address, dialer, None).await?;
        Ok(Self::Socks5(Box::new(association)))
    }

    pub(super) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send(packet).await?,
            Self::Socks5(association) => tokio::select! {
                biased;
                () = association.control.closed() => return Err(io::ErrorKind::ConnectionAborted.into()),
                result = association.datagrams.send(packet) => result?,
            },
        };
        Ok(())
    }

    pub(super) async fn recv(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv(packet).await,
            Self::Socks5(association) => tokio::select! {
                biased;
                () = association.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = association.datagrams.recv(packet) => result,
            },
        }
    }
}
