use std::{io, net::SocketAddr, sync::Arc};

use quinn::AsyncUdpSocket;
use tokio::net::UdpSocket;

use crate::{config::Config, dns::Resolver, egress, tunnel::quic};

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
        Self::open_with(
            address,
            dialer,
            config,
            resolver,
            egress::SocketOptions::default(),
        )
        .await
    }

    pub(super) async fn open_with(
        address: SocketAddr,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        options: egress::SocketOptions<'_>,
    ) -> io::Result<Self> {
        if dialer.is_empty() {
            let socket = egress::udp_with(address, options).await?;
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

struct QuicDatagram {
    transport: DatagramTransport,
    buffer: Vec<u8>,
}

pub(super) async fn quic_datagram(
    address: SocketAddr,
    dialer: &str,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<impl quic::Datagram + use<>> {
    let transport = DatagramTransport::open(address, dialer, config, resolver).await?;
    Ok(QuicDatagram {
        transport,
        buffer: vec![0; usize::from(u16::MAX)],
    })
}

impl quic::Datagram for QuicDatagram {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.transport.send(packet).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let size = self.transport.recv(&mut self.buffer).await?;
        Ok(self.buffer[..size].to_vec())
    }
}

pub(super) async fn quic_socket(
    address: SocketAddr,
    dialer: &str,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Option<Arc<dyn AsyncUdpSocket>>> {
    if dialer.is_empty() {
        return Ok(None);
    }
    let datagram = quic_datagram(address, dialer, config, resolver).await?;
    Ok(Some(quic::relayed_socket(address, datagram)))
}
