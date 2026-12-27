mod hopping;

pub(super) use hopping::hysteria2_socket;

use std::{io, net::SocketAddr, sync::Arc};

use quinn::AsyncUdpSocket;
use tokio::net::UdpSocket;

use crate::{config::Config, dns::Resolver, egress, tunnel::quic};

use super::socks5::{DatagramDial, Socks5Outbound, chained_datagrams, outbound_datagrams};

pub(super) enum DatagramTransport {
    Direct(UdpSocket),
    Chain(Box<Socks5Outbound>),
}

impl DatagramTransport {
    pub(super) fn into_quic_socket(self, address: SocketAddr) -> Arc<dyn AsyncUdpSocket> {
        quic::relayed_socket(address, QuicDatagram::new(self))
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
        Ok(Self::Chain(Box::new(association.into())))
    }

    // 指定前置节点时经报文出站拨号，仍需原始套接字的调用方使用 open_with。
    pub(super) async fn open_outbound(
        address: SocketAddr,
        owner: &str,
        dialer: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        options: egress::SocketOptions<'_>,
    ) -> io::Result<Self> {
        if dialer.is_empty() {
            return Self::open_with(address, dialer, config, resolver, options).await;
        }
        let association = outbound_datagrams(
            config,
            resolver,
            address,
            dialer,
            owner,
            DatagramDial::Fixed,
        )
        .await?;
        Ok(Self::Chain(Box::new(association)))
    }

    pub(super) async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.send(packet).await.map(|_| ()),
            Self::Chain(association) => tokio::select! {
                biased;
                () = association.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = association.datagrams.send(packet) => result,
            },
        }
    }

    pub(super) async fn recv(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv(packet).await,
            Self::Chain(association) => tokio::select! {
                biased;
                () = association.control.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = association.datagrams.recv_connected(packet) => result,
            },
        }
    }
}

struct QuicDatagram {
    transport: DatagramTransport,
    buffer: Vec<u8>,
}

impl QuicDatagram {
    fn new(transport: DatagramTransport) -> Self {
        Self {
            transport,
            buffer: vec![0; usize::from(u16::MAX)],
        }
    }
}

pub(super) async fn hopping_datagram(
    address: SocketAddr,
    server_port: u16,
    owner: &str,
    dialer: &str,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<impl quic::Datagram + use<>> {
    let transport = if dialer.is_empty() {
        DatagramTransport::open_with(
            address,
            dialer,
            config,
            resolver,
            egress::SocketOptions::default(),
        )
        .await?
    } else {
        let association = outbound_datagrams(
            config,
            resolver,
            address,
            dialer,
            owner,
            DatagramDial::HysteriaHop(server_port),
        )
        .await?;
        DatagramTransport::Chain(Box::new(association))
    };
    Ok(QuicDatagram::new(transport))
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
    owner: &str,
    dialer: &str,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<Option<Arc<dyn AsyncUdpSocket>>> {
    if dialer.is_empty() {
        return Ok(None);
    }
    let transport = DatagramTransport::open_outbound(
        address,
        owner,
        dialer,
        config,
        resolver,
        egress::SocketOptions::default(),
    )
    .await?;
    Ok(Some(transport.into_quic_socket(address)))
}
