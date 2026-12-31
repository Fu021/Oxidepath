mod relay;

use std::{
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, SendStream, TokioRuntime,
    TransportConfig, VarInt,
};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{egress, tunnel::buffer};

/// Bytes of received datagrams that a connection keeps until they are read.
const DATAGRAM_BUFFER: usize = 1_250_000;

/// The number of streams that the servers of mihomo allow a client to open.
pub(crate) const UNLIMITED_STREAMS: VarInt = match VarInt::from_u64(1 << 60) {
    Ok(streams) => streams,
    Err(_) => panic!("the number of streams is out of range"),
};

/// The defaults of quic-go with datagrams enabled.
pub(crate) fn datagram_transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    transport
}

pub(crate) async fn connect(
    config: &ClientConfig,
    address: SocketAddr,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let endpoint = client_endpoint(address, None)?;
    connect_endpoint(endpoint, config, address, server_name).await
}

pub(crate) trait Datagram: Send + 'static {
    fn send(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn receive(&mut self) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

pub(crate) fn relayed_socket(
    address: SocketAddr,
    datagram: impl Datagram,
) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(relay::Socket::new(address, datagram))
}

pub(crate) async fn connect_over(
    config: &ClientConfig,
    address: SocketAddr,
    server_name: &str,
    datagram: impl Datagram,
) -> io::Result<(Endpoint, Connection)> {
    let endpoint = relayed_endpoint(relayed_socket(address, datagram))?;
    connect_endpoint(endpoint, config, address, server_name).await
}

/// An endpoint configuration for sockets that send straight to the network.
///
/// The first packets have the 1280 bytes of quic-go. Where the route is too narrow for them, as
/// over Tailscale, they shrink to the 1200 bytes that every QUIC path carries.
pub(crate) fn endpoint_config(options: egress::SocketOptions<'_>) -> EndpointConfig {
    /// The size that quic-go starts with and what the obfuscations of Hysteria add to it.
    const COMFORTABLE: usize = 1280 + 8;

    let interface = options.interface.map(str::to_owned);
    let mark = options.mark;
    let mut config = EndpointConfig::default();
    config.initial_mtu_limit(move |remote| {
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let options = egress::SocketOptions {
            interface: interface.as_deref(),
            mark,
            ..egress::SocketOptions::default()
        };
        match egress::route_payload(remote, options) {
            Some(payload) if payload < COMFORTABLE => 1200,
            _ => u16::MAX,
        }
    });
    config
}

pub(crate) fn relayed_endpoint(socket: Arc<dyn AsyncUdpSocket>) -> io::Result<Endpoint> {
    wrapped_endpoint(EndpointConfig::default(), socket)
}

pub(crate) fn wrapped_endpoint(
    config: EndpointConfig,
    socket: Arc<dyn AsyncUdpSocket>,
) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(config, None, socket, Arc::new(TokioRuntime))
}

pub(crate) fn client_endpoint(
    address: SocketAddr,
    interface: Option<&str>,
) -> io::Result<Endpoint> {
    client_endpoint_with(
        address,
        egress::SocketOptions {
            interface,
            ..egress::SocketOptions::default()
        },
    )
}

pub(crate) fn client_endpoint_with(
    address: SocketAddr,
    options: egress::SocketOptions<'_>,
) -> io::Result<Endpoint> {
    let socket = udp_socket_with(address, options)?;
    Endpoint::new(
        endpoint_config(options),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
}

pub(crate) fn udp_socket_with(
    address: SocketAddr,
    options: egress::SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(egress::udp_address(address, options))?;
    egress::configure_socket(SockRef::from(&socket), address, options)?;
    Ok(socket)
}

pub(crate) async fn connect_endpoint(
    endpoint: Endpoint,
    config: &ClientConfig,
    address: SocketAddr,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let connection = endpoint
        .connect_with(config.clone(), address, server_name)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    Ok((endpoint, connection))
}

pub(crate) struct Stream<Writer = SendStream> {
    send: Writer,
    receive: Box<dyn AsyncRead + Unpin + Send>,
    _session: Arc<dyn Send + Sync>,
    half_close: bool,
}

impl<Writer> Stream<Writer> {
    pub fn new(
        send: Writer,
        receive: impl AsyncRead + Unpin + Send + 'static,
        session: Arc<dyn Send + Sync>,
    ) -> Self {
        Self {
            send,
            receive: Box::new(receive),
            _session: session,
            half_close: false,
        }
    }

    /// Some protocols map TCP FIN to a unidirectional QUIC FIN and allow a reply.
    pub fn with_half_close(mut self) -> Self {
        self.half_close = true;
        self
    }
}

impl<Writer: Unpin> AsyncRead for Stream<Writer> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.receive).poll_read(context, buffer)
    }
}

impl<Writer: AsyncWrite + Unpin> AsyncWrite for Stream<Writer> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.send).poll_shutdown(context))?;
        if !self.half_close {
            buffer::close_whole();
        }
        Poll::Ready(Ok(()))
    }
}
