mod relay;

use std::{
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, SendStream, TokioRuntime,
};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::egress;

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

pub(crate) fn relayed_endpoint(socket: Arc<dyn AsyncUdpSocket>) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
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
    if options.interface.is_none() && options.mark == 0 && !egress::uses_socket_options() {
        return Endpoint::client(egress::udp_address(address));
    }
    let socket = udp_socket_with(address, options)?;
    Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
}

pub(super) fn udp_socket(address: SocketAddr, interface: Option<&str>) -> io::Result<UdpSocket> {
    udp_socket_with(
        address,
        egress::SocketOptions {
            interface,
            ..egress::SocketOptions::default()
        },
    )
}

pub(super) fn udp_socket_with(
    address: SocketAddr,
    options: egress::SocketOptions<'_>,
) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(egress::udp_address(address))?;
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

pub(crate) struct Stream {
    send: SendStream,
    receive: Box<dyn AsyncRead + Unpin + Send>,
    _session: Arc<dyn Send + Sync>,
    pub(super) download_buffer: usize,
}

impl Stream {
    pub fn new(
        send: SendStream,
        receive: impl AsyncRead + Unpin + Send + 'static,
        session: Arc<dyn Send + Sync>,
        download_buffer: usize,
    ) -> Self {
        Self {
            send,
            receive: Box::new(receive),
            _session: session,
            download_buffer,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.receive).poll_read(context, buffer)
    }
}

impl AsyncWrite for Stream {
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
        Pin::new(&mut self.send).poll_shutdown(context)
    }
}
