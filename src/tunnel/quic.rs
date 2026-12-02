use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use quinn::{ClientConfig, Connection, Endpoint, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) async fn connect(
    config: &ClientConfig,
    address: SocketAddr,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let endpoint = Endpoint::client(bind_address(address))?;
    connect_endpoint(endpoint, config, address, server_name).await
}

pub(super) fn bind_address(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    }
}

pub(super) async fn connect_endpoint(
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
