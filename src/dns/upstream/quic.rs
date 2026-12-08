use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use hickory_proto::op::Message;
use quinn::{Connection, Endpoint, TransportConfig, VarInt, crypto::rustls::QuicClientConfig};
use tokio::sync::Mutex;

use crate::{outbound::quic_dns_config, tunnel::quic};

use super::{MAX_DNS_PACKET, encrypted::EncryptedTarget, parse_response, route::Dialer};

pub(super) const KEEP_ALIVE: Duration = Duration::from_secs(20);
const QUIC_NO_ERROR: VarInt = VarInt::from_u32(0);
const QUIC_INTERNAL_ERROR: VarInt = VarInt::from_u32(1);

struct ActiveConnection {
    _endpoint: Endpoint,
    connection: Connection,
}

pub(crate) struct QuicServer {
    target: EncryptedTarget,
    client_config: quinn::ClientConfig,
    active: Mutex<Option<ActiveConnection>>,
}

impl PartialEq for QuicServer {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
    }
}

impl Eq for QuicServer {}

impl Drop for QuicServer {
    fn drop(&mut self) {
        if let Some(active) = self.active.get_mut().take() {
            active.connection.close(QUIC_NO_ERROR, b"");
        }
    }
}

impl QuicServer {
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        let target = EncryptedTarget::parse(value)?;
        let tls = quic_dns_config(
            "doq",
            target.options.skip_cert_verify,
            &target.options.name_cert_verify,
        )?;
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(KEEP_ALIVE));
        client_config.transport_config(Arc::new(transport));
        Ok(Self {
            target,
            client_config,
            active: Mutex::new(None),
        })
    }

    pub(super) fn address(&self) -> Option<SocketAddr> {
        self.target.address()
    }

    pub(super) async fn exchange(
        &self,
        dialer: &Dialer<'_>,
        request: &Message,
    ) -> io::Result<Message> {
        let target = self.target.target();
        self.exchange_with(request, || dialer.quic(&self.client_config, &target))
            .await
    }

    pub(crate) fn target(&self) -> crate::tunnel::Target {
        self.target.target()
    }

    pub(crate) async fn exchange_over<D, SocketFuture>(
        &self,
        address: SocketAddr,
        request: &Message,
        socket: impl Fn() -> SocketFuture + Sync,
    ) -> io::Result<Message>
    where
        D: quic::Datagram,
        SocketFuture: Future<Output = io::Result<D>> + Send,
    {
        self.exchange_with(request, || async {
            quic::connect_over(
                &self.client_config,
                address,
                &self.target.host,
                socket().await?,
            )
            .await
        })
        .await
    }

    pub(super) async fn exchange_numeric(&self, request: &Message) -> io::Result<Message> {
        self.exchange_with(request, || self.open_numeric()).await
    }

    async fn exchange_with<Open, Fut>(&self, request: &Message, open: Open) -> io::Result<Message>
    where
        Open: Fn() -> Fut,
        Fut: Future<Output = io::Result<(Endpoint, Connection)>>,
    {
        let mut outgoing = request.clone();
        outgoing.metadata.id = 0;
        let payload = outgoing.to_vec().map_err(io::Error::other)?;
        if payload.len() > MAX_DNS_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS message exceeds 65535 bytes",
            ));
        }
        let (connection, reused) = self.get_connection(&open).await?;
        let mut result = exchange_stream(&connection, &payload, &outgoing).await;
        if result.is_err() && reused {
            self.invalidate(connection.stable_id(), QUIC_NO_ERROR).await;
            let (fresh, _) = self.get_connection(&open).await?;
            result = exchange_stream(&fresh, &payload, &outgoing).await;
            if result.is_err() {
                self.invalidate(fresh.stable_id(), QUIC_INTERNAL_ERROR)
                    .await;
            }
        } else if result.is_err() {
            self.invalidate(connection.stable_id(), QUIC_INTERNAL_ERROR)
                .await;
        }
        let mut response = result?;
        response.metadata.id = request.metadata.id;
        Ok(response)
    }

    async fn get_connection<Open, Fut>(&self, open: &Open) -> io::Result<(Connection, bool)>
    where
        Open: Fn() -> Fut,
        Fut: Future<Output = io::Result<(Endpoint, Connection)>>,
    {
        let mut guard = self.active.lock().await;
        if let Some(active) = guard.as_ref()
            && active.connection.close_reason().is_none()
        {
            return Ok((active.connection.clone(), true));
        }
        if let Some(stale) = guard.take() {
            stale.connection.close(QUIC_NO_ERROR, b"");
        }
        let (endpoint, connection) = open().await?;
        *guard = Some(ActiveConnection {
            _endpoint: endpoint,
            connection: connection.clone(),
        });
        Ok((connection, false))
    }

    async fn open_numeric(&self) -> io::Result<(Endpoint, Connection)> {
        let address = self.address().ok_or(io::ErrorKind::InvalidInput)?;
        quic::connect(&self.client_config, address, &self.target.host).await
    }

    async fn invalidate(&self, stable_id: usize, code: VarInt) {
        let mut guard = self.active.lock().await;
        if guard
            .as_ref()
            .is_some_and(|active| active.connection.stable_id() == stable_id)
            && let Some(active) = guard.take()
        {
            active.connection.close(code, b"");
        }
    }
}

async fn exchange_stream(
    connection: &Connection,
    payload: &[u8],
    outgoing: &Message,
) -> io::Result<Message> {
    let (mut send, mut receive) = connection.open_bi().await.map_err(io::Error::other)?;
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    send.write_all(&frame).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    let mut length = [0u8; 2];
    receive
        .read_exact(&mut length)
        .await
        .map_err(io::Error::other)?;
    let size = usize::from(u16::from_be_bytes(length));
    if size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty DNS-over-QUIC response",
        ));
    }
    let mut buffer = vec![0u8; size];
    receive
        .read_exact(&mut buffer)
        .await
        .map_err(io::Error::other)?;
    parse_response(&buffer, outgoing)
}
