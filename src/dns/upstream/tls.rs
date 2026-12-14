use std::{collections::VecDeque, io, net::SocketAddr, sync::Mutex};

use hickory_proto::op::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_util::either::Either;

use crate::{
    egress,
    outbound::{TlsClient, tls_dns_client},
};

use super::{
    encrypted::EncryptedTarget,
    exchange_frame,
    route::{Dialer, Tcp},
};

const MAX_IDLE_CONNECTIONS: usize = 8;

pub(crate) struct TlsServer {
    target: EncryptedTarget,
    client: TlsClient,
    idle: Mutex<VecDeque<TlsStream<Tcp>>>,
}

impl PartialEq for TlsServer {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
    }
}

impl Eq for TlsServer {}

impl TlsServer {
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        let target = EncryptedTarget::parse(value)?;
        let client = tls_dns_client(
            &target.host,
            target.options.skip_cert_verify,
            &target.options.name_cert_verify,
        )?;
        Ok(Self {
            target,
            client,
            idle: Mutex::new(VecDeque::new()),
        })
    }

    pub(super) fn address(&self) -> Option<SocketAddr> {
        self.target.address()
    }

    pub(super) async fn exchange(
        &self,
        dialer: &Dialer<'_>,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if dialer.selector.is_direct() {
            return self
                .exchange_with(packet, request, || async {
                    let addresses = self.target.addresses(dialer.bootstrap).await?;
                    egress::connect(&addresses, None).await.map(Either::Left)
                })
                .await;
        }
        let target = self.target();
        self.exchange_with(packet, request, || dialer.tcp(&target))
            .await
    }

    pub(crate) fn target(&self) -> crate::tunnel::Target {
        self.target.target()
    }

    pub(crate) async fn exchange_on(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        exchange_frame(self.client.connect_stream(stream).await?, packet, request).await
    }

    pub(super) async fn exchange_numeric(
        &self,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        let address = self.address().ok_or(io::ErrorKind::InvalidInput)?;
        let addresses = [address];
        self.exchange_with(packet, request, || async {
            egress::connect(&addresses, None).await.map(Either::Left)
        })
        .await
    }

    async fn exchange_with<Dial, Fut>(
        &self,
        packet: &[u8],
        request: &Message,
        dial: Dial,
    ) -> io::Result<Message>
    where
        Dial: Fn() -> Fut,
        Fut: Future<Output = io::Result<Tcp>>,
    {
        loop {
            let idle = (!self.target.options.disable_reuse)
                .then(|| self.idle.lock().unwrap().pop_back())
                .flatten();
            let reused = idle.is_some();
            let mut stream = match idle {
                Some(stream) => stream,
                None => self.client.connect_stream(dial().await?).await?,
            };
            match exchange_frame(&mut stream, packet, request).await {
                Ok(response) => {
                    if !self.target.options.disable_reuse {
                        let mut idle = self.idle.lock().unwrap();
                        if idle.len() == MAX_IDLE_CONNECTIONS {
                            idle.pop_front();
                        }
                        idle.push_back(stream);
                    }
                    return Ok(response);
                }
                Err(error) if !reused => return Err(error),
                Err(_) => {}
            }
        }
    }
}
