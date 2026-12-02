use std::{collections::HashMap, io, net::SocketAddr, path::Path, sync::Arc};

use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split},
    net::TcpStream,
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    outbound::{UDP_FRAME_LIMIT, encode_socks_address, trojan_password_key},
    runtime::Snapshot,
    tunnel::{Target, statistics::Manager},
};

use super::{
    HANDSHAKE_TIMEOUT, Peer, RelayStream, relay,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
    tls,
};

pub(super) struct Server {
    users: HashMap<[u8; 56], String>,
    tls: Option<TlsAcceptor>,
}

impl Server {
    pub fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        options: tls::Options<'_>,
        allow_insecure: bool,
    ) -> io::Result<Self> {
        let tls = options.acceptor(directory, Vec::new())?;
        if tls.is_none() && !allow_insecure {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Trojan listener requires TLS or allow-insecure",
            ));
        }
        let users = users
            .into_iter()
            .map(|(user, password)| (trojan_password_key(&password), user))
            .collect();
        Ok(Self { users, tls })
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if let Some(tls) = &self.tls {
            let stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??;
            self.forward(stream, peer, snapshot, manager).await
        } else {
            self.forward(stream, peer, snapshot, manager).await
        }
    }

    async fn forward(
        &self,
        stream: impl RelayStream,
        peer: &Peer,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut client = BufReader::new(stream);
        let (user, command, target) = timeout(HANDSHAKE_TIMEOUT, async {
            let mut key = [0; 56];
            client.read_exact(&mut key).await?;
            let user = self.users.get(&key).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "unknown Trojan user")
            })?;
            client.read_u16().await?;
            let command = client.read_u8().await?;
            if !matches!(command, 1 | 3) {
                return Err(invalid("unsupported Trojan command"));
            }
            let address_type = client.read_u8().await?;
            let target = read_socks_target(&mut client, address_type).await?;
            client.read_u16().await?;
            Ok((user, command, target))
        })
        .await??;
        if command == 1 {
            let origin = peer.open(target, snapshot, manager, "Trojan", user).await?;
            return relay(client, origin, &[]).await;
        }
        let (mut reader, writer) = split(client);
        let (sender, receiver) = mpsc::channel(16);
        let receive = async {
            loop {
                let address_type = reader.read_u8().await?;
                if !matches!(address_type, 1 | 4) {
                    return Err(invalid("invalid Trojan UDP address"));
                }
                let target = read_socks_target(&mut reader, address_type).await?;
                let length = usize::from(reader.read_u16().await?);
                if length > UDP_FRAME_LIMIT {
                    return Err(invalid("Trojan UDP packet too large"));
                }
                reader.read_u16().await?;
                let mut payload = vec![0; length];
                reader.read_exact(&mut payload).await?;
                if sender.send(Packet { target, payload }).await.is_err() {
                    return Ok(());
                }
            }
        };
        tokio::select! {
            result = receive => result,
            _ = run_session(receiver, Reply(writer), snapshot, peer, manager, ("Trojan", user)) => Ok(()),
        }
    }
}

struct Reply<Writer>(Writer);

impl<Writer: AsyncWrite + Unpin + Send> DatagramReply for Reply<Writer> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let target = Target {
            host: source.ip().to_string(),
            port: source.port(),
        };
        for chunk in payload
            .chunks(UDP_FRAME_LIMIT)
            .chain(payload.is_empty().then_some(&[][..]))
        {
            buffer.clear();
            if encode_socks_address(&target, buffer).is_err() {
                return;
            }
            buffer.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            buffer.extend_from_slice(b"\r\n");
            buffer.extend_from_slice(chunk);
            if self.0.write_all(buffer).await.is_err() {
                return;
            }
        }
        let _ = self.0.flush().await;
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
