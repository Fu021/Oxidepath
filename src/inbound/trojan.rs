use std::{collections::HashMap, io, net::SocketAddr, path::Path, sync::Arc};

use axum::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;

use crate::{
    outbound::{UDP_FRAME_LIMIT, encode_socks_address, trojan_password_key},
    runtime::Snapshot,
    tunnel::{Target, buffer, go_http2, grpc, replay::Replay, shadowaead, statistics::Manager},
};

use super::{
    Peer, RelayStream,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
    tls, websocket,
};

pub(super) struct Server {
    users: Arc<HashMap<[u8; 56], String>>,
    tls: Option<TlsAcceptor>,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
    ss_cipher: Option<shadowaead::Cipher>,
}

impl Server {
    pub fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        options: tls::Options<'_>,
        allow_insecure: bool,
        websocket_path: String,
        grpc_service: String,
        ss_cipher: Option<shadowaead::Cipher>,
    ) -> io::Result<Option<Self>> {
        if !websocket_path.is_empty() && !websocket_path.starts_with('/') {
            return Err(invalid("Trojan ws-path must start with a slash"));
        }
        let mut alpn = Vec::new();
        if !websocket_path.is_empty() {
            alpn.push(b"http/1.1".to_vec());
        }
        let grpc_path =
            (!grpc_service.is_empty()).then(|| Arc::from(grpc::service_path(&grpc_service)));
        if grpc_path.is_some() {
            alpn.insert(0, b"h2".to_vec());
        }
        let tls = options.acceptor(directory, alpn)?;
        if tls.is_none() && !allow_insecure && ss_cipher.is_none() {
            // The reference accepts the configuration but leaves this listener unbound.
            return Ok(None);
        }
        let users = users
            .into_iter()
            .map(|(user, password)| (trojan_password_key(&password), user))
            .collect();
        Ok(Some(Self {
            users: Arc::new(users),
            tls,
            websocket_path,
            grpc_path,
            ss_cipher,
        }))
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if self.websocket_path.is_empty() && self.grpc_path.is_none() {
            return if let Some(tls) = &self.tls {
                let stream = Box::new(tls.accept(stream).await?);
                Box::pin(self.forward_raw(stream, peer, snapshot, manager)).await
            } else {
                Box::pin(self.forward_raw(stream, peer, snapshot, manager)).await
            };
        }
        let mut negotiated = false;
        let stream = match &self.tls {
            Some(tls) => {
                let stream = tls.accept(stream).await?;
                negotiated = tls::is_http2(&stream);
                Either::Right(Box::new(stream))
            }
            None => Either::Left(stream),
        };
        Box::pin(self.serve_transport(stream, negotiated, peer, snapshot, manager)).await
    }

    /// `negotiated` 表示外层 TLS 已协商出 HTTP/2。
    pub(super) async fn serve_transport(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        negotiated: bool,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if self.websocket_path.is_empty() && self.grpc_path.is_none() {
            return if let Some(cipher) = &self.ss_cipher {
                Box::pin(forward_transport(
                    buffer::Whole(cipher.stream(stream)),
                    &self.users,
                    peer,
                    snapshot,
                    manager,
                ))
                .await
            } else {
                forward_transport(stream, &self.users, peer, snapshot, manager).await
            };
        }
        let mut prefix = Bytes::new();
        if let Some(path) = &self.grpc_path {
            let http2 = negotiated || {
                let (read, http2) = go_http2::preface(&mut stream).await?;
                prefix = read.into();
                http2
            };
            if http2 {
                return Box::pin(self.serve_grpc(
                    Replay { prefix, stream },
                    path,
                    peer,
                    snapshot,
                    manager,
                ))
                .await;
            }
            if self.websocket_path.is_empty() {
                return Ok(());
            }
        }
        let stream = BufReader::new(Replay { prefix, stream });
        let Some((transport, early_data)) = websocket::accept(stream, &self.websocket_path).await?
        else {
            return Ok(());
        };
        let transport = Replay {
            prefix: early_data,
            stream: transport,
        };
        if let Some(cipher) = &self.ss_cipher {
            Box::pin(forward_transport(
                buffer::Whole(cipher.stream(transport)),
                &self.users,
                peer,
                snapshot,
                manager,
            ))
            .await
        } else {
            Box::pin(forward_transport(
                transport,
                &self.users,
                peer,
                snapshot,
                manager,
            ))
            .await
        }
    }

    async fn serve_grpc(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        path: &Arc<str>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut connection = go_http2::accept(stream).await.map_err(io::Error::other)?;
        while let Some(accepted) = connection.accept().await {
            let (request, response) = accepted.map_err(io::Error::other)?;
            let path = Arc::clone(path);
            let websocket_path = self.websocket_path.clone();
            let peer = peer.clone();
            let manager = Arc::clone(manager);
            let users = Arc::clone(&self.users);
            let ss_cipher = self.ss_cipher.clone();
            let snapshot = Arc::clone(snapshot);
            tokio::spawn(async move {
                let result = async {
                    let Some(stream) = grpc::accept(request, response, &path, &websocket_path)?
                    else {
                        return Ok(());
                    };
                    if let Some(cipher) = ss_cipher {
                        forward_transport(
                            buffer::Whole(cipher.stream(stream)),
                            &users,
                            &peer,
                            &snapshot,
                            &manager,
                        )
                        .await
                    } else {
                        forward_transport(stream, &users, &peer, &snapshot, &manager).await
                    }
                }
                .await;
                if let Err(error) = result
                    && snapshot.config.log_level() == crate::config::LogLevel::Debug
                {
                    eprintln!("oxidepath: Trojan gRPC stream {error}");
                }
            });
        }
        Ok(())
    }

    async fn forward_raw(
        &self,
        stream: impl RelayStream,
        peer: &Peer,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if let Some(cipher) = &self.ss_cipher {
            return Box::pin(forward_transport(
                buffer::Whole(cipher.stream(stream)),
                &self.users,
                peer,
                snapshot,
                manager,
            ))
            .await;
        }
        let mut client = BufReader::new(stream);
        let (user, command, target) = read_request(&mut client, &self.users).await?;
        if command == 1 {
            return peer
                .relay(
                    client,
                    target,
                    snapshot,
                    manager,
                    ("Trojan", user),
                    Vec::new(),
                )
                .await?
                .await;
        }
        relay_udp(client, peer, snapshot, manager, user).await
    }
}

async fn forward_transport(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    users: &HashMap<[u8; 56], String>,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let mut client = BufReader::new(stream);
    let (user, command, target) = read_request(&mut client, users).await?;
    if command == 1 {
        return peer
            .relay_framed(client, target, snapshot, manager, ("Trojan", user))
            .await;
    }
    relay_udp(client, peer, snapshot, manager, user).await
}

async fn read_request<'a>(
    client: &mut BufReader<impl AsyncRead + Unpin>,
    users: &'a HashMap<[u8; 56], String>,
) -> io::Result<(&'a str, u8, Target)> {
    let mut key = [0; 56];
    client.read_exact(&mut key).await?;
    let user = users
        .get(&key)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown Trojan user"))?;
    client.read_u16().await?;
    let command = client.read_u8().await?;
    if !matches!(command, 1 | 3) {
        return Err(invalid("unsupported Trojan command"));
    }
    let address_type = client.read_u8().await?;
    let target = read_socks_target(client, address_type).await?;
    client.read_u16().await?;
    Ok((user.as_str(), command, target))
}

async fn relay_udp(
    client: BufReader<impl AsyncRead + AsyncWrite + Unpin + Send>,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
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
