use std::{
    collections::HashMap,
    io,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use axum::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs::default_provider,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_util::either::Either;

use crate::{
    outbound::tls_material,
    runtime::Snapshot,
    tunnel::{
        Target,
        statistics::Manager,
        vless::{PACKET_ADDR_HOST, parse_uuid, read_target},
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer, vless_udp, websocket};

pub(super) struct Server {
    users: HashMap<[u8; 16], String>,
    tls: Option<TlsAcceptor>,
    websocket_path: String,
}

impl Server {
    pub fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        certificate: &str,
        private_key: &str,
        allow_insecure: bool,
        websocket_path: String,
    ) -> io::Result<Self> {
        if !websocket_path.is_empty() && !websocket_path.starts_with('/') {
            return Err(invalid("VLESS ws-path must start with a slash"));
        }
        let tls = match (certificate, private_key) {
            ("", "") if allow_insecure => None,
            ("", "") => return Err(invalid("VLESS listener requires TLS or allow-insecure")),
            ("", _) | (_, "") => {
                return Err(invalid("VLESS TLS requires certificate and private-key"));
            }
            (certificate, private_key) => {
                let certificate = tls_material(directory, certificate)?;
                let chain = CertificateDer::pem_slice_iter(&certificate)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(io::Error::other)?;
                let private_key = tls_material(directory, private_key)?;
                let key = PrivateKeyDer::from_pem_slice(&private_key).map_err(io::Error::other)?;
                let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(io::Error::other)?
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .map_err(io::Error::other)?;
                if !websocket_path.is_empty() {
                    config.alpn_protocols = vec![b"http/1.1".to_vec()];
                }
                Some(TlsAcceptor::from(Arc::new(config)))
            }
        };
        let users = users
            .into_iter()
            .map(|(uuid, name)| (parse_uuid(&uuid), name))
            .collect();
        Ok(Self {
            users,
            tls,
            websocket_path,
        })
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let (mut client, user, request) = timeout(HANDSHAKE_TIMEOUT, async {
            let stream = if let Some(tls) = &self.tls {
                Either::Right(Box::new(tls.accept(stream).await?))
            } else {
                Either::Left(stream)
            };
            let stream = BufReader::new(stream);
            let (transport, early_data) = if self.websocket_path.is_empty() {
                (Either::Left(stream), Bytes::new())
            } else {
                websocket::accept(stream, &self.websocket_path).await?
            };
            let mut stream = Response {
                stream: transport,
                early_data,
                header_written: 0,
            };
            let mut header = [0; 19];
            stream.read_exact(&mut header).await?;
            if header[0] != 0 || header[17] != 0 {
                return Err(invalid("unsupported VLESS version or add-ons"));
            }
            let uuid: [u8; 16] = header[1..17].try_into().unwrap();
            let user = self.users.get(&uuid).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "unknown VLESS user")
            })?;
            let request = match header[18] {
                1 => Request::Tcp(read_target(&mut stream).await?),
                2 => {
                    let target = read_target(&mut stream).await?;
                    Request::Udp(if target.host == PACKET_ADDR_HOST {
                        vless_udp::Request::PacketAddr
                    } else {
                        vless_udp::Request::Fixed(target)
                    })
                }
                3 => Request::Udp(vless_udp::Request::Xudp),
                _ => return Err(invalid("unsupported VLESS command")),
            };
            Ok((stream, user, request))
        })
        .await??;
        let target = match request {
            Request::Tcp(target) => target,
            Request::Udp(request) => {
                return vless_udp::relay(client, request, peer, snapshot, manager, user).await;
            }
        };
        let mut origin = peer.open(target, snapshot, manager, "Vless", user).await?;
        let mut cancelled = origin.guard.cancelled.clone();
        tokio::select! {
            result = copy_bidirectional(&mut client, &mut origin) => {
                result?;
            }
            _ = cancelled.changed() => {}
        }
        Ok(())
    }
}

enum Request {
    Tcp(Target),
    Udp(vless_udp::Request),
}

struct Response<Stream> {
    stream: Stream,
    early_data: Bytes,
    header_written: usize,
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Response<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.early_data.is_empty() {
            let count = output.remaining().min(self.early_data.len());
            output.put_slice(&self.early_data.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Response<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        const HEADER: [u8; 2] = [0, 0];
        while self.header_written < HEADER.len() {
            let remaining = &HEADER[self.header_written..];
            let written = ready!(Pin::new(&mut self.stream).poll_write(context, remaining))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.header_written += written;
        }
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
