use std::{
    collections::HashMap,
    io,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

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
        statistics::Manager,
        vless::{parse_uuid, read_target},
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer};

pub(super) struct Server {
    users: HashMap<[u8; 16], String>,
    tls: Option<TlsAcceptor>,
}

impl Server {
    pub fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        certificate: &str,
        private_key: &str,
        allow_insecure: bool,
    ) -> io::Result<Self> {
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
                let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(io::Error::other)?
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .map_err(io::Error::other)?;
                Some(TlsAcceptor::from(Arc::new(config)))
            }
        };
        let users = users
            .into_iter()
            .map(|(uuid, name)| (parse_uuid(&uuid), name))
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
        let (mut client, user, target) = timeout(HANDSHAKE_TIMEOUT, async {
            let stream = if let Some(tls) = &self.tls {
                Either::Right(Box::new(tls.accept(stream).await?))
            } else {
                Either::Left(stream)
            };
            let mut stream = BufReader::new(stream);
            let mut header = [0; 19];
            stream.read_exact(&mut header).await?;
            if header[0] != 0 || header[17] != 0 || header[18] != 1 {
                return Err(invalid("unsupported VLESS version, add-ons or command"));
            }
            let uuid: [u8; 16] = header[1..17].try_into().unwrap();
            let user = self.users.get(&uuid).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "unknown VLESS user")
            })?;
            let target = read_target(&mut stream).await?;
            Ok((
                Response {
                    stream,
                    header_written: 0,
                },
                user,
                target,
            ))
        })
        .await??;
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

struct Response<Stream> {
    stream: Stream,
    header_written: usize,
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Response<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
