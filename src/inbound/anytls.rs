use std::{collections::BTreeMap, io, path::Path, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, copy, split},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;

use crate::{
    runtime::Snapshot,
    tunnel::{anytls, statistics::Manager, uot::Version},
};

use super::{HANDSHAKE_TIMEOUT, Peer, tcp::read_socks_target, tls, uot, write_prefix};

pub(super) struct Server {
    tls: Option<TlsAcceptor>,
    session: anytls::Server,
}

impl Server {
    pub(super) fn new(
        users: BTreeMap<String, String>,
        padding: Option<&str>,
        directory: &Path,
        tls: tls::Options<'_>,
        allow_insecure: bool,
    ) -> io::Result<Option<Self>> {
        let tls = tls.acceptor(directory, Vec::new())?;
        if tls.is_none() && !allow_insecure {
            // The reference accepts the configuration but leaves this listener unbound.
            return Ok(None);
        }
        Ok(Some(Self {
            tls,
            session: anytls::Server::new(users, padding)?,
        }))
    }

    pub(super) async fn serve(
        &self,
        connection: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let connection = match &self.tls {
            Some(tls) => Either::Left(timeout(HANDSHAKE_TIMEOUT, tls.accept(connection)).await??),
            None => Either::Right(connection),
        };
        self.serve_transport(connection, peer, snapshot, manager)
            .await
    }

    pub(super) async fn serve_transport(
        &self,
        connection: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut connection = BufReader::with_capacity(16 * 1024, connection);
        let user = timeout(
            HANDSHAKE_TIMEOUT,
            self.session.authenticate(&mut connection),
        )
        .await??;
        self.session
            .serve(connection, |mut stream| {
                let peer = peer.clone();
                let snapshot = snapshot.clone();
                let manager = manager.clone();
                let user = user.clone();
                async move {
                    let kind = stream.pipe.read_u8().await?;
                    let target = read_socks_target(&mut stream.pipe, kind).await?;
                    let mut pipe = stream.accept().await?;
                    let identity = ("AnyTLS", user.as_ref());
                    if Version::for_host(&target.host).is_some()
                        || peer.mux_padding(&target).is_some()
                    {
                        return uot::dispatch(pipe, target, &peer, &snapshot, &manager, identity)
                            .await;
                    }
                    let mut prefix = Vec::new();
                    let mut origin = peer
                        .sniff_and_open(
                            &mut pipe,
                            target,
                            &snapshot,
                            &manager,
                            identity,
                            &mut prefix,
                        )
                        .await?;
                    let mut cancelled = origin.guard.cancelled.clone();
                    tokio::select! {
                        _ = cancelled.changed() => Ok(()),
                        result = async {
                            write_prefix(&mut origin, &prefix).await?;
                            relay_stream(pipe, origin).await
                        } => result,
                    }
                }
            })
            .await
    }
}

// AnyTLS FIN closes the whole stream. Flush preceding uploads,
// but don't keep the connection open waiting for a reverse FIN.
async fn relay_stream(
    pipe: impl AsyncRead + AsyncWrite + Unpin,
    origin: impl AsyncRead + AsyncWrite + Unpin,
) -> io::Result<()> {
    let (mut upload, mut reply) = split(pipe);
    let (mut download, mut request) = split(origin);
    tokio::select! {
        biased;
        result = copy(&mut upload, &mut request) => {
            result?;
            request.shutdown().await
        }
        result = copy(&mut download, &mut reply) => {
            result?;
            reply.shutdown().await
        }
    }
}
