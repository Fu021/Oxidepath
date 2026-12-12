use std::{collections::BTreeMap, io, path::Path, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;

use crate::{
    runtime::Snapshot,
    tunnel::{anytls, statistics::Manager},
};

use super::{HANDSHAKE_TIMEOUT, Peer, tcp::read_socks_target, tls, uot};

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
    ) -> io::Result<Self> {
        let tls = tls.acceptor(directory, Vec::new())?;
        if tls.is_none() && !allow_insecure {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS without certificates requires allow-insecure",
            ));
        }
        Ok(Self {
            tls,
            session: anytls::Server::new(users, padding)?,
        })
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
                    let pipe = stream.accept().await?;
                    uot::dispatch(pipe, target, &peer, &snapshot, &manager, ("AnyTLS", &user)).await
                }
            })
            .await
    }
}
