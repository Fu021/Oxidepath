use std::{io, net::SocketAddr, sync::Arc};

use futures_util::{Sink, SinkExt, StreamExt};
use serde::Deserialize;
use tokio::{io::AsyncWriteExt, sync::mpsc, time::timeout};
use tokio_util::bytes::Bytes;

use crate::{
    runtime::Snapshot,
    tunnel::{
        BoxedProxyStream,
        snell::{
            Version, obfs,
            server::{self, Command, Session},
        },
        statistics::Manager,
    },
};

use super::{
    HANDSHAKE_TIMEOUT, Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct ObfsOptions {
    mode: String,
}

pub(super) struct Server {
    psk: Bytes,
    version: Version,
    obfs: Option<obfs::ServerMode>,
    udp: bool,
}

impl Server {
    pub(super) fn new(
        psk: String,
        version: i64,
        mode: &str,
        obfs: ObfsOptions,
        udp: bool,
    ) -> io::Result<Self> {
        if psk.is_empty() {
            return Err(invalid("Snell listener requires psk"));
        }
        if version != 6 && !mode.is_empty() {
            return Err(invalid("Snell listener mode requires version 6"));
        }
        let version = match version {
            1 => Version::V1,
            2 => Version::V2,
            3 => Version::V3,
            0 | 4 | 5 => Version::V4,
            6 if !obfs.mode.is_empty() => {
                return Err(invalid("Snell v6 does not support simple obfuscation"));
            }
            6 => Version::v6(mode, &psk)?,
            _ => return Err(invalid("unsupported Snell listener version")),
        };
        let obfs = match obfs.mode.as_str() {
            "" => None,
            "http" => Some(obfs::ServerMode::Http),
            "tls" => Some(obfs::ServerMode::Tls),
            _ => return Err(invalid("invalid Snell listener obfuscation mode")),
        };
        Ok(Self {
            psk: Bytes::from(psk),
            version,
            obfs,
            udp,
        })
    }

    pub(super) async fn serve(
        &self,
        connection: super::tcp::Socket,
        outer_user: String,
        peer: &Peer,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let connection: BoxedProxyStream = match self.obfs {
            Some(obfs) => Box::new(obfs::ServerSocket::new(connection, obfs)),
            None => Box::new(connection),
        };
        let mut session = Session::new(connection, self.psk.clone(), &self.version);
        let mut command = timeout(HANDSHAKE_TIMEOUT, session.command()).await??;
        loop {
            match command {
                Command::Ping => return session.pong().await,
                Command::Tcp {
                    target,
                    user,
                    reuse,
                } => {
                    let user = if user.is_empty() { &outer_user } else { &user };
                    let mut stream = session.tcp(reuse);
                    let result = peer
                        .forward_framed(&mut stream, target, snapshot, manager, ("Snell", user))
                        .await;
                    stream.shutdown().await?;
                    if !reuse {
                        return result;
                    }
                }
                Command::Udp { user } if self.udp => {
                    let user = if user.is_empty() { &outer_user } else { &user };
                    return serve_udp(session, peer, snapshot, manager, user).await;
                }
                Command::Udp { .. } => return Err(io::ErrorKind::PermissionDenied.into()),
            }
            command = session.command().await?;
        }
    }
}

async fn serve_udp(
    session: Session,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let (mut reader, writer) = session.udp().await?;
    let (packets, queued) = mpsc::channel(128);
    let read = async move {
        while let Some(frame) = reader.next().await.transpose()? {
            if frame.is_empty() {
                break;
            }
            let (target, payload) = server::udp_request(&frame)?;
            if packets
                .send(Packet {
                    target,
                    payload: payload.to_vec(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = read => result,
        _ = run_session(queued, Reply(writer), snapshot, peer, manager, ("Snell", user)) => Ok(()),
    }
}

struct Reply<W>(W);

impl<W: Sink<Bytes, Error = io::Error> + Unpin + Send> DatagramReply for Reply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        if server::udp_reply(buffer, source, payload).is_ok() {
            let _ = self.0.send(Bytes::copy_from_slice(buffer)).await;
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
