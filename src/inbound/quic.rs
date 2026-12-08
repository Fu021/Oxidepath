use std::{io, sync::Arc};

use tokio::{net::UdpSocket, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{runtime::Runtime, tunnel::statistics::Manager};

use super::{Binding, Listener, Peer, named::Server};

pub(crate) async fn listen(
    socket: UdpSocket,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let listener = binding
        .listener(&runtime.snapshot())
        .ok_or(io::ErrorKind::NotFound)?;
    let Listener::Named(named) = &listener else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let socket = socket.into_std()?;
    let endpoint = match &named.server {
        Some(Server::Hysteria2(server)) => server.wire.endpoint(socket)?,
        Some(Server::Tuic(server)) => server.wire.endpoint(socket)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let local = endpoint.local_addr()?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            Some(incoming) = endpoint.accept() => {
                let snapshot = runtime.snapshot();
                let Some(listener) = binding.listener(&snapshot) else { continue; };
                let manager = manager.clone();
                tasks.spawn(async move {
                    let Ok(connection) = incoming.await else { return; };
                    let peer = Peer {
                        source: connection.remote_address(),
                        inbound: local,
                        dscp: 0,
                        listener,
                    };
                    let Listener::Named(named) = &peer.listener else { return; };
                    match &named.server {
                        Some(Server::Hysteria2(server)) => {
                            let _ = server.serve(&connection, &peer, &snapshot, &manager).await;
                        }
                        Some(Server::Tuic(server)) => {
                            let _ = server.serve(&connection, &peer, &snapshot, &manager).await;
                        }
                        _ => {}
                    }
                    connection.close(0u32.into(), b"");
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    endpoint.close(0u32.into(), b"");
    tasks.shutdown().await;
    endpoint.wait_idle().await;
    Ok(())
}
