use std::{io, sync::Arc};

use tokio::{net::UdpSocket, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{
    runtime::Runtime,
    tunnel::{hysteria2::realm::ServerSocket, statistics::Manager},
};

use super::{Binding, Listener, Peer, hysteria2::realm, named::Server};

pub(crate) async fn listen(
    socket: UdpSocket,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let snapshot = runtime.snapshot();
    let listener = binding.listener(&snapshot).ok_or(io::ErrorKind::NotFound)?;
    let Listener::Named(named) = &listener else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if let Some(Server::ShadowQuic(server)) = &named.server {
        return server.listen(socket, binding, runtime, manager, stop).await;
    }
    let (endpoint, registration) = match &named.server {
        Some(Server::Hysteria2(server)) => {
            if let Some(control) = &server.realm {
                let socket = Arc::new(ServerSocket::new(socket));
                let endpoint = server.wire.endpoint_over(socket.clone())?;
                let listener = Arc::new(realm::Listener::new(
                    Arc::clone(control),
                    socket,
                    snapshot,
                    Arc::clone(&named.name),
                ));
                let registration = listener.run(stop.clone(), Arc::downgrade(&runtime));
                (endpoint, Some(tokio::spawn(registration)))
            } else {
                (server.wire.endpoint(socket.into_std()?)?, None)
            }
        }
        Some(Server::Tuic(server)) => (server.wire.endpoint(socket.into_std()?)?, None),
        Some(Server::TrustTunnel(server)) => (server.endpoint(socket.into_std()?)?, None),
        Some(Server::Naive(server)) => (server.endpoint(socket.into_std()?)?, None),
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
                    let is_tuic = matches!(
                        &listener,
                        Listener::Named(named) if matches!(&named.server, Some(Server::Tuic(_)))
                    );
                    let (connection, zero_rtt) = if is_tuic {
                        let Ok(connecting) = incoming.accept() else { return; };
                        match connecting.into_0rtt() {
                            Ok((conn, accepted)) => (conn, Some(accepted)),
                            Err(connecting) => {
                                let Ok(conn) = connecting.await else { return; };
                                (conn, None)
                            }
                        }
                    } else {
                        let Ok(conn) = incoming.await else { return; };
                        (conn, None)
                    };
                    let peer = Peer {
                        accepted_tcp: false,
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
                            let _ = server.serve(&connection, zero_rtt, &peer, &snapshot, &manager).await;
                        }
                        Some(Server::Naive(server)) => {
                            let _ = server.serve_quic(&connection, &peer, &snapshot, &manager).await;
                        }
                        Some(Server::TrustTunnel(server)) => {
                            let _ = server.serve_quic(&connection, &peer, &snapshot, &manager).await;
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
    if let Some(registration) = registration {
        let _ = registration.await;
    }
    Ok(())
}
