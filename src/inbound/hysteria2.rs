use std::{
    collections::{
        BTreeMap, HashMap,
        hash_map::{DefaultHasher, Entry},
    },
    hash::{Hash, Hasher},
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt, congestion::BbrProfile};
use tokio::{io::copy_bidirectional, net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    runtime::{Runtime, Snapshot},
    tunnel::{
        Target,
        hysteria2::{Obfuscation, ReceiveWindows, server},
        quic,
        statistics::Manager,
        udp_fragments::Reassembly,
    },
};

use super::{
    Binding, HANDSHAKE_TIMEOUT, Listener, Peer, named::Server as NamedServer, socks5_udp, tls,
    write_prefix,
};

const INBOUND_TYPE: &str = "Hysteria2";

pub(super) struct Server {
    wire: server::Server,
    pub(super) revision: u64,
}

#[derive(Hash)]
pub(super) struct Options {
    pub users: BTreeMap<String, String>,
    pub obfs: String,
    pub obfs_password: String,
    pub obfs_min_packet_size: i64,
    pub obfs_max_packet_size: i64,
    pub alpn: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub ignore_client_bandwidth: bool,
    pub udp_mtu: usize,
    pub idle: u64,
    pub cwnd: i64,
    pub bbr_profile: String,
    pub stream_window: u64,
    pub connection_window: u64,
    pub max_stream_window: u64,
    pub max_connection_window: u64,
}

impl Server {
    pub(super) fn new(
        options: Options,
        directory: &Path,
        tls: tls::Options<'_>,
    ) -> io::Result<Self> {
        let mut hasher = DefaultHasher::new();
        options.hash(&mut hasher);
        tls.hash(&mut hasher);
        let revision = hasher.finish();
        let alpn = if options.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            options.alpn.into_iter().map(String::into_bytes).collect()
        };
        let tls = tls.config(directory, alpn)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 requires certificate and private-key",
            )
        })?;
        let wire = server::Server::new(
            tls,
            server::Options {
                users: options.users,
                obfuscation: Obfuscation::new(
                    &options.obfs,
                    &options.obfs_password,
                    options.obfs_min_packet_size,
                    options.obfs_max_packet_size,
                )?,
                receive_rate: options.download,
                send_rate: options.upload,
                ignore_client_bandwidth: options.ignore_client_bandwidth,
                udp_mtu: options.udp_mtu,
                windows: ReceiveWindows::new(
                    options.stream_window,
                    options.connection_window,
                    options.max_stream_window,
                    options.max_connection_window,
                ),
                cwnd: options.cwnd,
                profile: match options.bbr_profile.as_str() {
                    "conservative" => BbrProfile::Conservative,
                    "aggressive" => BbrProfile::Aggressive,
                    _ => BbrProfile::Standard,
                },
            },
        )?;
        Ok(Self { wire, revision })
    }
}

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
    let Some(NamedServer::Hysteria2(server)) = &named.server else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let endpoint = server.wire.endpoint(socket.into_std()?)?;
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
                    let Some(NamedServer::Hysteria2(server)) = &named.server else { return; };
                    let _ = serve(&server.wire, &connection, &peer, &snapshot, &manager).await;
                    server::close(&connection);
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    close_endpoint(endpoint, tasks).await;
    Ok(())
}

async fn close_endpoint(endpoint: Endpoint, mut tasks: JoinSet<()>) {
    endpoint.close(VarInt::from_u32(0), b"");
    tasks.shutdown().await;
    endpoint.wait_idle().await;
}

async fn serve(
    server: &server::Server,
    connection: &Connection,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let (user, _http3) = server.authenticate(connection).await?;
    tokio::select! {
        result = serve_tcp(connection, peer, snapshot, manager, &user) => result,
        result = serve_udp(server, connection, peer, snapshot, manager, &user) => result,
    }
}

async fn serve_tcp(
    connection: &Connection,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: &Arc<str>,
) -> io::Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept_bi() => {
                let (send, receive) = request.map_err(io::Error::other)?;
                let peer = peer.clone();
                let snapshot = snapshot.clone();
                let manager = manager.clone();
                let user = user.clone();
                streams.spawn(async move {
                    let _ = forward_tcp(send, receive, &peer, &snapshot, &manager, &user).await;
                });
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
}

async fn forward_tcp(
    mut send: SendStream,
    mut receive: RecvStream,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let target = timeout(HANDSHAKE_TIMEOUT, server::read_tcp(&mut receive)).await??;
    // Keep the QUIC send half available until routing and the origin dial complete.
    let mut prefix = Vec::new();
    let origin = peer
        .sniff_and_open(
            &mut receive,
            target,
            snapshot,
            manager,
            (INBOUND_TYPE, user),
            &mut prefix,
        )
        .await;
    if let Err(error) = &origin {
        server::respond(&mut send, Some(&error.to_string())).await?;
    }
    let mut origin = origin?;
    server::respond(&mut send, None).await?;
    let mut stream = quic::Stream::new(send, receive, Arc::new(()), 32 * 1024);
    let mut cancelled = origin.guard.cancelled.clone();
    tokio::select! {
        result = async {
            write_prefix(&mut origin, &prefix).await?;
            copy_bidirectional(&mut stream, &mut origin).await
        } => { result?; }
        _ = cancelled.changed() => {}
    }
    Ok(())
}

struct UdpSession {
    stream: mpsc::Sender<socks5_udp::Packet>,
    fragments: Reassembly<Target>,
}

struct Reply(server::Association);

impl socks5_udp::DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let _ = self.0.send(source, payload).await;
    }
}

async fn serve_udp(
    server: &server::Server,
    connection: &Connection,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: &Arc<str>,
) -> io::Result<()> {
    let mut sessions = HashMap::new();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            packet = connection.read_datagram() => {
                let packet = packet.map_err(io::Error::other)?;
                let Some(id) = server::datagram_id(&packet) else { continue; };
                let Some(fragment) = server::datagram(packet) else { continue; };
                let active = sessions.len();
                let state = match sessions.entry(id) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) if active < 1024 => {
                        let (stream, queued) = mpsc::channel(128);
                        let reply = Reply(server.association(connection.clone(), id));
                        let snapshot = snapshot.clone();
                        let peer = peer.clone();
                        let manager = manager.clone();
                        let user = user.clone();
                        tasks.spawn(async move {
                            socks5_udp::run_session(queued, reply, &snapshot, &peer, &manager, (INBOUND_TYPE, &user)).await;
                            id
                        });
                        entry.insert(UdpSession { stream, fragments: server::reassembly() })
                    }
                    Entry::Vacant(_) => continue,
                };
                if let Some((target, payload)) = state.fragments.receive(fragment) {
                    let _ = state.stream.try_send(socks5_udp::Packet { target, payload });
                }
            }
            Some(Ok(id)) = tasks.join_next(), if !tasks.is_empty() => { sessions.remove(&id); }
        }
    }
}
