mod masquerade;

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

use hyper::body::Bytes;
use quinn::{Connection, RecvStream, SendStream, congestion::BbrProfile};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target,
        hysteria2::{Obfuscation, ReceiveWindows, server},
        quic,
        statistics::Manager,
        udp_fragments::Reassembly,
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer, relay_opened, socks5_udp, tls};
use masquerade::Masquerade;

const INBOUND_TYPE: &str = "Hysteria2";

pub(super) struct Server {
    pub(super) wire: server::Server,
    pub(super) revision: u64,
    masquerade: Masquerade,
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
    pub masquerade: String,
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
        let masquerade = Masquerade::parse(&options.masquerade)?;
        Ok(Self {
            wire,
            revision,
            masquerade,
        })
    }
    pub(super) async fn serve(
        &self,
        connection: &Connection,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut http3 =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(io::Error::other)?;
        let user = loop {
            let request = http3
                .accept()
                .await
                .map_err(io::Error::other)?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let (request, mut stream) =
                request.resolve_request().await.map_err(io::Error::other)?;
            if let Some((user, response)) = self.wire.authenticate(connection, &request) {
                stream
                    .send_response(response)
                    .await
                    .map_err(io::Error::other)?;
                stream.finish().await.map_err(io::Error::other)?;
                break user;
            }
            self.masquerade.respond(stream, request, snapshot).await?;
        };
        tokio::select! {
            result = serve_tcp(connection, peer, snapshot, manager, &user) => result,
            result = serve_udp(&self.wire, connection, peer, snapshot, manager, &user) => result,
        }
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
    let origin = origin?;
    server::respond(&mut send, None).await?;
    let mut stream = quic::Stream::new(send, receive, Arc::new(()), 32 * 1024);
    relay_opened(&mut stream, origin, &prefix).await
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
