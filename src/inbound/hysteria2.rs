mod masquerade;
pub(super) mod realm;
mod streams;

use std::{
    collections::{
        BTreeMap, HashMap,
        hash_map::{DefaultHasher, Entry},
    },
    hash::{Hash, Hasher},
    io,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use hyper::{Request, Response, body::Bytes};
use quinn::{Connection, congestion::BbrProfile};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target,
        hysteria2::{Obfuscation, ReceiveWindows, server},
        statistics::Manager,
        udp_fragments::Reassembly,
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer, relay_opened, socks5_udp, tls, uot};
use masquerade::{Masquerade, RequestStream};

const INBOUND_TYPE: &str = "Hysteria2";

pub(super) struct Server {
    pub(super) wire: server::Server,
    pub(super) revision: u64,
    pub(super) realm: Option<Arc<crate::outbound::hysteria2::realm::Client>>,
    pub(super) enabled: bool,
    masquerade: Arc<Masquerade>,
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
    pub realm_opts: crate::outbound::hysteria2::realm::Options,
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
        let realm =
            crate::outbound::hysteria2::realm::Client::listener(options.realm_opts, directory);
        let enabled = realm.is_ok();
        Ok(Self {
            wire,
            revision,
            realm: realm.ok().flatten().map(Arc::new),
            enabled,
            masquerade: Arc::new(masquerade),
        })
    }
    pub(super) async fn serve(
        &self,
        connection: &Connection,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let (tcp_send, mut tcp) = mpsc::channel(1024);
        let authenticated = Arc::new(AtomicBool::new(false));
        let backend =
            streams::Incoming::new(connection.clone(), tcp_send, Arc::clone(&authenticated));
        let mut http3 = Http3::new(backend).await.map_err(io::Error::other)?;
        let mut pages = JoinSet::new();
        let user = loop {
            let (request, stream) = next_page(&mut http3, &mut pages).await?;
            if let Some((user, response)) = self.wire.authenticate(connection, &request) {
                authenticated.store(true, Ordering::Release);
                respond_auth(stream, response).await?;
                break user;
            }
            self.page(&mut pages, stream, request, snapshot);
        };
        let http = async {
            loop {
                let (request, stream) = next_page(&mut http3, &mut pages).await?;
                if let Some(response) = self.wire.repeat_auth(&request) {
                    respond_auth(stream, response).await?;
                } else {
                    self.page(&mut pages, stream, request, snapshot);
                }
            }
        };
        tokio::select! {
            result = http => result,
            result = serve_tcp(&mut tcp, peer, snapshot, manager, &user) => result,
            result = serve_udp(&self.wire, connection, peer, snapshot, manager, &user) => result,
        }
    }

    fn page(
        &self,
        pages: &mut JoinSet<()>,
        stream: RequestStream,
        request: Request<()>,
        snapshot: &Arc<Snapshot>,
    ) {
        let snapshot = Arc::clone(snapshot);
        let masquerade = Arc::clone(&self.masquerade);
        pages.spawn(async move {
            let _ = masquerade.respond(stream, request, &snapshot).await;
        });
    }
}

type Http3 = h3::server::Connection<streams::Incoming, Bytes>;

async fn next_page(
    http3: &mut Http3,
    pages: &mut JoinSet<()>,
) -> io::Result<(Request<()>, RequestStream)> {
    loop {
        tokio::select! {
            next = http3.accept() => {
                let next = next.map_err(io::Error::other)?.ok_or(io::ErrorKind::UnexpectedEof)?;
                return next.resolve_request().await.map_err(io::Error::other);
            }
            Some(_) = pages.join_next(), if !pages.is_empty() => {}
        }
    }
}

async fn respond_auth(mut stream: RequestStream, response: Response<()>) -> io::Result<()> {
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)
}

async fn serve_tcp(
    incoming: &mut mpsc::Receiver<streams::Stream>,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: &Arc<str>,
) -> io::Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            request = incoming.recv() => {
                let stream = request.ok_or(io::ErrorKind::UnexpectedEof)?;
                let peer = peer.clone();
                let snapshot = snapshot.clone();
                let manager = manager.clone();
                let user = user.clone();
                streams.spawn(async move {
                    let _ = forward_tcp(stream, &peer, &snapshot, &manager, &user).await;
                });
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
}

async fn forward_tcp(
    mut stream: streams::Stream,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let target = timeout(HANDSHAKE_TIMEOUT, server::read_tcp(&mut stream)).await??;
    if crate::tunnel::uot::Version::for_host(&target.host).is_some()
        || peer.mux_padding(&target).is_some()
    {
        // These streams carry their own destinations after the QUIC response.
        server::respond(&mut stream, None).await?;
        return uot::dispatch(
            stream,
            target,
            peer,
            snapshot,
            manager,
            (INBOUND_TYPE, user),
        )
        .await;
    }
    // Keep the QUIC send half available until routing and the origin dial complete.
    let mut prefix = Vec::new();
    let origin = peer
        .sniff_and_open(
            &mut stream,
            target,
            snapshot,
            manager,
            (INBOUND_TYPE, user),
            &mut prefix,
        )
        .await;
    if let Err(error) = &origin {
        server::respond(&mut stream, Some(&error.to_string())).await?;
    }
    let origin = origin?;
    server::respond(&mut stream, None).await?;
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
