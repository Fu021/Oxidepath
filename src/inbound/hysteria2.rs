mod masquerade;
pub(super) mod realm;

use std::{
    collections::{
        BTreeMap, HashMap,
        hash_map::{DefaultHasher, Entry},
    },
    hash::{Hash, Hasher},
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, OnceLock},
};

use quinn::{Connection, SendStream};
use tokio::{
    sync::{Notify, mpsc},
    task::JoinSet,
};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target, bbr,
        http3::{self, Raw, Reader},
        hysteria2::{Obfuscation, ReceiveWindows, server},
        statistics::Manager,
        udp_fragments::Reassembly,
    },
};

use super::{Peer, relay_opened, socks5_udp, tls, uot};
use masquerade::Masquerade;

const INBOUND_TYPE: &str = "Hysteria2";

pub(super) struct Server {
    pub(super) wire: Arc<server::Server>,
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
                profile: bbr::Profile::named(&options.bbr_profile),
            },
        )?;
        let masquerade = Masquerade::parse(&options.masquerade)?;
        let realm =
            crate::outbound::hysteria2::realm::Client::listener(options.realm_opts, directory);
        let enabled = realm.is_ok();
        Ok(Self {
            wire: Arc::new(wire),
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
        let session = Arc::new(Session {
            http: http3::Connection::start(connection.clone()).await?,
            connection: connection.clone(),
            wire: Arc::clone(&self.wire),
            masquerade: Arc::clone(&self.masquerade),
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
            user: OnceLock::new(),
            datagrams: Notify::new(),
        });
        let mut streams = JoinSet::new();
        let accept = async {
            loop {
                tokio::select! {
                    stream = connection.accept_bi() => {
                        let (send, receive) = stream?;
                        let session = Arc::clone(&session);
                        streams.spawn(async move {
                            let _ = session.stream(send, Reader::new(receive)).await;
                        });
                    }
                    Some(_) = streams.join_next(), if !streams.is_empty() => {}
                }
            }
        };
        tokio::select! {
            result = accept => result,
            result = session.udp() => result,
            () = session.http.unidirectional() => Ok(()),
        }
    }
}

/// 一条连接。请求与转发各自占用一条流，互不等待。
struct Session {
    http: http3::Connection,
    connection: Connection,
    wire: Arc<server::Server>,
    masquerade: Arc<Masquerade>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    /// 认证通过的用户。
    user: OnceLock<Arc<str>>,
    datagrams: Notify,
}

impl Session {
    async fn stream(&self, send: SendStream, mut reader: Reader) -> io::Result<()> {
        let kind = reader.peek_varint().await;
        if kind == Some(server::TCP_REQUEST)
            && let Some(user) = self.user.get()
        {
            let stream = Raw::new(send, reader, server::accepted);
            return forward_tcp(stream, &self.peer, &self.snapshot, &self.manager, user).await;
        }
        Box::pin(self.page(send, reader)).await
    }

    async fn page(&self, send: SendStream, reader: Reader) -> io::Result<()> {
        let Some(exchange) = self.http.request(send, reader).await else {
            return Ok(());
        };
        if server::is_auth(&exchange.head) {
            if self.user.get().is_some() {
                return exchange.finish_empty(self.wire.repeat_auth()).await;
            }
            let request = &exchange.head.request;
            if let Some((user, response)) = self.wire.authenticate(&self.connection, request) {
                let _ = self.user.set(user);
                if let Some(response) = response {
                    let result = exchange.finish_empty(response).await;
                    self.datagrams.notify_one();
                    return result;
                }
            }
        }
        self.masquerade.respond(exchange, &self.snapshot).await
    }

    async fn udp(&self) -> io::Result<()> {
        self.datagrams.notified().await;
        let user = self.user.get().ok_or(io::ErrorKind::PermissionDenied)?;
        serve_udp(
            &self.wire,
            &self.connection,
            &self.peer,
            &self.snapshot,
            &self.manager,
            user,
        )
        .await
    }
}

async fn forward_tcp(
    mut stream: Raw,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let target = server::read_tcp(&mut stream).await?;
    // 官方客户端收到应答才让应用发数据。固定版把应答留到目标有数据时再发，由客户端先说话的
    // 协议因此一直等待（#3706）。这里拨通就应答，嗅探要等客户端数据时提前到拨号之前。
    if crate::tunnel::uot::Version::for_host(&target.host).is_some()
        || peer.mux_padding(&target).is_some()
    {
        stream.greet().await?;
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
    let config = &snapshot.config;
    let resolver = snapshot.resolver.as_deref();
    if config
        .sniffer
        .awaits_client(&target, peer.source.ip(), config, resolver)
    {
        stream.greet().await?;
    }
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
        .await?;
    if !crate::tunnel::is_rejected(&origin.stream) {
        stream.greet().await?;
    }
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
