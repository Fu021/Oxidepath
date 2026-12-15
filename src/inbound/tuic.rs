use std::{
    collections::{
        HashMap,
        hash_map::{DefaultHasher, Entry},
    },
    hash::{Hash, Hasher},
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

use quinn::{Connection, RecvStream, SendStream};
use tokio::{
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::timeout,
};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target, quic,
        statistics::Manager,
        tuic::{
            RelayMode,
            server::{self, Commands, Event, Session},
        },
        udp_fragments::Reassembly,
        uot::Version,
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer, relay_opened, socks5_udp, tls, uot};

const INBOUND_TYPE: &str = "Tuic";

pub(super) struct Server {
    pub(super) wire: server::Server,
    pub(super) revision: u64,
}

impl Server {
    pub(super) fn new(
        options: server::Options,
        directory: &Path,
        tls: tls::Options<'_>,
        alpn: Vec<String>,
    ) -> io::Result<Self> {
        let mut hasher = DefaultHasher::new();
        options.hash(&mut hasher);
        tls.hash(&mut hasher);
        alpn.hash(&mut hasher);
        let revision = hasher.finish();
        let alpn = if alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            alpn.into_iter().map(String::into_bytes).collect()
        };
        let tls = tls.config(directory, alpn)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC requires certificate and private-key",
            )
        })?;
        let wire = server::Server::new(tls, options)?;
        Ok(Self { wire, revision })
    }

    pub(super) async fn serve(
        &self,
        connection: &Connection,
        zero_rtt: Option<quinn::ZeroRttAccepted>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let (session, commands) = self.wire.authenticate(connection, zero_rtt).await?;
        let session = Arc::new(session);
        tokio::select! {
            result = serve_tcp(&session, connection, peer, snapshot, manager) => result,
            result = serve_udp(&session, commands, connection, peer, snapshot, manager) => result,
        }
    }
}

async fn serve_tcp(
    session: &Arc<Session>,
    connection: &Connection,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept_bi() => {
                let (send, receive) = request.map_err(io::Error::other)?;
                let session = session.clone();
                let peer = peer.clone();
                let snapshot = snapshot.clone();
                let manager = manager.clone();
                streams.spawn(async move {
                    let _ = forward_tcp(&session, send, receive, &peer, &snapshot, &manager).await;
                });
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
}

async fn forward_tcp(
    session: &Arc<Session>,
    mut send: SendStream,
    mut receive: RecvStream,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let target = timeout(HANDSHAKE_TIMEOUT, session.request(&mut receive)).await??;
    let identity = (INBOUND_TYPE, &session.user[..]);
    if Version::for_host(&target.host).is_some() || peer.mux_padding(&target).is_some() {
        session.respond(&mut send, true).await?;
        let stream = quic::Stream::new(send, receive, session.clone(), 8 * 1024);
        return uot::dispatch(stream, target, peer, snapshot, manager, identity).await;
    }
    let mut prefix = Vec::new();
    let origin = peer
        .sniff_and_open(
            &mut receive,
            target,
            snapshot,
            manager,
            identity,
            &mut prefix,
        )
        .await;
    session.respond(&mut send, origin.is_ok()).await?;
    let mut stream = quic::Stream::new(send, receive, session.clone(), 8 * 1024);
    relay_opened(&mut stream, origin?, &prefix).await
}

struct UdpSession {
    stream: mpsc::Sender<socks5_udp::Packet>,
    fragments: Reassembly<Target>,
    relay: AbortHandle,
}

struct Reply(server::Association);

impl socks5_udp::DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let _ = self.0.send(source, payload).await;
    }
}

async fn serve_udp(
    session: &Session,
    mut commands: Commands,
    connection: &Connection,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let mut associations = HashMap::<u32, UdpSession>::new();
    let mut tasks = JoinSet::new();
    loop {
        let (packet, mode) = tokio::select! {
            packet = connection.read_datagram() => (packet.map_err(io::Error::other)?, RelayMode::Native),
            packet = commands.next(connection) => (packet?, RelayMode::Stream),
            Some(Ok((task,id))) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                if let Entry::Occupied(active) = associations.entry(id)
                    && active.get().relay.id() == task
                {
                    active.remove();
                }
                continue;
            }
        };
        let Some(event) = session.event(packet) else {
            continue;
        };
        let (id, fragment) = match event {
            Event::Dissociate(id) => {
                if let Some(state) = associations.remove(&id) {
                    state.relay.abort();
                }
                continue;
            }
            Event::Packet(id, fragment) => (id, fragment),
        };
        let active = associations.len();
        let state = match associations.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if active < 1024 => {
                let (stream, queued) = mpsc::channel(128);
                let reply = Reply(session.association(connection.clone(), id, mode));
                let peer = peer.clone();
                let snapshot = snapshot.clone();
                let manager = manager.clone();
                let user = session.user.clone();
                let relay = tasks.spawn(async move {
                    socks5_udp::run_session(
                        queued,
                        reply,
                        &snapshot,
                        &peer,
                        &manager,
                        (INBOUND_TYPE, &user),
                    )
                    .await;
                    id
                });
                entry.insert(UdpSession {
                    stream,
                    fragments: server::reassembly(),
                    relay,
                })
            }
            Entry::Vacant(_) => continue,
        };
        if let Some((target, payload)) = state.fragments.receive(fragment) {
            let _ = state
                .stream
                .try_send(socks5_udp::Packet { target, payload });
        }
    }
}
