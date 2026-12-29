use std::{collections::BTreeMap, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    runtime::{Runtime, Snapshot},
    tunnel::{
        mieru::{
            self, Pattern, SOCKS_CONNECT, SOCKS_UDP_ASSOCIATE, Session, Users, packet,
            pattern::TrafficPattern, stream,
        },
        statistics::Manager,
        sudoku,
    },
};

use super::{
    Binding, Listener, Peer,
    named::Server as NamedServer,
    socks5_udp::{DatagramReply, Packet, run_session},
};

const INBOUND_TYPE: &str = "Mieru";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The reply mihomo sends before dialing: success, bound to 0.0.0.0:0.
const REPLY: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

/// The mieru-specific fields of a named listener.
#[derive(Default)]
pub(crate) struct Options {
    pub transport: String,
    pub users: BTreeMap<String, String>,
    pub traffic_pattern: String,
    pub user_hint_is_mandatory: bool,
    pub tcp_idle_timeout: i64,
}

pub(crate) struct Server {
    users: Arc<Users>,
    pattern: Pattern,
    tcp_idle: Option<stream::IdleTimeout>,
    /// Listens on UDP rather than TCP.
    pub udp: bool,
}

impl Server {
    /// Validates like mihomo's `buildMieruServerConfig`, which fails config parsing.
    pub fn new(options: Options) -> Result<Self, String> {
        let fail = |message: String| {
            Err(format!(
                "failed to build mieru server config: failed to validate mieru option: {message}"
            ))
        };
        let udp = match options.transport.as_str() {
            "TCP" => false,
            "UDP" => true,
            _ => return fail("transport must be TCP or UDP".into()),
        };
        if options.users.is_empty() {
            return fail("users is empty".into());
        }
        for (name, password) in &options.users {
            if name.is_empty() {
                return fail("username is empty".into());
            }
            if password.is_empty() {
                return fail("password is empty".into());
            }
        }
        let pattern = if options.traffic_pattern.is_empty() {
            TrafficPattern::default()
        } else {
            match TrafficPattern::parse(&options.traffic_pattern) {
                Ok(pattern) => pattern,
                Err(error) => {
                    return fail(format!(
                        "invalid traffic pattern {:?}: {error}",
                        options.traffic_pattern
                    ));
                }
            }
        };
        if options.tcp_idle_timeout != 0 && options.tcp_idle_timeout < 60 {
            return fail("invalid TCP idle timeout: mininum supported value is 60".into());
        }
        Ok(Self {
            users: Arc::new(Users::new(options.users, options.user_hint_is_mandatory)),
            pattern: Arc::new(pattern.effective()),
            tcp_idle: (options.tcp_idle_timeout > 0).then(|| {
                stream::IdleTimeout::new(Duration::from_secs(options.tcp_idle_timeout as u64))
            }),
            udp,
        })
    }

    /// Serves the sessions of one TCP underlay.
    pub(super) async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let (accept, mut accepted) = mpsc::channel(16);
        let underlay = stream::serve(
            stream,
            Arc::clone(&self.users),
            Arc::clone(&self.pattern),
            peer.source,
            accept,
            self.tcp_idle,
        );
        let mut sessions = JoinSet::new();
        tokio::pin!(underlay);
        loop {
            tokio::select! {
                () = &mut underlay => break,
                Some(session) = accepted.recv() => {
                    let peer = Peer {
                        accepted_tcp: peer.accepted_tcp,
                        source: peer.source,
                        inbound: peer.inbound,
                        dscp: peer.dscp,
                        listener: peer.listener.clone(),
                    };
                    let snapshot = Arc::clone(snapshot);
                    let manager = Arc::clone(manager);
                    sessions.spawn(async move {
                        let _ = handle(session, peer, snapshot, manager).await;
                    });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        // Sessions end with their underlay.
        sessions.shutdown().await;
        Ok(())
    }
}

/// Serves a UDP mieru listener until `stop`.
pub(crate) async fn listen_udp(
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
    let Some(NamedServer::Mieru(server)) = &named.server else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let local = socket.local_addr()?;
    let (accept, mut accepted) = mpsc::channel(64);
    let underlay = packet::serve(
        socket,
        Arc::clone(&server.users),
        Arc::clone(&server.pattern),
        accept,
        stop.clone(),
    );
    tokio::pin!(underlay);
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            () = &mut underlay => break,
            Some(session) = accepted.recv() => {
                let snapshot = runtime.snapshot();
                let Some(listener) = binding.listener(&snapshot) else { continue };
                let peer = Peer { accepted_tcp: false, source: session.remote, inbound: local, dscp: 0, listener };
                let manager = Arc::clone(&manager);
                sessions.spawn(async move {
                    let _ = handle(session, peer, snapshot, manager).await;
                });
            }
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
    sessions.shutdown().await;
    Ok(())
}

/// mihomo's `Accept` and `Handle`: read the request, reply success, then relay.
async fn handle(
    mut session: Session,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let (command, target) = timeout(REQUEST_TIMEOUT, mieru::read_socks(&mut session))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    session.write_all(&REPLY).await?;
    let user = session.user.clone();
    match command {
        SOCKS_CONNECT => {
            peer.forward_framed(session, target, &snapshot, &manager, (INBOUND_TYPE, &user))
                .await
        }
        SOCKS_UDP_ASSOCIATE => datagrams(session, &peer, &snapshot, &manager, &user).await,
        _ => Ok(()),
    }
}

/// `PacketOverStreamTunnel` carrying SOCKS5 UDP datagrams; one UDP session.
async fn datagrams(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let (mut reader, writer) = split(stream);
    let (packets, queued) = mpsc::channel(128);
    let read = async move {
        let mut received = Vec::new();
        loop {
            while let Some(datagram) = mieru::take_datagram(&mut received)? {
                // `socks5.DecodeUDPPacket`: a bad header ends the association.
                if datagram.len() < 4 || datagram[2] != 0 {
                    return Ok(());
                }
                let Some((target, length)) = sudoku::decode_address(&datagram[3..]) else {
                    return Ok(());
                };
                let payload = datagram[3 + length..].to_vec();
                if packets.send(Packet { target, payload }).await.is_err() {
                    return Ok(());
                }
            }
            if reader.read_buf(&mut received).await? == 0 {
                return Ok::<_, io::Error>(());
            }
        }
    };
    tokio::select! {
        result = read => result,
        _ = run_session(queued, Reply(writer), snapshot, peer, manager, (INBOUND_TYPE, user)) => Ok(()),
    }
}

struct Reply<W>(W);

impl<W: AsyncWrite + Unpin + Send> DatagramReply for Reply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        buffer.clear();
        buffer.extend_from_slice(&[0, 0, 0]);
        let source = crate::tunnel::Target {
            host: source.ip().to_canonical().to_string(),
            port: source.port(),
        };
        if sudoku::encode_address(&source, buffer).is_err() {
            return;
        }
        buffer.extend_from_slice(payload);
        let Ok(framed) = mieru::frame_datagram(buffer) else {
            return;
        };
        if self.0.write_all(&framed).await.is_ok() {
            let _ = self.0.flush().await;
        }
    }
}
