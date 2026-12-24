mod fallback;

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn_jls::{
    Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig, VarInt,
    crypto::rustls::QuicServerConfig, rustls,
};
use serde::Deserialize;
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    outbound::shadowquic_versions,
    runtime::{Runtime, Snapshot},
    tunnel::{
        Target, quic,
        shadowquic::{self, Association, Session},
        statistics::Manager,
    },
};

use super::{Binding, HANDSHAKE_TIMEOUT, Peer, relay_opened, socks5_udp, uot};

const INBOUND_TYPE: &str = "ShadowQuic";

#[derive(Default, Deserialize, Hash)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Upstream {
    addr: String,
    sni: String,
    proxy: String,
    rate_limit: u64,
}

#[derive(Hash)]
pub(super) struct Options {
    pub(super) users: Vec<(String, String)>,
    pub(super) upstream: Upstream,
    pub(super) bandwidth: shadowquic::Bandwidth,
    pub(super) cwnd: i64,
    pub(super) alpn: Vec<String>,
    pub(super) versions: Vec<String>,
    pub(super) zero_rtt: bool,
    pub(super) max_idle_time: u64,
    pub(super) recv_window_conn: u64,
    pub(super) recv_window: u64,
    pub(super) max_datagram_frame_size: i64,
    pub(super) disable_mtu_discovery: bool,
    pub(super) congestion: String,
    pub(super) profile: String,
}

pub(super) struct Server {
    pub(super) revision: u64,
    versions: Vec<String>,
    upstream: Upstream,
    bandwidth: shadowquic::Bandwidth,
    zero_rtt: bool,
    config: ServerConfig,
}

impl Server {
    pub(super) fn new(options: Options) -> io::Result<Self> {
        let mut revision = DefaultHasher::new();
        options.hash(&mut revision);
        let revision = revision.finish();
        let upstream = options.upstream.addr.trim();
        if upstream.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowquic: jls-upstream.addr is required",
            ));
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key_pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .map_err(io::Error::other)?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.signing_key.serialize_der());
        let mut tls =
            rustls::ServerConfig::builder_with_details(provider, crate::ntp::time_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(io::Error::other)?
                .with_no_client_auth()
                .with_single_cert(vec![key_pair.cert.der().clone()], key.into())
                .map_err(io::Error::other)?;
        tls.alpn_protocols = if options.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            options.alpn.into_iter().map(String::into_bytes).collect()
        };
        if options.zero_rtt {
            tls.max_early_data_size = u32::MAX;
        }
        let server_name = (!options.upstream.sni.is_empty())
            .then(|| options.upstream.sni.clone())
            .or_else(|| {
                let host = upstream.rsplit_once(':').map_or(upstream, |(host, _)| host);
                let host = host.trim_matches(['[', ']']);
                (!host.is_empty() && !host.contains(':') && host.parse::<IpAddr>().is_err())
                    .then(|| host.to_owned())
            });
        tls.jls_config = rustls::jls::JlsServerConfig {
            enable: true,
            users: options
                .users
                .into_iter()
                .map(|(username, password)| rustls::jls::JlsUser::new(&password, &username))
                .collect(),
            upstream_addr: Some(upstream.to_owned()),
            upstream_sni: server_name,
            rate_limit: if options.upstream.rate_limit == 0 {
                u64::MAX
            } else {
                options.upstream.rate_limit
            },
        }
        .into();
        let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let mut config = ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        let (stream_window, max_stream_window) =
            window(options.recv_window_conn, shadowquic::STREAM_WINDOW)?;
        let (connection_window, max_connection_window) =
            window(options.recv_window, shadowquic::CONNECTION_WINDOW)?;
        transport
            .shadowquic(true)
            .initial_rtt(Duration::from_millis(100))
            .initial_mtu(1280)
            .max_concurrent_bidi_streams(1024u32.into())
            .max_concurrent_uni_streams(1024u32.into())
            .stream_receive_window(stream_window)
            .receive_window(connection_window)
            .receive_window_limits(
                max_stream_window,
                max_connection_window,
                std::time::Instant::now,
            )
            .max_idle_timeout(Some(
                Duration::from_millis(if options.max_idle_time == 0 {
                    30_000
                } else {
                    options.max_idle_time
                })
                .try_into()
                .map_err(io::Error::other)?,
            ));
        shadowquic::configure_datagrams(&mut transport, options.max_datagram_frame_size)?;
        if options.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        shadowquic::configure_congestion(
            &mut transport,
            &options.congestion,
            options.cwnd,
            &options.profile,
        );
        config.transport_config(Arc::new(transport));
        Ok(Self {
            revision,
            versions: options.versions,
            upstream: options.upstream,
            bandwidth: options.bandwidth,
            zero_rtt: options.zero_rtt,
            config,
        })
    }

    pub(super) async fn listen(
        &self,
        socket: UdpSocket,
        binding: Binding,
        runtime: Arc<Runtime>,
        manager: Arc<Manager>,
        stop: CancellationToken,
    ) -> io::Result<()> {
        let mut protocol = EndpointConfig::default();
        let versions = shadowquic_versions(&self.versions)?;
        protocol
            .grease_quic_bit(false)
            .supported_versions(versions.clone());
        let socket = socket.into_std()?;
        let replies = Arc::new(UdpSocket::from_std(socket.try_clone()?)?);
        let mut forwards = fallback::install(&mut protocol, versions, &self.upstream, replies);
        let endpoint = Endpoint::new(
            protocol,
            Some(self.config.clone()),
            socket,
            Arc::new(TokioRuntime),
        )?;
        let local = endpoint.local_addr()?;
        let bandwidth = self.bandwidth;
        let zero_rtt = self.zero_rtt;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                Some(forward) = forwards.recv() => {
                    tasks.spawn(forward.run(runtime.snapshot(), manager.clone()));
                }
                Some(incoming) = endpoint.accept() => {
                    let snapshot = runtime.snapshot();
                    let Some(listener) = binding.listener(&snapshot) else { continue; };
                    let manager = Arc::clone(&manager);
                    tasks.spawn(async move {
                        let Ok(mut connecting) = incoming.accept() else { return; };
                        let connection = if zero_rtt {
                            // Wait for the complete ClientHello (it can span
                            // several Initial packets) and a validated JLS user.
                            if connecting.handshake_data().await.is_err() { return; }
                            let Ok(connection) = connecting.into_0rtt() else { return; };
                            connection
                        } else {
                            let Ok(connection) = connecting.await else { return; };
                            connection
                        };
                        let Some(user) = connection.jls_chosen_user() else {
                            connection.close(0u32.into(), b"");
                            return;
                        };
                        let peer = Peer { source: connection.remote_address(), inbound: local, dscp: 0, listener };
                        let _ = serve(Arc::new(Session::new(connection)), peer, snapshot, manager, user.into(), bandwidth).await;
                    });
                }
                Some(_) = tasks.join_next() => {}
            }
        }
        endpoint.close(0u32.into(), b"");
        tasks.shutdown().await;
        endpoint.wait_idle().await;
        Ok(())
    }
}

/// 初始窗口与自动增长的上限。只有未配置时才从默认值的十分之一开始增长。
fn window(value: u64, default: u32) -> io::Result<(VarInt, VarInt)> {
    if value == 0 {
        return Ok(((default / 10).into(), default.into()));
    }
    let value = VarInt::from_u64(value).map_err(io::Error::other)?;
    Ok((value, value))
}

async fn serve(
    session: Arc<Session>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    user: Arc<str>,
    bandwidth: shadowquic::Bandwidth,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next() => {}
            incoming = session.connection.accept_bi() => {
                let (send, mut receive) = incoming.map_err(io::Error::other)?;
                let session = Arc::clone(&session);
                let peer = peer.clone();
                let snapshot = Arc::clone(&snapshot);
                let manager = Arc::clone(&manager);
                let user = Arc::clone(&user);
                tasks.spawn(async move {
                    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                    let command = timeout_at(deadline, receive.read_u8()).await??;
                    if command == shadowquic::EXTENSION {
                        return timeout_at(deadline, shadowquic::serve_extension(bandwidth, &session.connection, send, receive)).await?;
                    }
                    match command {
                        shadowquic::CONNECT => {
                            let target = timeout_at(deadline, shadowquic::read_target(&mut receive)).await??;
                            let mut stream = quic::Stream::new(send, receive, session);
                            if crate::tunnel::uot::Version::for_host(&target.host).is_some() || peer.mux_padding(&target).is_some() {
                                return uot::dispatch(stream, target, &peer, &snapshot, &manager, (INBOUND_TYPE, &user)).await;
                            }
                            let mut prefix = Vec::new();
                            let origin = peer.sniff_and_open(&mut stream, target, &snapshot, &manager, (INBOUND_TYPE, &user), &mut prefix).await?;
                            relay_opened(&mut stream, origin, &prefix).await
                        }
                        shadowquic::ASSOCIATE_DATAGRAM | shadowquic::ASSOCIATE_STREAM => {
                            timeout_at(deadline, shadowquic::read_target(&mut receive)).await??;
                            let association = session.accept_association(send, receive, command == shadowquic::ASSOCIATE_STREAM);
                            forward_udp(association, &peer, &snapshot, &manager, &user).await
                        }
                        _ => Err(io::ErrorKind::Unsupported.into()),
                    }
                });
            }
        }
    }
}

struct Reply(mpsc::Sender<(SocketAddr, Vec<u8>)>);

impl socks5_udp::DatagramReply for Reply {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let _ = self.0.send((source, payload.to_vec())).await;
    }
}

async fn forward_udp(
    mut association: Association,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    loop {
        match relay_udp(&mut association, peer, snapshot, manager, user).await {
            // An oversized reply ends the target-side relay session in mihomo.
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => continue,
            result => return result,
        }
    }
}

async fn relay_udp(
    association: &mut Association,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let (forward, packets) = mpsc::channel(128);
    let (reply, mut replies) = mpsc::channel(128);
    let relay = socks5_udp::run_session(
        packets,
        Reply(reply),
        snapshot,
        peer,
        manager,
        (INBOUND_TYPE, user),
    );
    let exchange = async {
        loop {
            tokio::select! {
                packet = association.receive() => {
                    let (target, payload) = packet?;
                    if forward.send(socks5_udp::Packet { target, payload }).await.is_err() {
                        return Ok(());
                    }
                }
                response = replies.recv() => {
                    let Some((source, payload)) = response else { return Ok(()); };
                    let target = Target { host: source.ip().to_string(), port: source.port() };
                    association.send(&target, &payload).await?;
                }
            }
        }
    };
    tokio::select! {
        () = relay => Ok(()),
        result = exchange => result,
    }
}
