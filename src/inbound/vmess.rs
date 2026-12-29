mod mekya;

use std::{io, net::SocketAddr, path::Path, sync::Arc};

use axum::body::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{either::Either, sync::CancellationToken};

use crate::{
    runtime::{Runtime, Snapshot},
    tunnel::{
        ProxyIo, Target, go_http2, grpc, inner, mkcp,
        replay::Replay,
        statistics::Manager,
        tlsmirror,
        vless::{PACKET_ADDR_HOST, decode_packet_address, encode_packet_address},
        vmess::{self, MAX_PAYLOAD, PacketSink, Request, ServerUser},
    },
};

use super::{
    Binding, Listener, Peer,
    named::Server as NamedServer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tls, v2ray_mux, websocket,
};

const INBOUND_TYPE: &str = "Vmess";

pub(super) struct TransportOptions {
    pub mkcp: Option<mkcp::Config>,
    pub mekya: Option<crate::tunnel::mekya::Options>,
    pub mirror: Option<tlsmirror::Options>,
    pub websocket_path: String,
    pub grpc_service: String,
}

pub(super) struct Server {
    mekya: Option<Arc<mekya::Server>>,
    vmess: Arc<vmess::Server>,
    pub(super) mkcp: Option<Arc<mkcp::Config>>,
    tls: Option<TlsAcceptor>,
    mirror: Option<Arc<tlsmirror::Options>>,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
}

impl Server {
    pub fn new(
        users: Vec<ServerUser>,
        directory: &Path,
        tls_options: tls::Options<'_>,
        transport: TransportOptions,
    ) -> io::Result<Self> {
        let TransportOptions {
            mkcp,
            mekya,
            mirror,
            websocket_path,
            grpc_service,
        } = transport;
        if !websocket_path.is_empty() && !websocket_path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess ws-path must start with a slash",
            ));
        }
        let mut alpn = Vec::new();
        if !websocket_path.is_empty() || mekya.is_some() {
            alpn.push(b"http/1.1".to_vec());
        }
        let grpc_path =
            (!grpc_service.is_empty()).then(|| Arc::from(grpc::service_path(&grpc_service)));
        if grpc_path.is_some() || mekya.is_some() {
            alpn.insert(0, b"h2".to_vec());
        }
        Ok(Self {
            vmess: Arc::new(vmess::Server::new(users)?),
            tls: tls_options.acceptor(directory, alpn)?,
            mirror: mirror.map(Arc::new),
            mekya: mekya.map(|opts| Arc::new(mekya::Server::new(opts))),
            mkcp: mkcp.map(Arc::new),
            websocket_path,
            grpc_path,
        })
    }

    pub async fn serve(
        &self,
        stream: impl ProxyIo + 'static,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if let Some(mirror) = &self.mirror {
            return Box::pin(self.serve_mirror(mirror, stream, peer, snapshot, manager)).await;
        }
        let mut negotiated = false;
        let stream = match &self.tls {
            Some(tls) => {
                let stream = tls.accept(stream).await?;
                negotiated = tls::is_http2(&stream);
                Either::Right(Box::new(stream))
            }
            None => Either::Left(stream),
        };
        Box::pin(self.serve_transport(stream, negotiated, peer, snapshot, manager)).await
    }

    async fn serve_mirror(
        &self,
        mirror: &Arc<tlsmirror::Options>,
        stream: impl ProxyIo + 'static,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let dest = super::tunnel::parse_target(&mirror.dest).ok_or(io::ErrorKind::InvalidInput)?;
        let carrier = inner::connect(snapshot, &mirror.proxy, dest).await?;
        let stream = tlsmirror::server(stream, carrier, mirror).await?;
        self.serve_transport(stream, false, peer, snapshot, manager)
            .await
    }

    /// `negotiated` 表示外层 TLS 已协商出 HTTP/2。
    pub(super) async fn serve_transport(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        negotiated: bool,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if let Some(mekya) = &self.mekya {
            return Box::pin(mekya.serve(stream, &self.vmess, peer, snapshot, manager)).await;
        }
        let mut prefix = Bytes::new();
        if let Some(path) = &self.grpc_path {
            let http2 = negotiated || {
                let (read, http2) = go_http2::preface(&mut stream).await?;
                prefix = read.into();
                http2
            };
            if http2 {
                return Box::pin(self.serve_grpc(
                    Replay { prefix, stream },
                    path,
                    peer,
                    snapshot,
                    manager,
                ))
                .await;
            }
            if self.websocket_path.is_empty() {
                return Ok(());
            }
        }
        let stream = Replay { prefix, stream };
        if self.websocket_path.is_empty() {
            return Box::pin(serve_request(stream, &self.vmess, peer, snapshot, manager)).await;
        }
        let Some((transport, early_data)) =
            websocket::accept(BufReader::new(stream), &self.websocket_path).await?
        else {
            return Ok(());
        };
        let transport = Replay {
            prefix: early_data,
            stream: transport,
        };
        Box::pin(serve_request(
            transport,
            &self.vmess,
            peer,
            snapshot,
            manager,
        ))
        .await
    }

    async fn serve_grpc(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        path: &Arc<str>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut connection = go_http2::accept(stream).await.map_err(io::Error::other)?;
        while let Some(accepted) = connection.accept().await {
            let (request, response) = accepted.map_err(io::Error::other)?;
            let path = Arc::clone(path);
            let websocket_path = self.websocket_path.clone();
            let peer = peer.clone();
            let manager = Arc::clone(manager);
            let vmess = Arc::clone(&self.vmess);
            let snapshot = Arc::clone(snapshot);
            tokio::spawn(async move {
                let result = async {
                    let Some(stream) = grpc::accept(request, response, &path, &websocket_path)?
                    else {
                        return Ok(());
                    };
                    serve_request(stream, &vmess, &peer, &snapshot, &manager).await
                }
                .await;
                if let Err(error) = result
                    && snapshot.config.log_level() == crate::config::LogLevel::Debug
                {
                    eprintln!("oxidepath: VMess gRPC stream {error}");
                }
            });
        }
        Ok(())
    }
}

async fn serve_request(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    server: &vmess::Server,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let (user, request, client) = server.accept(stream).await?;
    match request {
        Request::Connect(target) => {
            if let Listener::Named(named) = &peer.listener
                && let Some(NamedServer::Vmess(server)) = &named.server
                && let Some(mirror) = &server.mirror
                && let Some(control) = mirror.control_for(&target)
            {
                return Box::pin(control.serve(client)).await;
            }
            peer.relay_framed(client, target, snapshot, manager, (INBOUND_TYPE, user))
                .await
        }
        Request::Datagram(target) => {
            relay_datagrams(client, target, peer, snapshot, manager, user).await
        }
        Request::Multiplex => {
            v2ray_mux::relay(client, peer, snapshot, manager, (INBOUND_TYPE, user)).await
        }
    }
}

/// Relays a datagram session where each VMess frame carries one packet,
/// either to the request target or, for packetaddr, to an inline address.
async fn relay_datagrams<Transport: AsyncRead + AsyncWrite + Unpin + Send>(
    client: vmess::Stream<Transport>,
    target: Target,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let packet_address = target.host == PACKET_ADDR_HOST;
    let (sink, mut source) = client.into_packets();
    let (sender, receiver) = mpsc::channel(16);
    let receive = async {
        while let Some(frame) = source.next().await {
            let frame = frame?;
            let packet = if packet_address {
                let (address, offset) = decode_packet_address(&frame)?;
                Packet {
                    target: Target {
                        host: address.ip().to_string(),
                        port: address.port(),
                    },
                    payload: frame[offset..].to_vec(),
                }
            } else if frame.is_empty() {
                continue;
            } else {
                Packet {
                    target: target.clone(),
                    payload: frame.to_vec(),
                }
            };
            if sender.send(packet).await.is_err() {
                break;
            }
        }
        Ok(())
    };
    let reply = Reply {
        sink,
        packet_address,
    };
    tokio::select! {
        result = receive => result,
        _ = run_session(receiver, reply, snapshot, peer, manager, (INBOUND_TYPE, user)) => Ok(()),
    }
}

struct Reply<Transport> {
    sink: PacketSink<Transport>,
    packet_address: bool,
}

impl<Transport: AsyncRead + AsyncWrite + Unpin + Send> DatagramReply for Reply<Transport> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        buffer.clear();
        if self.packet_address {
            encode_packet_address(source, buffer);
        } else if payload.is_empty() {
            // An empty frame would end the client's stream.
            return;
        }
        buffer.extend_from_slice(payload);
        if buffer.len() <= MAX_PAYLOAD {
            let _ = self.sink.send(Bytes::copy_from_slice(buffer)).await;
        }
    }
}

pub(crate) async fn listen_udp(
    socket: UdpSocket,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let local = socket.local_addr()?;
    let Some(Listener::Named(named)) = binding.listener(&runtime.snapshot()) else {
        return Err(io::ErrorKind::NotFound.into());
    };
    let Some(NamedServer::Vmess(server)) = &named.server else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let cfg = server.mkcp.clone().ok_or(io::ErrorKind::InvalidInput)?;
    let (tx, mut rx) = mpsc::channel(64);
    let listener = mkcp::serve(socket, cfg, tx);
    tokio::pin!(listener);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            result = &mut listener => return result,
            Some((source, stream)) = rx.recv() => {
                let snapshot = runtime.snapshot();
                let Some(listener) = binding.listener(&snapshot) else { continue };
                let peer = Peer { accepted_tcp: false, source, inbound: local, dscp: 0, listener };
                let manager = Arc::clone(&manager);
                tasks.spawn(async move {
                    if let Listener::Named(named) = &peer.listener
                        && let Some(NamedServer::Vmess(server)) = &named.server
                    {
                        let _ = Box::pin(server.serve(stream, &peer, &snapshot, &manager)).await;
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.shutdown().await;
    Ok(())
}
