use std::{collections::HashMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use hyper::body::Bytes;
use quinn::{Connection, Endpoint, TokioRuntime, congestion, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, duplex, split},
    net::TcpStream,
    sync::mpsc,
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    outbound::v2ray_h2,
    runtime::Snapshot,
    tunnel::{
        Target, buffer,
        go_http1::{self, Answer},
        go_http2,
        http3::{self, Exchange, Head, Reader},
        replay::Replay,
        statistics::Manager,
        trusttunnel::{
            CHECK_HOST, ICMP_HOST, UDP_HEADER, UDP_HOST, decode_address, encode_address,
        },
    },
};

use super::{
    Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tls,
    tunnel::parse_target,
    uot,
};

const INBOUND_TYPE: &str = "TrustTunnel";
/// Go's `http.Server` keeps idle HTTP/1.1 connections for the listener's session timeout.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(74);
const BRIDGE_BUFFER: usize = 64 * 1024;
/// quinn reserves state for every stream the peer may open, so this cannot mirror
pub(super) struct Server {
    tls: TlsAcceptor,
    quic: Option<quinn::ServerConfig>,
    users: Arc<HashMap<String, String>>,
    pub tcp: bool,
}

impl Server {
    pub(super) fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        tls: tls::Options<'_>,
        tcp: bool,
        udp: bool,
        congestion: Arc<dyn congestion::ControllerFactory + Send + Sync>,
    ) -> io::Result<Self> {
        let missing = || invalid("disallow using TrustTunnel without certificates config");
        let acceptor = TlsAcceptor::from(Arc::new(
            tls.config(directory, Vec::new())?.ok_or_else(missing)?,
        ));
        let quic = if udp {
            let mut config = tls
                .config(directory, vec![b"h3".to_vec()])?
                .ok_or_else(missing)?;
            config.max_early_data_size = u32::MAX;
            let mut quic = quinn::ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(config).map_err(io::Error::other)?,
            ));
            let mut transport = quinn::TransportConfig::default();
            transport
                .max_idle_timeout(Some(
                    QUIC_IDLE_TIMEOUT.try_into().map_err(io::Error::other)?,
                ))
                .max_concurrent_bidi_streams(crate::tunnel::quic::UNLIMITED_STREAMS)
                .congestion_controller_factory(congestion);
            quic.transport_config(Arc::new(transport));
            Some(quic)
        } else {
            None
        };
        Ok(Self {
            tls: acceptor,
            quic,
            users: Arc::new(users.into_iter().collect()),
            tcp,
        })
    }

    pub(super) fn endpoint(&self, socket: std::net::UdpSocket) -> io::Result<Endpoint> {
        let config = self.quic.clone().ok_or(io::ErrorKind::InvalidInput)?;
        let mut endpoint = crate::tunnel::quic::endpoint_config(Default::default());
        endpoint.supported_versions(vec![1]);
        Endpoint::new(endpoint, Some(config), socket, Arc::new(TokioRuntime))
    }

    pub(super) async fn serve(
        &self,
        connection: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut stream = Box::new(self.tls.accept(connection).await?);
        let (prefix, http2) = go_http2::preface(&mut stream).await?;
        let stream = Replay {
            prefix: Bytes::from(prefix),
            stream,
        };
        let context = Context {
            users: Arc::clone(&self.users),
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
        };
        if http2 {
            Box::pin(serve_h2(stream, context)).await
        } else {
            Box::pin(serve_http1(BufReader::new(stream), &context)).await
        }
    }

    pub(super) async fn serve_quic(
        &self,
        connection: &Connection,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let context = Context {
            users: Arc::clone(&self.users),
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
        };
        let http = Arc::new(http3::Connection::start(connection.clone()).await?);
        let unidirectional = http.unidirectional();
        tokio::pin!(unidirectional);
        let mut requests = JoinSet::new();
        let idle = tokio::time::sleep(IDLE_TIMEOUT);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                stream = connection.accept_bi() => {
                    let (send, receive) = stream?;
                    let context = context.clone();
                    let http = Arc::clone(&http);
                    requests.spawn(async move {
                        if let Some(exchange) = http.request(send, Reader::new(receive)).await {
                            let _ = serve_h3_request(exchange, &context).await;
                        }
                    });
                }
                Some(_) = requests.join_next(), if !requests.is_empty() => {
                    if requests.is_empty() {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                    }
                }
                () = &mut idle, if requests.is_empty() => {
                    connection.close(http3::NO_ERROR.into(), b"idle timeout");
                    return Ok(());
                }
                () = &mut unidirectional => {}
            }
        }
    }
}

#[derive(Clone)]
struct Context {
    users: Arc<HashMap<String, String>>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
}

enum Route {
    Reject(StatusCode),
    Check,
    Icmp,
    Udp(String),
    Tcp(String, Option<Target>),
}

impl Context {
    /// Authentication precedes the method check, so an anonymous GET sees 407 rather than 405.
    fn route(&self, method: &str, authorization: &[u8], host: &str) -> Route {
        let user = std::str::from_utf8(authorization)
            .ok()
            .and_then(|value| self.verify(value));
        let Some(user) = user else {
            return Route::Reject(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        };
        if method != "CONNECT" {
            return Route::Reject(StatusCode::METHOD_NOT_ALLOWED);
        }
        match host {
            UDP_HOST => Route::Udp(user),
            ICMP_HOST => Route::Icmp,
            CHECK_HOST => Route::Check,
            host => Route::Tcp(user, parse_target(host)),
        }
    }

    fn verify(&self, authorization: &str) -> Option<String> {
        let prefix = authorization.get(..6)?;
        if !prefix.eq_ignore_ascii_case("Basic ") {
            return None;
        }
        let decoded = crate::go_base64::STD.decode(&authorization[6..]).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (username, password) = decoded.split_once(':')?;
        (self.users.get(username)? == password).then(|| username.to_owned())
    }

    async fn tunnel(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        user: &str,
        target: Option<Target>,
    ) -> io::Result<()> {
        let target = target.ok_or_else(|| invalid("invalid TrustTunnel CONNECT authority"))?;
        uot::dispatch(
            stream,
            target,
            &self.peer,
            &self.snapshot,
            &self.manager,
            (INBOUND_TYPE, user),
        )
        .await
    }

    async fn udp(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send,
        user: &str,
    ) -> io::Result<()> {
        let (mut reader, writer) = split(stream);
        let (packets, queued) = mpsc::channel(128);
        let read = async move {
            loop {
                let mut head = [0; 4 + UDP_HEADER + 1];
                match reader.read_exact(&mut head).await {
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                    result => result?,
                };
                let length = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
                let address = decode_address(head[22..38].try_into().unwrap()).to_canonical();
                let port = u16::from_be_bytes([head[38], head[39]]);
                let mut application = vec![0; usize::from(head[40])];
                reader.read_exact(&mut application).await?;
                let size = length
                    .checked_sub(UDP_HEADER + 1 + application.len())
                    .ok_or_else(|| invalid("invalid TrustTunnel UDP length"))?;
                let mut payload = vec![0; size];
                reader.read_exact(&mut payload).await?;
                let target = Target {
                    host: address.to_string(),
                    port,
                };
                if packets.send(Packet { target, payload }).await.is_err() {
                    break;
                }
            }
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            result = read => result,
            _ = run_session(
                queued,
                Reply(writer),
                &self.snapshot,
                &self.peer,
                &self.manager,
                (INBOUND_TYPE, user),
            ) => Ok(()),
        }
    }
}

struct Reply<W>(W);

impl<W: AsyncWrite + Unpin + Send> DatagramReply for Reply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let Ok(length) = u32::try_from(UDP_HEADER + payload.len()) else {
            return;
        };
        buffer.clear();
        buffer.extend_from_slice(&length.to_be_bytes());
        buffer.extend_from_slice(&encode_address(source.ip()));
        buffer.extend_from_slice(&source.port().to_be_bytes());
        buffer.extend_from_slice(&[0; 18]);
        buffer.extend_from_slice(payload);
        if self.0.write_all(buffer).await.is_ok() {
            let _ = self.0.flush().await;
        }
    }
}

async fn serve_h2(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    context: Context,
) -> io::Result<()> {
    let mut connection = go_http2::accept(stream).await.map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            next = connection.accept() => {
                let Some(next) = next else { return Ok(()) };
                let (request, respond) = next.map_err(io::Error::other)?;
                let context = context.clone();
                requests.spawn(async move {
                    let host = go_http2::host(&request);
                    let mut respond = Respond {
                        inner: respond,
                        // Go 不为没有正文的 HEAD 应答写长度。
                        counted: request.method() != Method::HEAD,
                    };
                    let route = context.route(request.method().as_str(), authorization(request.headers()), &host);
                    let receive = request.into_body();
                    let _ = match route {
                        Route::Reject(status) => respond.head(status, true).map(drop),
                        Route::Icmp => {
                            respond.head(StatusCode::NOT_IMPLEMENTED, true).map(drop)
                        }
                        Route::Check => respond.head(StatusCode::OK, true).map(drop),
                        Route::Udp(user) => match respond.head(StatusCode::OK, false) {
                            Ok(send) => {
                                let stream = buffer::Whole(v2ray_h2::Stream::serve(receive, send));
                                context.udp(stream, &user).await
                            }
                            Err(error) => Err(error),
                        },
                        Route::Tcp(user, target) => {
                            match respond.head(StatusCode::OK, false) {
                                Ok(send) => {
                                    let stream = buffer::Whole(v2ray_h2::Stream::serve(receive, send));
                                    context.tunnel(stream, &user, target).await
                                }
                                Err(error) => Err(error),
                            }
                        }
                    };
                });
            }
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

struct Respond {
    inner: h2::server::SendResponse<Bytes>,
    counted: bool,
}

impl Respond {
    fn head(&mut self, status: StatusCode, end: bool) -> io::Result<h2::SendStream<Bytes>> {
        self.inner
            .send_response(go_http2::head(status, end && self.counted), end)
            .map_err(io::Error::other)
    }
}

async fn serve_h3_request(mut exchange: Exchange, context: &Context) -> io::Result<()> {
    let Head { request, host, .. } = &exchange.head;
    let route = context.route(
        request.method().as_str(),
        authorization(request.headers()),
        host,
    );
    let status = match &route {
        Route::Reject(status) => {
            return exchange.finish_empty(go_http2::head(*status, false)).await;
        }
        Route::Icmp => StatusCode::NOT_IMPLEMENTED,
        Route::Check | Route::Udp(_) | Route::Tcp(..) => StatusCode::OK,
    };
    exchange.reply.head(go_http2::head(status, false)).await?;
    let mut stream = Box::new(http3::Tunnel::new(exchange));
    match route {
        Route::Udp(user) => context.udp(stream, &user).await,
        Route::Tcp(user, target) => context.tunnel(stream, &user, target).await,
        Route::Reject(_) | Route::Icmp | Route::Check => stream.shutdown().await,
    }
}

/// Go's HTTP/1.1 server hands CONNECT handlers an empty request body, so the
/// client-to-target direction ends at once; replies arrive as chunked data.
async fn serve_http1<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: BufReader<S>,
    context: &Context,
) -> io::Result<()> {
    let mut idle = None;
    while let Some(request) = go_http1::receive(&mut stream, idle).await? {
        // 只限制两个请求之间的等待。
        idle = Some(IDLE_TIMEOUT);
        if let Some(answer) = request.server_wide() {
            if request.answer(&mut stream, &answer).await? {
                continue;
            }
            return Ok(());
        }
        let route = context.route(
            &request.method,
            request.header("proxy-authorization"),
            &request.host(),
        );
        let status = match &route {
            Route::Reject(status) => {
                let answer = Answer::status(status.as_u16(), &request.method);
                if request.answer(&mut stream, &answer).await? {
                    continue;
                }
                return Ok(());
            }
            Route::Icmp => StatusCode::NOT_IMPLEMENTED,
            Route::Check | Route::Udp(_) | Route::Tcp(..) => StatusCode::OK,
        };
        let chunked = request.stream_head(&mut stream, status.as_u16()).await?;
        match route {
            Route::Udp(user) => {
                let (local, remote) = duplex(BRIDGE_BUFFER);
                let (remote_read, mut remote_write) = split(remote);
                remote_write.shutdown().await?;
                let (_, written) = tokio::join!(
                    context.udp(local, &user),
                    write_chunks(remote_read, stream.get_mut(), chunked)
                );
                written?;
            }
            Route::Tcp(user, Some(target)) => {
                let (local, remote) = duplex(BRIDGE_BUFFER);
                let (remote_read, mut remote_write) = split(remote);
                remote_write.shutdown().await?;
                let identity = (INBOUND_TYPE, user.as_str());
                let forward = async {
                    let _ = context
                        .peer
                        .forward_framed(
                            local,
                            target,
                            &context.snapshot,
                            &context.manager,
                            identity,
                        )
                        .await;
                };
                let (_, written) = tokio::join!(
                    forward,
                    write_chunks(remote_read, stream.get_mut(), chunked)
                );
                written?;
            }
            _ => {}
        }
        if chunked {
            stream.get_mut().write_all(b"0\r\n\r\n").await?;
            stream.get_mut().flush().await?;
        }
        if !chunked || request.close {
            return stream.shutdown().await;
        }
    }
    Ok(())
}

async fn write_chunks(
    mut reader: impl AsyncRead + Unpin,
    writer: &mut (impl AsyncWrite + Unpin),
    chunked: bool,
) -> io::Result<()> {
    let mut buffer = vec![0; BRIDGE_BUFFER];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        if chunked {
            writer.write_all(format!("{read:x}\r\n").as_bytes()).await?;
        }
        writer.write_all(&buffer[..read]).await?;
        if chunked {
            writer.write_all(b"\r\n").await?;
        }
        writer.flush().await?;
    }
}

fn authorization(headers: &HeaderMap) -> &[u8] {
    headers
        .get(header::PROXY_AUTHORIZATION)
        .map_or(&[], HeaderValue::as_bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
