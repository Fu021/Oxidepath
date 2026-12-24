use std::{
    collections::HashMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration,
    time::SystemTime,
};

use axum::http::{HeaderMap, Method, StatusCode, header};
use hyper::body::{Buf, Bytes};
use quinn::{Connection, Endpoint, TokioRuntime, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, duplex,
        split,
    },
    net::TcpStream,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    outbound::v2ray_h2,
    runtime::Snapshot,
    tunnel::{
        Target, go_http2,
        http::read_header,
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
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Go's `http.Server` keeps idle HTTP/1.1 connections for the listener's session timeout.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(74);
const HEADER_LIMIT: u64 = 1 << 20;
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
                .max_concurrent_bidi_streams(crate::tunnel::quic::UNLIMITED_STREAMS);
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
        let mut prefix = Vec::with_capacity(PREFACE.len());
        while prefix.len() < PREFACE.len() && PREFACE.starts_with(&prefix) {
            let mut byte = [0; PREFACE.len()];
            let wanted = PREFACE.len() - prefix.len();
            let read = stream.read(&mut byte[..wanted]).await?;
            if read == 0 {
                return Ok(());
            }
            prefix.extend_from_slice(&byte[..read]);
        }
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
        if stream.prefix == PREFACE {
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
        let mut http3: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(io::Error::other)?;
        let mut requests = JoinSet::new();
        let idle = tokio::time::sleep(IDLE_TIMEOUT);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                next = http3.accept() => {
                    let Some(resolver) = next.map_err(io::Error::other)? else {
                        return Ok(());
                    };
                    let context = context.clone();
                    requests.spawn(async move {
                        let Ok((request, stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let _ = serve_h3_request(request, stream, &context).await;
                    });
                }
                Some(_) = requests.join_next(), if !requests.is_empty() => {
                    if requests.is_empty() {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                    }
                }
                () = &mut idle, if requests.is_empty() => {
                    connection.close(h3::error::Code::H3_NO_ERROR.value().try_into().unwrap(), b"idle timeout");
                    return Ok(());
                }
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
    fn route(&self, method: &Method, headers: &HeaderMap, host: &str) -> Route {
        let user = headers
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| self.verify(value));
        let Some(user) = user else {
            return Route::Reject(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        };
        if method != Method::CONNECT {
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
                let (request, mut respond) = next.map_err(io::Error::other)?;
                let context = context.clone();
                requests.spawn(async move {
                    let host = request
                        .uri()
                        .authority()
                        .map(|authority| authority.as_str().to_owned())
                        .or_else(|| header_text(request.headers(), header::HOST))
                        .unwrap_or_default();
                    let route = context.route(request.method(), request.headers(), &host);
                    let receive = request.into_body();
                    let _ = match route {
                        Route::Reject(status) => respond_h2(&mut respond, status, true).map(drop),
                        Route::Icmp => {
                            respond_h2(&mut respond, StatusCode::NOT_IMPLEMENTED, true).map(drop)
                        }
                        Route::Check => respond_h2(&mut respond, StatusCode::OK, true).map(drop),
                        Route::Udp(user) => match respond_h2(&mut respond, StatusCode::OK, false) {
                            Ok(send) => {
                                let stream = v2ray_h2::Stream::from_streams(receive, send);
                                context.udp(stream, &user).await
                            }
                            Err(error) => Err(error),
                        },
                        Route::Tcp(user, target) => {
                            match respond_h2(&mut respond, StatusCode::OK, false) {
                                Ok(send) => {
                                    let stream = v2ray_h2::Stream::from_streams(receive, send);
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

fn respond_h2(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    end: bool,
) -> io::Result<h2::SendStream<Bytes>> {
    respond
        .send_response(go_http2::head(status, end), end)
        .map_err(io::Error::other)
}

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn serve_h3_request(
    request: axum::http::Request<()>,
    mut stream: H3Stream,
    context: &Context,
) -> io::Result<()> {
    let host = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .or_else(|| header_text(request.headers(), header::HOST))
        .unwrap_or_default();
    let route = context.route(request.method(), request.headers(), &host);
    let status = match &route {
        Route::Reject(status) => *status,
        Route::Icmp => StatusCode::NOT_IMPLEMENTED,
        Route::Check | Route::Udp(_) | Route::Tcp(..) => StatusCode::OK,
    };
    stream
        .send_response(go_http2::head(status, false))
        .await
        .map_err(io::Error::other)?;
    let (user, target, udp) = match route {
        Route::Udp(user) => (user, None, true),
        Route::Tcp(user, target) => (user, target, false),
        Route::Reject(_) | Route::Icmp | Route::Check => {
            return stream.finish().await.map_err(io::Error::other);
        }
    };
    let (local, remote) = duplex(BRIDGE_BUFFER);
    let (mut remote_read, mut remote_write) = split(remote);
    let (mut send, mut receive) = stream.split();
    let download = tokio::spawn(async move {
        while let Ok(Some(mut data)) = receive.recv_data().await {
            while data.has_remaining() {
                let chunk = data.chunk();
                let size = chunk.len();
                if remote_write.write_all(chunk).await.is_err() {
                    return;
                }
                data.advance(size);
            }
        }
        let _ = remote_write.shutdown().await;
    });
    let upload = tokio::spawn(async move {
        let mut buffer = vec![0; BRIDGE_BUFFER];
        loop {
            match remote_read.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if send
                        .send_data(Bytes::copy_from_slice(&buffer[..read]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = send.finish().await;
    });
    let result = if udp {
        context.udp(local, &user).await
    } else {
        context.tunnel(local, &user, target).await
    };
    let _ = upload.await;
    download.abort();
    result
}

/// Go's HTTP/1.1 server hands CONNECT handlers an empty request body, so the
/// client-to-target direction ends at once; replies arrive as chunked data.
async fn serve_http1<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: BufReader<S>,
    context: &Context,
) -> io::Result<()> {
    let mut first = true;
    loop {
        // Only the wait between two requests is limited.
        let waiting = stream.fill_buf();
        let start = if first {
            waiting.await?
        } else {
            timeout(IDLE_TIMEOUT, waiting).await??
        };
        if start.is_empty() {
            return Ok(());
        }
        first = false;
        let head = read_header(&mut stream, HEADER_LIMIT).await?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut request = httparse::Request::new(&mut headers);
        if !request
            .parse(&head)
            .map_err(io::Error::other)?
            .is_complete()
        {
            return Err(invalid("incomplete HTTP/1.1 request"));
        }
        let method = Method::from_bytes(request.method.unwrap_or_default().as_bytes())
            .map_err(io::Error::other)?;
        let path = request.path.unwrap_or_default();
        let mut map = HeaderMap::new();
        for field in request.headers.iter() {
            if let (Ok(name), Ok(value)) = (
                header::HeaderName::from_bytes(field.name.as_bytes()),
                header::HeaderValue::from_bytes(field.value),
            ) {
                map.append(name, value);
            }
        }
        let host = if method == Method::CONNECT && !path.starts_with('/') {
            path.to_owned()
        } else {
            header_text(&map, header::HOST).unwrap_or_default()
        };
        let body = header_text(&map, header::CONTENT_LENGTH)
            .and_then(|length| length.parse::<u64>().ok())
            .unwrap_or_default();
        let route = context.route(&method, &map, &host);
        if body > 0 {
            tokio::io::copy(&mut (&mut stream).take(body), &mut tokio::io::sink()).await?;
        }
        let (status, chunked) = match &route {
            Route::Reject(status) => (*status, false),
            Route::Icmp => (StatusCode::NOT_IMPLEMENTED, true),
            Route::Check | Route::Udp(_) | Route::Tcp(..) => (StatusCode::OK, true),
        };
        let mut response = format!(
            "HTTP/1.1 {} {}\r\nDate: {}\r\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or_default(),
            httpdate::fmt_http_date(SystemTime::now()),
        );
        response.push_str(if chunked {
            "Transfer-Encoding: chunked\r\n\r\n"
        } else {
            "Content-Length: 0\r\n\r\n"
        });
        stream.get_mut().write_all(response.as_bytes()).await?;
        if !chunked {
            stream.get_mut().flush().await?;
            continue;
        }
        match route {
            Route::Udp(user) => {
                let (local, remote) = duplex(BRIDGE_BUFFER);
                let (remote_read, mut remote_write) = split(remote);
                remote_write.shutdown().await?;
                let (_, written) = tokio::join!(
                    context.udp(local, &user),
                    write_chunks(remote_read, stream.get_mut())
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
                let (_, written) =
                    tokio::join!(forward, write_chunks(remote_read, stream.get_mut()));
                written?;
            }
            _ => {}
        }
        stream.get_mut().write_all(b"0\r\n\r\n").await?;
        stream.get_mut().flush().await?;
    }
}

async fn write_chunks(
    mut reader: impl AsyncRead + Unpin,
    writer: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut buffer = vec![0; BRIDGE_BUFFER];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(format!("{read:x}\r\n").as_bytes()).await?;
        writer.write_all(&buffer[..read]).await?;
        writer.write_all(b"\r\n").await?;
        writer.flush().await?;
    }
}

fn header_text(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
