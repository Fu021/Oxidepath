//! Naive HTTP/1.1、HTTP/2 和 HTTP/3 监听器。每次 CONNECT 都独立验证用户。

use std::{
    collections::BTreeMap,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};

use hyper::{HeaderMap, body::Bytes, header};
use quinn::{Connection, Endpoint, TokioRuntime, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use super::{Peer, access::Credentials, tls, tunnel::parse_target, uot};
use crate::{
    outbound::v2ray_h2,
    runtime::Snapshot,
    tunnel::{
        BoxedProxyStream, Target,
        go_http1::{self, Answer},
        go_http2, http3, naive, quic,
        statistics::Manager,
        tuic,
    },
};

const IDLE: Duration = Duration::from_secs(180);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_LIMIT: usize = 64 << 10;

#[derive(Hash)]
pub(super) struct Options {
    pub users: BTreeMap<String, String>,
    pub networks: Vec<String>,
    pub congestion: String,
    pub cwnd: i64,
    pub profile: String,
}

pub(super) struct Server {
    pub tcp: bool,
    pub quic: Option<quinn::ServerConfig>,
    pub revision: u64,
    tls: Option<TlsAcceptor>,
    users: Arc<Credentials>,
}

impl Server {
    pub(super) fn new(
        options: Options,
        directory: &Path,
        tls: tls::Options<'_>,
    ) -> io::Result<Self> {
        let mut revision = DefaultHasher::new();
        options.hash(&mut revision);
        tls.hash(&mut revision);
        if options.users.is_empty() {
            return Err(invalid("naive: at least one user is required"));
        }
        if options
            .users
            .keys()
            .any(|name| name.is_empty() || name.contains(':'))
        {
            return Err(invalid(
                "naive: username must be nonempty and cannot contain a colon",
            ));
        }
        if tls.certificate.is_empty() != tls.private_key.is_empty() {
            return Err(invalid(
                "naive: certificate and private-key must be set together",
            ));
        }
        if tls.certificate.is_empty()
            && (!tls.ech_key.is_empty()
                || !tls.client_auth_type.is_empty()
                || !tls.client_auth_cert.is_empty())
        {
            return Err(invalid("naive: ECH and client authentication require TLS"));
        }
        if !matches!(
            tls.client_auth_type,
            "" | "request" | "require-any" | "verify-if-given" | "require-and-verify"
        ) {
            return Err(invalid(format!(
                "naive: invalid client-auth-type {:?}",
                tls.client_auth_type
            )));
        }
        let mut tcp = options.networks.is_empty();
        let mut udp = false;
        for name in &options.networks {
            match name.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                _ => return Err(invalid(format!("naive: unsupported network {name:?}"))),
            }
        }
        let acceptor = tls.config(directory, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
        let quic = if udp {
            let mut tls = acceptor
                .clone()
                .ok_or_else(|| invalid("naive: QUIC requires a certificate and private-key"))?;
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let mut server = quinn::ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(tls).map_err(io::Error::other)?,
            ));
            let mut transport = quinn::TransportConfig::default();
            transport
                .max_idle_timeout(Some(IDLE.try_into().map_err(io::Error::other)?))
                .congestion_controller_factory(tuic::congestion_controller(
                    &options.congestion,
                    options.cwnd,
                    &options.profile,
                ));
            server.transport_config(Arc::new(transport));
            Some(server)
        } else {
            None
        };
        Ok(Self {
            tcp,
            quic,
            revision: revision.finish(),
            tls: acceptor.map(|cfg| TlsAcceptor::from(Arc::new(cfg))),
            users: Arc::new(Credentials::from_pairs(options.users)),
        })
    }

    pub(super) fn endpoint(&self, socket: std::net::UdpSocket) -> io::Result<Endpoint> {
        let config = self.quic.clone().ok_or(io::ErrorKind::InvalidInput)?;
        Endpoint::new(
            quic::endpoint_config(Default::default()),
            Some(config),
            socket,
            Arc::new(TokioRuntime),
        )
    }

    fn context(&self, peer: &Peer, snapshot: &Arc<Snapshot>, manager: &Arc<Manager>) -> Context {
        Context {
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
            users: Arc::clone(&self.users),
        }
    }

    pub(super) async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let ctx = self.context(peer, snapshot, manager);
        let stream: BoxedProxyStream = if let Some(acceptor) = &self.tls {
            let tls = timeout(HEADER_TIMEOUT, acceptor.accept(stream)).await??;
            if tls::is_http2(&tls) {
                return Box::pin(serve_h2(Box::new(tls), ctx)).await;
            }
            Box::new(tls)
        } else {
            Box::new(stream)
        };
        Box::pin(serve_http1(stream, ctx)).await
    }

    pub(super) async fn serve_quic(
        &self,
        connection: &Connection,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let ctx = self.context(peer, snapshot, manager);
        let http =
            Arc::new(http3::Connection::start_with_limit(connection.clone(), HEADER_LIMIT).await?);
        let incoming = http.unidirectional();
        tokio::pin!(incoming);
        let mut streams = JoinSet::new();
        let idle = tokio::time::sleep(IDLE);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                stream = connection.accept_bi() => {
                    let (send,receive) = stream?;
                    let http = Arc::clone(&http);
                    let ctx = ctx.clone();
                    streams.spawn(async move {
                        if let Some(exchange)=http.request(send,http3::Reader::new(receive)).await {
                            let _ = serve_h3(exchange,ctx).await;
                        }
                    });
                }
                Some(_) = streams.join_next(), if !streams.is_empty() => {
                    if streams.is_empty() {idle.as_mut().reset(tokio::time::Instant::now()+IDLE);}
                }
                ()=&mut idle, if streams.is_empty() => {
                    connection.close(http3::NO_ERROR.into(),b"idle timeout");
                    return Ok(());
                }
                ()=&mut incoming => {}
            }
        }
    }
}

#[derive(Clone)]
struct Context {
    users: Arc<Credentials>,
    peer: Peer,
    manager: Arc<Manager>,
    snapshot: Arc<Snapshot>,
}

struct Request<'a> {
    method: &'a str,
    host: &'a str,
    auth: Option<&'a [u8]>,
    padding: bool,
    types: Option<&'a [u8]>,
    body: bool,
}

fn single<'a>(mut values: impl Iterator<Item = &'a [u8]>) -> Option<&'a [u8]> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

impl<'a> Request<'a> {
    fn from_headers(method: &'a str, host: &'a str, headers: &'a HeaderMap) -> Self {
        Self {
            method,
            host,
            auth: single(
                headers
                    .get_all(header::PROXY_AUTHORIZATION)
                    .iter()
                    .map(|v| v.as_bytes()),
            ),
            padding: headers.contains_key("padding"),
            types: headers.get("padding-type-request").map(|v| v.as_bytes()),
            body: headers
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes() != b"0"),
        }
    }

    fn user(&self, users: &Credentials) -> Option<String> {
        let auth = std::str::from_utf8(self.auth?).ok()?;
        if !auth.get(..6)?.eq_ignore_ascii_case("Basic ") {
            return None;
        }
        let decoded = crate::go_base64::STD.decode(&auth[6..]).ok()?;
        let colon = decoded.iter().position(|&b| b == b':')?;
        let user = std::str::from_utf8(&decoded[..colon]).ok()?;
        users
            .verify(user, &decoded[colon + 1..])
            .then(|| user.to_owned())
    }

    fn negotiate(&self, users: &Credentials) -> Result<Tunnel, Answer> {
        if self.method != "CONNECT" {
            return Err(Answer::not_found().without_body(self.method));
        }
        let Some(user) = self.user(users) else {
            let mut answer = Answer::status(407, self.method);
            answer
                .headers
                .push(("Proxy-Authenticate", "Basic realm=\"Naive\"".to_owned()));
            return Err(answer);
        };
        let bad = || Answer::status(400, self.method);
        let target = parse_target(self.host).ok_or_else(bad)?;
        if self.body
            || target.host.is_empty()
            || self.host.contains([' ', '\t', '/', '\\', '?', '#', '@'])
            || (self.host.starts_with('[') && target.host.parse::<IpAddr>().is_err())
        {
            return Err(bad());
        }
        let mut answer = Answer::status(200, self.method);
        answer.length = None;
        let padded = match self.types {
            Some(types) => match types
                .split(|&b| b == b',')
                .next()
                .unwrap_or_default()
                .trim_ascii()
            {
                b"1" => true,
                b"0" => false,
                _ => return Err(bad()),
            },
            None => self.padding,
        };
        if padded {
            answer.headers.push(("Padding", naive::padding_header()));
        }
        if self.types.is_some() {
            answer
                .headers
                .push(("Padding-Type-Reply", u8::from(padded).to_string()));
        }
        Ok(Tunnel {
            user,
            target,
            padded,
            answer,
        })
    }
}

struct Tunnel {
    user: String,
    target: Target,
    padded: bool,
    answer: Answer,
}

impl Tunnel {
    async fn serve(self, io: BoxedProxyStream, ctx: Context) -> io::Result<()> {
        uot::dispatch(
            naive::wrap(io, self.padded),
            self.target,
            &ctx.peer,
            &ctx.snapshot,
            &ctx.manager,
            ("Naive", &self.user),
        )
        .await
    }
}

async fn serve_http1(io: BoxedProxyStream, ctx: Context) -> io::Result<()> {
    use go_http1::{Body, receive_limited};
    let mut stream = BufReader::new(io);
    loop {
        let Some(request) = timeout(
            HEADER_TIMEOUT,
            receive_limited(&mut stream, None, HEADER_LIMIT + 4096),
        )
        .await??
        else {
            return Ok(());
        };
        let answer = if request.body != Body::Length(0) {
            let mut answer = Answer::status(400, &request.method);
            answer.headers.push(("Connection", "close".to_owned()));
            answer
        } else if let Some(answer) = request.server_wide() {
            answer
        } else {
            let req = Request {
                method: &request.method,
                host: request.target(),
                auth: single(request.header_values("proxy-authorization")),
                padding: request.header_values("padding").next().is_some(),
                types: request.header_values("padding-type-request").next(),
                body: false,
            };
            match req.negotiate(&ctx.users) {
                Err(answer) => answer,
                Ok(mut tunnel) if req.host == "preamble:0" => {
                    tunnel
                        .answer
                        .headers
                        .insert(0, ("Connection", "close".into()));
                    tunnel
                        .answer
                        .headers
                        .insert(1, ("Content-Length", "0".into()));
                    tunnel.answer
                }
                Ok(tunnel) => {
                    let mut head = String::from("HTTP/1.1 200 OK\r\n");
                    for (key, value) in &tunnel.answer.headers {
                        head.push_str(&format!("{key}: {value}\r\n"));
                    }
                    head.push_str("\r\n");
                    stream.write_all(head.as_bytes()).await?;
                    stream.flush().await?;
                    // BufReader may already contain the first frame.
                    return tunnel.serve(Box::new(stream), ctx).await;
                }
            }
        };
        if !request.answer(&mut stream, &answer).await?
            || timeout(IDLE, stream.fill_buf()).await??.is_empty()
        {
            return Ok(());
        }
    }
}

async fn serve_h2(io: BoxedProxyStream, ctx: Context) -> io::Result<()> {
    let mut conn =
        go_http2::accept_with_limits(io, go_http2::SERVER_FRAME, HEADER_LIMIT as u32 + 320, IDLE)
            .await
            .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            request = conn.accept() => {
                let Some(request) = request else { return Ok(()) };
                let (request, mut respond) = request.map_err(io::Error::other)?;
                let host = go_http2::host(&request);
                let req = Request::from_headers(request.method().as_str(), &host, request.headers());
                match req.negotiate(&ctx.users) {
                    Err(answer) => {
                        let _ = go_http2::answer(&answer, respond);
                    }
                    Ok(tunnel) => {
                        let head = go_http2::answer_head(&tunnel.answer)?;
                        if let Ok(send) = respond.send_response(head, false) {
                            let io = v2ray_h2::Stream::serve(request.into_body(), send);
                            streams.spawn(tunnel.serve(Box::new(io), ctx.clone()));
                        }
                    }
                }
            }
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
}

async fn serve_h3(mut exchange: http3::Exchange, ctx: Context) -> io::Result<()> {
    let http = &exchange.head.request;
    let req = Request::from_headers(http.method().as_str(), &exchange.head.host, http.headers());
    match req.negotiate(&ctx.users) {
        Ok(tunnel) => {
            exchange
                .reply
                .head(go_http2::answer_head(&tunnel.answer)?)
                .await?;
            tunnel
                .serve(Box::new(http3::Tunnel::new(exchange)), ctx)
                .await
        }
        Err(answer) => {
            exchange.reply.head(go_http2::answer_head(&answer)?).await?;
            if !answer.body.is_empty() {
                exchange.reply.data(Bytes::from(answer.body)).await?;
            }
            exchange.finish();
            Ok(())
        }
    }
}

fn invalid(value: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, value.into())
}
