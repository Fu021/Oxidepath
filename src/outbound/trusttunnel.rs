use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use axum::http::{HeaderValue, Method, Request, Uri, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::body::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    sync::Mutex as AsyncMutex,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::rustls::version::TLS13;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, ProxyIo, Target, check_dialer_cycle, dial_endpoint_with, dial_via_proxy,
        quic,
        statistics::make_id,
        trusttunnel::{CHECK_HOST, UDP_HEADER, UDP_HOST, decode_address, encode_address},
    },
};

mod h3;

use super::{Dialing, HealthHistory, datagram::quic_socket, group::invalid, tls, v2ray_h2};

/// mihomo identifies itself as `<GOOS> <app>/<version>` and tags UDP frames with the app name.
const APP_NAME: &str = "mihomo";
const APP_VERSION: &str = "v1.19.34";
const QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(74);
const BRIDGE_BUFFER: usize = 64 * 1024;
/// mihomo's `DefaultHealthCheckTimeout`: both the idle interval and the probe deadline.
const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(7);

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TrustTunnelOptions {
    name: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    alpn: Option<Vec<String>>,
    sni: String,
    ech_opts: tls::EchOptions,
    client_fingerprint: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    udp: bool,
    health_check: bool,
    quic: bool,
    #[serde(rename = "congestion-controller")]
    _congestion_controller: String,
    #[serde(rename = "cwnd")]
    _cwnd: i64,
    #[serde(rename = "bbr-profile")]
    _bbr_profile: String,
    max_connections: i64,
    min_streams: i64,
    max_streams: i64,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct TrustTunnel {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    transport: Transport,
    authorization: HeaderValue,
    user_agent: HeaderValue,
    udp_user_agent: HeaderValue,
    /// `health-check: true` sends `_check` once a connection has been idle this long.
    health_check: Option<Duration>,
    pool: Pool,
}

enum Transport {
    H2(tls::TransportClient),
    H3 {
        config: quinn::ClientConfig,
        server_name: String,
    },
}

struct Pool {
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    connections: AsyncMutex<Vec<Connection>>,
}

#[derive(Clone)]
enum Link {
    H2(h2::client::SendRequest<Bytes>),
    H3 {
        connection: quinn::Connection,
        _control: Arc<quinn::SendStream>,
        _endpoint: Arc<quinn::Endpoint>,
    },
}

#[derive(Clone)]
struct Connection {
    link: Link,
    active: Arc<AtomicUsize>,
    driver: Arc<JoinHandle<()>>,
    remote: IpAddr,
    activity: Arc<StdMutex<Instant>>,
}

struct Lease(Arc<AtomicUsize>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TrustTunnel {
    pub fn new(options: TrustTunnelOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "TrustTunnel outbounds require a name, server and nonzero port",
            ));
        }
        let protocol = if options.quic { "h3" } else { "h2" };
        let alpn = options
            .alpn
            .filter(|alpn| !alpn.is_empty())
            .unwrap_or_else(|| vec![protocol.to_owned()]);
        if !alpn.iter().any(|value| value == protocol) {
            return Err(invalid(format!("require alpn {protocol}")));
        }
        let server_name = if options.sni.is_empty() {
            options.server.as_str()
        } else {
            options.sni.as_str()
        };
        let tls_options = tls::Options {
            skip_cert_verify: options.skip_cert_verify,
            name_cert_verify: &options.name_cert_verify,
            fingerprint: &options.fingerprint,
            certificate: &options.certificate,
            private_key: &options.private_key,
            alpn: Some(&alpn),
        };
        let transport = if options.quic {
            let tls =
                QuicClientConfig::try_from(tls::client_config(directory, tls_options, &[&TLS13])?)
                    .map_err(io::Error::other)?;
            let mut transport = quinn::TransportConfig::default();
            transport.max_idle_timeout(Some(
                QUIC_IDLE_TIMEOUT.try_into().map_err(io::Error::other)?,
            ));
            let mut config = quinn::ClientConfig::new(Arc::new(tls));
            config.transport_config(Arc::new(transport));
            Transport::H3 {
                config,
                server_name: server_name.to_owned(),
            }
        } else {
            Transport::H2(tls::TransportClient::new(
                server_name,
                directory,
                tls_options,
                &options.client_fingerprint,
                false,
                options.ech_opts.parse(server_name)?,
                None,
                None,
            )?)
        };
        let credentials = format!("{}:{}", options.username, options.password);
        let authorization =
            HeaderValue::try_from(format!("Basic {}", STANDARD.encode(credentials)))
                .map_err(invalid)?;
        let os = std::env::consts::OS;
        let default_pool =
            options.max_connections == 0 && options.min_streams == 0 && options.max_streams == 0;
        let count = |value: i64| usize::try_from(value).unwrap_or_default();
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: options.port,
            },
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            transport,
            authorization,
            user_agent: HeaderValue::try_from(format!("{os} {APP_NAME}/{APP_VERSION}"))
                .map_err(invalid)?,
            udp_user_agent: HeaderValue::try_from(format!("{os} {UDP_HOST}")).map_err(invalid)?,
            health_check: options.health_check.then_some(HEALTH_CHECK_INTERVAL),
            pool: Pool {
                max_connections: if default_pool {
                    8
                } else {
                    count(options.max_connections)
                },
                min_streams: if default_pool {
                    5
                } else {
                    count(options.min_streams)
                },
                max_streams: count(options.max_streams),
                connections: AsyncMutex::default(),
            },
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let authority = if target.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let (stream, remote) = self
            .open(&authority, &self.user_agent, config, resolver)
            .await?;
        Ok((Box::new(stream), remote))
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let (stream, _) = self
            .open(UDP_HOST, &self.udp_user_agent, config, resolver)
            .await?;
        Ok(Association {
            stream,
            received: Vec::new(),
        })
    }

    async fn open(
        &self,
        authority: &str,
        user_agent: &HeaderValue,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(TunnelStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(Uri::try_from(authority).map_err(invalid)?)
            .header(header::USER_AGENT, user_agent)
            .header(header::PROXY_AUTHORIZATION, &self.authorization)
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(())
            .map_err(io::Error::other)?;
        let connection = self.connection(config, resolver).await?;
        let lease = Lease(Arc::clone(&connection.active));
        match connection.open(request.clone()).await {
            Ok(inner) => {
                connection.touch();
                Ok((
                    TunnelStream {
                        inner,
                        _lease: lease,
                    },
                    connection.remote,
                ))
            }
            Err(_) => {
                self.retire(&connection).await;
                drop(lease);
                let connection = self.connection(config, resolver).await?;
                let lease = Lease(Arc::clone(&connection.active));
                let inner = connection.open(request).await?;
                connection.touch();
                Ok((
                    TunnelStream {
                        inner,
                        _lease: lease,
                    },
                    connection.remote,
                ))
            }
        }
    }

    async fn connection(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Connection> {
        let mut connections = self.pool.connections.lock().await;
        connections.retain(|connection| !connection.driver.is_finished());
        let least = connections
            .iter()
            .min_by_key(|connection| connection.active.load(Ordering::Relaxed));
        if let Some(connection) = least
            && !self
                .pool
                .expand(connections.len(), connection.active.load(Ordering::Relaxed))
        {
            connection.active.fetch_add(1, Ordering::Relaxed);
            return Ok(connection.clone());
        }
        let connection = match &self.transport {
            Transport::H2(tls) => self.dial_h2(tls, config, resolver).await?,
            Transport::H3 {
                config: quic_config,
                server_name,
            } => {
                self.dial_h3(quic_config, server_name, config, resolver)
                    .await?
            }
        };
        connection.active.fetch_add(1, Ordering::Relaxed);
        if let Some(interval) = self.health_check {
            let request = self.health_request()?;
            tokio::spawn(connection.clone().check_health(request, interval));
        }
        connections.push(connection.clone());
        Ok(connection)
    }

    fn health_request(&self) -> io::Result<Request<()>> {
        Request::builder()
            .method(Method::CONNECT)
            .uri(Uri::from_static(CHECK_HOST))
            .header(header::USER_AGENT, std::env::consts::OS)
            .header(header::PROXY_AUTHORIZATION, &self.authorization)
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(())
            .map_err(io::Error::other)
    }

    async fn retire(&self, stale: &Connection) {
        stale.driver.abort();
        self.pool
            .connections
            .lock()
            .await
            .retain(|connection| !Arc::ptr_eq(&connection.active, &stale.active));
    }

    async fn dial_h2(
        &self,
        tls: &tls::TransportClient,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Connection> {
        let dns = resolver.map(Arc::as_ref);
        if self.dialer_proxy.is_empty() {
            let (socket, remote) =
                dial_endpoint_with(&self.server, config, dns, Some(&self.dialing)).await?;
            handshake_h2(tls.connect(socket, config, dns).await?, remote).await
        } else {
            let (socket, remote) =
                dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                    .await?;
            handshake_h2(tls.connect(socket, config, dns).await?, remote).await
        }
    }

    async fn dial_h3(
        &self,
        quic_config: &quinn::ClientConfig,
        server_name: &str,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Connection> {
        let mut addresses = config
            .lookup_proxy(
                &self.server.host,
                self.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        if self.dialer_proxy.is_empty() {
            self.dialing.order_addresses(&mut addresses);
        }
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses
            .into_iter()
            .filter(|address| !config.listens_on(*address, true))
        {
            let attempt = async {
                let endpoint =
                    match quic_socket(address, &self.dialer_proxy, config, resolver).await? {
                        Some(socket) => quic::relayed_endpoint(socket)?,
                        None => quic::client_endpoint_with(address, self.dialing.socket_options())?,
                    };
                let (endpoint, connection) =
                    quic::connect_endpoint(endpoint, quic_config, address, server_name).await?;
                let (control, driver) = h3::start(&connection).await?;
                Ok::<_, io::Error>(Connection {
                    link: Link::H3 {
                        connection,
                        _control: Arc::new(control),
                        _endpoint: Arc::new(endpoint),
                    },
                    active: Arc::new(AtomicUsize::new(0)),
                    driver: Arc::new(driver),
                    remote: address.ip().to_canonical(),
                    activity: Arc::new(StdMutex::new(Instant::now())),
                })
            };
            match attempt.await {
                Ok(connection) => return Ok(connection),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }
}

async fn handshake_h2(stream: impl ProxyIo + 'static, remote: IpAddr) -> io::Result<Connection> {
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(Connection {
        link: Link::H2(sender),
        active: Arc::new(AtomicUsize::new(0)),
        driver: Arc::new(driver),
        remote,
        activity: Arc::new(StdMutex::new(Instant::now())),
    })
}

impl Connection {
    fn touch(&self) {
        *self.activity.lock().unwrap() = Instant::now();
    }

    /// Mirrors mihomo's per-client timer: every successful request pushes the
    /// next `_check` back, and a failed probe drops the connection.
    async fn check_health(self, request: Request<()>, interval: Duration) {
        loop {
            let due = *self.activity.lock().unwrap() + interval;
            tokio::time::sleep_until(due.into()).await;
            if self.driver.is_finished() {
                return;
            }
            if *self.activity.lock().unwrap() + interval > Instant::now() {
                continue;
            }
            let status = tokio::time::timeout(interval, self.status(request.clone())).await;
            self.touch();
            if !matches!(status, Ok(Ok(200))) {
                self.driver.abort();
                return;
            }
        }
    }

    async fn status(&self, request: Request<()>) -> io::Result<u16> {
        match &self.link {
            Link::H2(sender) => {
                let (response, _) = sender
                    .clone()
                    .ready()
                    .await
                    .and_then(|mut sender| sender.send_request(request, true))
                    .map_err(io::Error::other)?;
                Ok(response.await.map_err(io::Error::other)?.status().as_u16())
            }
            Link::H3 { connection, .. } => {
                let headers: Vec<_> = request
                    .headers()
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_bytes()))
                    .collect();
                h3::status(connection, CHECK_HOST, &headers).await
            }
        }
    }

    async fn open(&self, request: Request<()>) -> io::Result<Inner> {
        match &self.link {
            Link::H2(sender) => {
                let (response, send) = sender
                    .clone()
                    .ready()
                    .await
                    .and_then(|mut sender| sender.send_request(request, false))
                    .map_err(io::Error::other)?;
                Ok(Inner::H2(v2ray_h2::Stream::connect(response, send)))
            }
            Link::H3 { connection, .. } => {
                let authority = request
                    .uri()
                    .authority()
                    .map(|authority| authority.as_str())
                    .ok_or_else(|| invalid("TrustTunnel request without authority"))?;
                let headers: Vec<_> = request
                    .headers()
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_bytes()))
                    .collect();
                let (send, receive) = h3::connect(connection, authority, &headers).await?;
                let (inner, bridge) = duplex(BRIDGE_BUFFER);
                let (input, output) = tokio::io::split(bridge);
                let mut tasks = JoinSet::new();
                tasks.spawn(h3::upload(send, input));
                tasks.spawn(h3::download(receive, output));
                Ok(Inner::H3(Box::new(H3Stream {
                    inner,
                    tasks,
                    closed: false,
                })))
            }
        }
    }
}

impl Pool {
    fn expand(&self, connections: usize, least_active: usize) -> bool {
        if self.max_connections > 0 {
            connections < self.max_connections && least_active >= self.min_streams
        } else {
            self.max_streams > 0 && least_active >= self.max_streams
        }
    }
}

enum Inner {
    H2(v2ray_h2::Stream),
    H3(Box<H3Stream>),
}

struct H3Stream {
    inner: DuplexStream,
    tasks: JoinSet<io::Result<()>>,
    closed: bool,
}

pub(crate) struct TunnelStream {
    inner: Inner,
    _lease: Lease,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::H2(stream) => Pin::new(stream).poll_read(context, output),
            Inner::H3(stream) if stream.closed => Poll::Ready(Ok(())),
            Inner::H3(stream) => {
                while let Poll::Ready(Some(result)) = stream.tasks.poll_join_next(context) {
                    result.map_err(io::Error::other)??;
                }
                Pin::new(&mut stream.inner).poll_read(context, output)
            }
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            Inner::H2(stream) => Pin::new(stream).poll_write(context, input),
            Inner::H3(stream) => Pin::new(&mut stream.inner).poll_write(context, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::H2(stream) => Pin::new(stream).poll_flush(context),
            Inner::H3(stream) => Pin::new(&mut stream.inner).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            Inner::H2(stream) => {
                stream.reset();
                Poll::Ready(Ok(()))
            }
            Inner::H3(stream) => {
                stream.closed = true;
                Pin::new(&mut stream.inner).poll_shutdown(context)
            }
        }
    }
}

pub(crate) struct Association {
    stream: TunnelStream,
    received: Vec<u8>,
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let length = u32::try_from(UDP_HEADER + 1 + APP_NAME.len() + payload.len())
            .map_err(|_| invalid("TrustTunnel UDP packet too large"))?;
        let mut frame = Vec::with_capacity(4 + length as usize);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&[0; 18]);
        frame.extend_from_slice(&encode_address(address.ip()));
        frame.extend_from_slice(&address.port().to_be_bytes());
        frame.push(APP_NAME.len() as u8);
        frame.extend_from_slice(APP_NAME.as_bytes());
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some(length) = self.received.get(..4) {
                let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
                if length < UDP_HEADER {
                    return Err(invalid("invalid TrustTunnel UDP frame"));
                }
                if self.received.len() >= 4 + length {
                    let frame: Vec<u8> = self.received.drain(..4 + length).collect();
                    let source = decode_address(frame[4..20].try_into().unwrap());
                    let port = u16::from_be_bytes([frame[20], frame[21]]);
                    return Ok((
                        SocketAddr::new(source, port),
                        frame[4 + UDP_HEADER..].to_vec(),
                    ));
                }
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}
