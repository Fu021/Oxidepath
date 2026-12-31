mod browser;
pub(super) mod h3;
mod http1_upload;
pub(crate) mod layout;
mod reuse;

use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Body, Buf, Bytes, Frame, Incoming},
    client::conn::{http1, http2},
    http::uri::Authority,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rand::Rng;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf, duplex},
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, buffer, dial_endpoint_with, dial_via_proxy, go_http2, quic,
        statistics::SessionEnd,
    },
};

use super::{Dialing, datagram::DatagramTransport, reality, tls, v2ray_http::escape_path};
use h3::H3Endpoint;
use layout::{Fields, Layout, LayoutOptions};

const BUFFER_SIZE: usize = 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    path: String,
    host: String,
    mode: String,
    headers: BTreeMap<String, String>,
    no_grpc_header: bool,
    uplink_http_method: String,
    sc_max_each_post_bytes: RangeOption,
    sc_min_posts_interval_ms: RangeOption,
    max_receive_buffer_per_stream: i64,
    reuse_settings: Option<reuse::Options>,
    pub download_settings: Option<DownloadSettings>,
    #[serde(flatten)]
    layout: LayoutOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct DownloadSettings {
    path: Option<String>,
    host: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub tls: Option<bool>,
    pub alpn: Option<Vec<String>>,
    pub ech_opts: Option<tls::EchOptions>,
    pub reality_opts: Option<reality::Options>,
    pub restls_opts: Option<super::restls::Settings>,
    pub jls_opts: Option<super::jls::Credentials>,
    pub shadow_tls_opts: Option<super::shadowtls::ConfigOptions>,
    pub skip_cert_verify: Option<bool>,
    pub name_cert_verify: Option<String>,
    pub fingerprint: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub servername: Option<String>,
    pub client_fingerprint: Option<String>,
    reuse_settings: Option<reuse::Options>,
    max_receive_buffer_per_stream: Option<i64>,
}

pub(super) struct DownloadEndpoint {
    pub servername: String,
    pub transport: DownloadTransport,
}

pub(super) enum DownloadTransport {
    Tcp {
        target: Target,
        tls: Option<tls::TransportClient>,
    },
    Quic(Box<H3Endpoint>),
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum RangeOption {
    Text(String),
    Number(usize),
}

impl Default for RangeOption {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

impl RangeOption {
    pub(crate) fn parse(self, fallback: RangeInclusive<usize>) -> Option<RangeInclusive<usize>> {
        match self {
            Self::Number(number) => Some(number..=number),
            Self::Text(text) => {
                let text = text.trim();
                if text.is_empty() {
                    return Some(fallback);
                }
                let (min, max) = text.split_once('-').unwrap_or((text, text));
                let (min, max) = (min.trim().parse().ok()?, max.trim().parse().ok()?);
                (min <= max).then_some(min..=max)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

pub(super) struct Client {
    mode: Mode,
    requests: Arc<Requests>,
    max_post_bytes: RangeInclusive<usize>,
    post_interval_ms: RangeInclusive<usize>,
    download: Option<Box<Download>>,
    h3: Option<Box<H3Endpoint>>,
    pool: Option<Arc<reuse::Pool>>,
}

struct Download {
    endpoint: DownloadEndpoint,
    requests: Requests,
    pool: Option<Arc<reuse::Pool>>,
}

#[derive(Clone)]
pub(super) struct Dialer {
    config: Arc<Config>,
    resolver: Option<Arc<Resolver>>,
    proxy: Option<(Arc<str>, Arc<str>)>,
    dialing: Arc<Dialing>,
}

impl Dialer {
    pub fn new(
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        proxy: Option<(&str, &str)>,
        dialing: &Arc<Dialing>,
    ) -> Self {
        Self {
            config: Arc::clone(config),
            resolver: resolver.cloned(),
            proxy: proxy.map(|(owner, name)| (Arc::from(owner), Arc::from(name))),
            dialing: Arc::clone(dialing),
        }
    }

    pub async fn stream(
        &self,
        target: &Target,
        tls: Option<&tls::TransportClient>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (socket, remote): (BoxedProxyStream, IpAddr) = match &self.proxy {
            Some((owner, name)) => {
                dial_via_proxy(owner, name, target, &self.config, self.resolver.as_ref()).await?
            }
            None => {
                let (socket, remote) = dial_endpoint_with(
                    target,
                    &self.config,
                    self.resolver.as_deref(),
                    Some(&self.dialing),
                )
                .await?;
                (Box::new(socket), remote)
            }
        };
        let socket = match tls {
            Some(tls) => {
                let socket = tls
                    .connect(socket, &self.config, self.resolver.as_deref())
                    .await?;
                Box::new(socket) as BoxedProxyStream
            }
            None => socket,
        };
        Ok((socket, remote))
    }

    async fn quic(
        &self,
        address: SocketAddr,
        tls: &quinn::ClientConfig,
        name: &str,
    ) -> io::Result<(quinn::Endpoint, quinn::Connection, Box<[SessionEnd]>)> {
        let (endpoint, records) = if let Some((owner, proxy)) = &self.proxy {
            let path = DatagramTransport::open_outbound(
                address,
                owner,
                proxy,
                &self.config,
                self.resolver.as_ref(),
                self.dialing.socket_options(),
            )
            .await?;
            let records = match &path {
                DatagramTransport::Chain(path) => path.datagrams.session_ends(),
                DatagramTransport::Direct(_) => Box::default(),
            };
            (
                quic::relayed_endpoint(path.into_quic_socket(address))?,
                records,
            )
        } else {
            (
                quic::client_endpoint_with(address, self.dialing.socket_options())?,
                Box::default(),
            )
        };
        let (endpoint, connection) = quic::connect_endpoint(endpoint, tls, address, name).await?;
        Ok((endpoint, connection, records))
    }
}

impl Download {
    async fn connect(&self, dialer: &Dialer) -> io::Result<(h3::Link, Option<reuse::Lease>)> {
        if let Some(pool) = &self.pool
            && !self.requests.http1
        {
            let lease = pool.acquire(|| self.pooled_connect(dialer)).await?;
            let (connection, _) = lease.connection()?;
            return Ok((connection, Some(lease)));
        }
        Ok((self.connect_direct(dialer).await?.0, None))
    }

    async fn pooled_connect(&self, dialer: &Dialer) -> io::Result<reuse::Link> {
        let (connection, remote) = self.connect_direct(dialer).await?;
        match connection {
            h3::Link::Tcp(connection) => reuse::Link::h2(connection, remote),
            h3::Link::Quic(session) => Ok(reuse::Link::H3(session, remote)),
            h3::Link::Http1Upload(_) => unreachable!(),
        }
    }

    async fn connect_direct(&self, dialer: &Dialer) -> io::Result<(h3::Link, IpAddr)> {
        let keep_alive = self.pool.as_ref().map_or(0, |pool| pool.keep_alive());
        match &self.endpoint.transport {
            DownloadTransport::Quic(endpoint) => {
                let (session, remote) = endpoint.connect(dialer, keep_alive).await?;
                Ok((h3::Link::Quic(session), remote))
            }
            DownloadTransport::Tcp { target, tls } => {
                let (socket, remote) = dialer.stream(target, tls.as_ref()).await?;
                Ok((
                    h3::Link::Tcp(
                        handshake(
                            socket,
                            self.requests.http1,
                            keep_alive,
                            self.requests.receive_window,
                        )
                        .await?,
                    ),
                    remote,
                ))
            }
        }
    }
}

#[derive(Clone)]
struct Requests {
    host: Authority,
    path: String,
    method: Method,
    headers: HeaderMap,
    no_grpc_header: bool,
    layout: Arc<Layout>,
    http1: bool,
    /// The `User-Agent` Go's client adds when `golang` removed the header.
    go_agent: Option<&'static str>,
    /// HTTP/2 `MaxReceiveBufferPerStream`; zero keeps Go's 4 MiB default.
    receive_window: u32,
}

type RequestBody = UnsyncBoxBody<Bytes, io::Error>;
type Response = Pin<Box<dyn Future<Output = io::Result<Incoming>> + Send>>;
type Connection = Either<http1::SendRequest<RequestBody>, http2::SendRequest<RequestBody>>;

enum RequestKind {
    Download,
    Stream(RequestBody),
    Packet { sequence: u64, data: Bytes },
}

impl Client {
    pub fn new(
        options: Options,
        default_host: &str,
        alpn: Option<&[String]>,
        reality: bool,
        download: Option<DownloadEndpoint>,
        h3: Option<H3Endpoint>,
    ) -> io::Result<Self> {
        let mode = match options.mode.as_str() {
            "" | "auto" if reality && download.is_some() => Mode::StreamUp,
            "" | "auto" if reality => Mode::StreamOne,
            "" | "auto" | "packet-up" => Mode::PacketUp,
            "stream-one" => Mode::StreamOne,
            "stream-up" => Mode::StreamUp,
            _ => return Err(invalid("invalid XHTTP mode")),
        };
        if matches!(mode, Mode::StreamOne) && download.is_some() {
            return Err(invalid(
                "XHTTP stream-one cannot be used with download-settings",
            ));
        }
        let http1 = protocol(alpn) == "http/1.1";
        let host = authority(&options.host, default_host)?;
        let layout = Arc::new(Layout::new(options.layout)?);
        let path = normalize_path(options.path, layout.uses_path());
        let method = if options.uplink_http_method.is_empty() {
            Method::POST
        } else {
            Method::from_bytes(options.uplink_http_method.as_bytes()).map_err(io::Error::other)?
        };
        let window = receive_window(options.max_receive_buffer_per_stream, "")?;
        let (headers, go_agent) = request_headers(options.headers, protocol(alpn))?;
        let requests = Arc::new(Requests {
            host,
            path,
            method,
            headers,
            no_grpc_header: options.no_grpc_header,
            layout,
            http1,
            go_agent,
            receive_window: window,
        });
        let download_reuse = options.reuse_settings.clone();
        let pool = options.reuse_settings.map(reuse::Pool::new).transpose()?;
        let download = match (download, options.download_settings) {
            (Some(endpoint), Some(settings)) => {
                let mut requests = (*requests).clone();
                let host = settings.host.as_deref().unwrap_or(&options.host);
                requests.host = authority(host, &endpoint.servername)?;
                if let Some(path) = settings.path {
                    requests.path = normalize_path(path, requests.layout.uses_path());
                }
                let download_protocol = protocol(settings.alpn.as_deref().or(alpn));
                if let Some(headers) = settings.headers {
                    (requests.headers, requests.go_agent) =
                        request_headers(headers, download_protocol)?;
                } else if requests.go_agent.is_some() {
                    requests.go_agent = Some(browser::go_default(download_protocol));
                }
                requests.http1 = download_protocol == "http/1.1";
                if let Some(window) = settings.max_receive_buffer_per_stream {
                    requests.receive_window = receive_window(window, "download-settings.")?;
                }
                let download_pool = if pool.is_some() {
                    settings
                        .reuse_settings
                        .or(download_reuse)
                        .map(reuse::Pool::new)
                        .transpose()?
                } else {
                    None
                };
                Some(Box::new(Download {
                    endpoint,
                    requests,
                    pool: download_pool,
                }))
            }
            _ => None,
        };
        let max_post_bytes = positive_range(
            options.sc_max_each_post_bytes,
            1_000_000,
            "sc-max-each-post-bytes",
        )?;
        let post_interval_ms = positive_range(
            options.sc_min_posts_interval_ms,
            30,
            "sc-min-posts-interval-ms",
        )?;
        Ok(Self {
            mode,
            requests,
            max_post_bytes,
            post_interval_ms,
            download,
            h3: h3.map(Box::new),
            pool,
        })
    }

    pub fn alpn(&self) -> &'static str {
        if self.h3.is_some() {
            "h3"
        } else if self.requests.http1 {
            "http/1.1"
        } else {
            "h2"
        }
    }

    pub fn requires_upload_socket(&self) -> bool {
        self.download.is_none() && self.requests.http1 && !matches!(self.mode, Mode::StreamOne)
    }

    pub fn is_http3(&self) -> bool {
        self.h3.is_some()
    }

    pub fn is_pooled(&self) -> bool {
        self.pool.is_some() && (!self.requests.http1 || matches!(self.mode, Mode::PacketUp))
    }

    pub async fn connect_pooled(
        &self,
        target: &Target,
        tls: Option<&Arc<tls::TransportClient>>,
        dialer: &Dialer,
    ) -> io::Result<(h3::Stream, IpAddr)> {
        let pool = self
            .pool
            .as_ref()
            .ok_or_else(|| invalid("missing XHTTP connection pool"))?;
        let lease = pool
            .acquire(|| async {
                if self.requests.http1 {
                    return Ok(reuse::Link::H1(Arc::new(http1_upload::Pool::default())));
                }
                if let Some(endpoint) = &self.h3 {
                    let (session, remote) = endpoint.connect(dialer, pool.keep_alive()).await?;
                    return Ok(reuse::Link::H3(session, remote));
                }
                let (socket, remote) = dialer.stream(target, tls.map(Arc::as_ref)).await?;
                reuse::Link::h2(
                    handshake(
                        socket,
                        false,
                        pool.keep_alive(),
                        self.requests.receive_window,
                    )
                    .await?,
                    remote,
                )
            })
            .await?;
        let (upload, remote) = if self.requests.http1 {
            let (upload, remote) = http1_upload::Upload::connect(
                lease.http1()?,
                target.clone(),
                tls.cloned(),
                dialer.clone(),
            )
            .await?;
            (h3::Link::Http1Upload(Box::new(upload)), remote)
        } else {
            lease.connection()?
        };
        let (download, download_lease) = match &self.download {
            Some(download) => {
                let (connection, lease) = download.connect(dialer).await?;
                (Some((connection, &download.requests)), lease)
            }
            None if self.requests.http1 => {
                let (socket, _) = dialer.stream(target, tls.map(Arc::as_ref)).await?;
                let connection = handshake(socket, true, 0, 0).await?;
                (
                    Some((h3::Link::Tcp(connection), self.requests.as_ref())),
                    None,
                )
            }
            None => (None, None),
        };
        let mut stream = h3::Stream::connect(upload, download, self).await?;
        stream.set_leases([Some(lease), download_lease]);
        Ok((stream, remote))
    }

    pub async fn connect_http3(
        &self,
        dialer: &Dialer,
    ) -> io::Result<(Either<Stream, h3::Stream>, IpAddr)> {
        let endpoint = self
            .h3
            .as_ref()
            .ok_or_else(|| invalid("missing XHTTP HTTP/3 endpoint"))?;
        let (upload, remote) = endpoint.connect(dialer, 0).await?;
        let (download, download_lease) = match &self.download {
            Some(download) => {
                let (connection, lease) = download.connect(dialer).await?;
                (Some((connection, &download.requests)), lease)
            }
            None => (None, None),
        };
        let mut stream = h3::Stream::connect(h3::Link::Quic(upload), download, self).await?;
        stream.set_leases([None, download_lease]);
        Ok((Either::Right(stream), remote))
    }

    pub async fn connect(
        &self,
        socket: BoxedProxyStream,
        upload_socket: Option<BoxedProxyStream>,
        dialer: &Dialer,
    ) -> io::Result<Either<Stream, h3::Stream>> {
        let (requests, mut download, upload_socket, download_lease) = match &self.download {
            Some(download) => {
                let (connection, lease) = download.connect(dialer).await?;
                match connection {
                    h3::Link::Tcp(connection) => {
                        (&download.requests, connection, Some(socket), lease)
                    }
                    connection @ h3::Link::Quic(_) => {
                        let upload =
                            handshake(socket, self.requests.http1, 0, self.requests.receive_window)
                                .await?;
                        let mut stream = h3::Stream::connect(
                            h3::Link::Tcp(upload),
                            Some((connection, &download.requests)),
                            self,
                        )
                        .await?;
                        stream.set_leases([None, lease]);
                        return Ok(Either::Right(stream));
                    }
                    h3::Link::Http1Upload(_) => unreachable!(),
                }
            }
            None => (
                self.requests.as_ref(),
                handshake(socket, self.requests.http1, 0, self.requests.receive_window).await?,
                upload_socket,
                None,
            ),
        };
        let (writer, input) = duplex(BUFFER_SIZE);
        let (input, drained) = Input::new(input);
        let (released, release) = oneshot::channel();
        let (response, upload) = match self.mode {
            Mode::StreamOne => {
                let body = if self.requests.http1 {
                    stream_body(input)
                } else {
                    stream_body(Held {
                        input: Some(input),
                        release,
                    })
                };
                let request = self.requests.make("", RequestKind::Stream(body))?;
                (send(&mut download, request, false).await?, None)
            }
            mode => {
                let mut upload = match upload_socket {
                    Some(socket) => {
                        handshake(socket, self.requests.http1, 0, self.requests.receive_window)
                            .await?
                    }
                    None => match &download {
                        Either::Right(client) => Either::Right(client.clone()),
                        Either::Left(_) => unreachable!(),
                    },
                };
                let session = self.requests.layout.session_id()?;
                let request = requests.make(&session, RequestKind::Download)?;
                let response = send(&mut download, request, true).await?;
                let upload = match mode {
                    Mode::StreamUp => {
                        let request = self
                            .requests
                            .make(&session, RequestKind::Stream(stream_body(input)))?;
                        tokio::spawn(async move {
                            let body = send(&mut upload, request, false).await?.await?;
                            discard(body).await
                        })
                    }
                    Mode::PacketUp => {
                        let requests = Arc::clone(&self.requests);
                        let limit = rand::rng().random_range(self.max_post_bytes.clone()).max(1);
                        let interval = self.post_interval_ms.clone();
                        tokio::spawn(async move {
                            packet_upload(
                                PacketUpload::Connection(upload),
                                requests,
                                input,
                                session,
                                limit,
                                interval,
                            )
                            .await
                        })
                    }
                    Mode::StreamOne => unreachable!(),
                };
                (response, Some(upload))
            }
        };
        Ok(Either::Left(Stream {
            writer,
            response: Some(response),
            body: None,
            pending: Bytes::new(),
            drained,
            upload,
            _download_lease: download_lease,
            _released: released,
        }))
    }
}

pub(super) fn protocol(alpn: Option<&[String]>) -> &'static str {
    match alpn {
        Some([protocol]) if protocol == "http/1.1" => "http/1.1",
        Some([protocol]) if protocol == "h3" => "h3",
        _ => "h2",
    }
}

fn authority(host: &str, fallback: &str) -> io::Result<Authority> {
    if host.is_empty() && fallback.parse::<Ipv6Addr>().is_ok() {
        return format!("[{fallback}]").parse().map_err(io::Error::other);
    }
    let host = if host.is_empty() { fallback } else { host };
    host.parse().map_err(io::Error::other)
}

pub(crate) fn normalize_path(mut path: String, uses_path: bool) -> String {
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if uses_path && !path.ends_with('/') {
        path.push('/');
    }
    path
}

/// Builds the configured headers plus mihomo's browser headers for `protocol`.
fn request_headers(
    values: BTreeMap<String, String>,
    protocol: &str,
) -> io::Result<(HeaderMap, Option<&'static str>)> {
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?;
        if !matches!(
            name,
            header::HOST | header::CONTENT_LENGTH | header::TRANSFER_ENCODING
        ) {
            headers.insert(
                name,
                HeaderValue::from_str(&value).map_err(io::Error::other)?,
            );
        }
    }
    let go_agent = (browser::apply(&mut headers) == browser::Agent::GoDefault)
        .then(|| browser::go_default(protocol));
    Ok((headers, go_agent))
}

impl Requests {
    fn make(&self, session: &str, kind: RequestKind) -> io::Result<Request<RequestBody>> {
        let mut fields = Fields::new(self.path.clone(), self.headers.clone());
        let (method, body, sequence) = match kind {
            RequestKind::Download => (Method::GET, full_body(Bytes::new()), None),
            RequestKind::Stream(body) => {
                if !self.no_grpc_header {
                    fields.headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/grpc"),
                    );
                }
                (self.method.clone(), body, None)
            }
            RequestKind::Packet { sequence, data } => {
                let data = self.layout.packet_body(data, &mut fields)?;
                (self.method.clone(), full_body(data), Some(sequence))
            }
        };
        let base = format!("https://{}{}", self.host, escape_path(&self.path));
        self.layout.apply(&mut fields, &base, session, sequence)?;
        let (path, mut headers) = fields.finish();
        if let Some(agent) = self.go_agent {
            headers
                .entry(header::USER_AGENT)
                .or_insert(HeaderValue::from_static(agent));
        }
        let uri = if self.http1 {
            path.parse::<Uri>().map_err(io::Error::other)?
        } else {
            Uri::builder()
                .scheme("https")
                .authority(self.host.clone())
                .path_and_query(path)
                .build()
                .map_err(io::Error::other)?
        };
        if self.http1 {
            headers.insert(
                header::HOST,
                HeaderValue::from_str(self.host.as_str()).map_err(io::Error::other)?,
            );
        }
        let mut request = Request::new(body);
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        *request.headers_mut() = headers;
        Ok(request)
    }
}

/// Validates `max-receive-buffer-per-stream` like mihomo v1.19.35.
fn receive_window(value: i64, prefix: &str) -> io::Result<u32> {
    u32::try_from(value)
        .ok()
        .filter(|value| *value <= i32::MAX as u32)
        .ok_or_else(|| {
            invalid(format!(
                "xhttp {prefix}max-receive-buffer-per-stream must be between 0 and 2147483647 bytes"
            ))
        })
}

async fn handshake(
    stream: BoxedProxyStream,
    http1: bool,
    keep_alive: i64,
    receive_window: u32,
) -> io::Result<Connection> {
    if http1 {
        let stream = TokioIo::new(stream);
        let (client, driver) = http1::handshake(stream).await.map_err(io::Error::other)?;
        tokio::spawn(driver);
        Ok(Either::Left(client))
    } else {
        let mut builder = go_http2::client();
        builder.timer(TokioTimer::new());
        if receive_window != 0 {
            builder.initial_stream_window_size(receive_window);
        }
        if keep_alive >= 0 {
            let seconds = if keep_alive == 0 {
                45
            } else {
                keep_alive as u64
            };
            builder.keep_alive_interval(Duration::from_secs(seconds));
            builder.keep_alive_while_idle(true);
        }
        let stream = TokioIo::new(go_http2::Opening::new(stream));
        let (client, driver) = builder.handshake(stream).await.map_err(io::Error::other)?;
        tokio::spawn(driver);
        Ok(Either::Right(client))
    }
}

async fn send(
    client: &mut Connection,
    request: Request<RequestBody>,
    require_ok: bool,
) -> io::Result<Response> {
    let response = match client {
        Either::Left(client) => {
            client.ready().await.map_err(io::Error::other)?;
            Either::Left(client.send_request(request))
        }
        Either::Right(client) => {
            client.ready().await.map_err(io::Error::other)?;
            Either::Right(client.send_request(request))
        }
    };
    Ok(Box::pin(async move {
        let response = match response {
            Either::Left(response) => response.await,
            Either::Right(response) => response.await,
        }
        .map_err(io::Error::other)?;
        response_body(response, require_ok)
    }))
}

fn response_body(response: hyper::Response<Incoming>, require_ok: bool) -> io::Result<Incoming> {
    let status = response.status();
    if if require_ok {
        status != StatusCode::OK
    } else {
        !status.is_success()
    } {
        return Err(io::Error::other(format!("XHTTP status {status}")));
    }
    Ok(response.into_body())
}

fn full_body(bytes: Bytes) -> RequestBody {
    Chunks(bytes).map_err(|error| match error {}).boxed_unsync()
}

/// 长度已知的正文。Go 每次最多从中读取 512 KiB，因此一个 DATA 帧不会更长。
struct Chunks(Bytes);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let length = self.0.len().min(512 << 10);
        Poll::Ready((length > 0).then(|| Ok(Frame::data(self.0.split_to(length)))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.0.len() as u64)
    }
}

fn stream_body(input: impl AsyncRead + Unpin + Send + 'static) -> RequestBody {
    StreamBody::new(stream::try_unfold(input, |mut input| async move {
        let mut buffer = Vec::with_capacity(BUFFER_SIZE);
        if input.read_buf(&mut buffer).await? == 0 {
            return Ok(None);
        }
        Ok(Some((Frame::data(Bytes::from(buffer)), input)))
    }))
    .boxed_unsync()
}

enum PacketUpload {
    Connection(Connection),
    PooledHttp1(Box<http1_upload::Upload>),
}

/// 直接把数据追加到本次 POST 的正文。首包之前和两次请求之间不持有读取缓冲。
/// 所有 HTTP 版本都从读到首字节开始计时，读满或提前读完也须满足最短间隔。
async fn read_packet(
    input: &mut (impl AsyncRead + Unpin),
    limit: usize,
    interval: &RangeInclusive<usize>,
) -> io::Result<Option<Bytes>> {
    let mut data = Vec::new();
    if poll_fn(|cx| buffer::poll_fill(cx, input, &mut data, limit.min(buffer::SMALL))).await? == 0 {
        return Ok(None);
    }
    let delay = rand::rng().random_range(interval.clone()) as u64;
    let deadline = Instant::now() + Duration::from_millis(delay);
    let fill = async {
        while data.len() < limit {
            let available = (limit - data.len()).min(BUFFER_SIZE);
            if data.len() == data.capacity() {
                data.reserve(available.min(data.len()));
            }
            if poll_fn(|cx| buffer::poll_fill(cx, input, &mut data, available)).await? == 0 {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    if let Ok(result) = timeout_at(deadline, fill).await {
        result?;
        sleep_until(deadline).await;
    }
    Ok(Some(Bytes::from(data)))
}

async fn packet_upload(
    mut upload: PacketUpload,
    requests: Arc<Requests>,
    mut input: impl AsyncRead + Unpin,
    session: String,
    limit: usize,
    interval: RangeInclusive<usize>,
) -> io::Result<()> {
    let mut sequence = 0;
    while let Some(data) = read_packet(&mut input, limit, &interval).await? {
        let request = requests.make(&session, RequestKind::Packet { sequence, data })?;
        match &mut upload {
            PacketUpload::Connection(upload) => {
                discard(send(upload, request, true).await?.await?).await?;
            }
            PacketUpload::PooledHttp1(upload) => upload.send(request).await?,
        }
        sequence += 1;
    }
    Ok(())
}

async fn discard(mut body: Incoming) -> io::Result<()> {
    while let Some(frame) = body.frame().await {
        frame.map_err(io::Error::other)?;
    }
    Ok(())
}

/// 上传方读完全部数据并发出后完成。此前丢弃流会中止上传。
struct Drained(Option<oneshot::Receiver<Infallible>>);

impl Drained {
    fn poll(&mut self, context: &mut Context<'_>) -> Poll<()> {
        if let Some(pending) = &mut self.0 {
            let _ = ready!(Pin::new(pending).poll(context));
            self.0 = None;
        }
        Poll::Ready(())
    }
}

/// 上传方读取的一端，读完后随上传任务或请求正文一起丢弃。
struct Input<Reader> {
    reader: Reader,
    _drained: oneshot::Sender<Infallible>,
}

impl<Reader> Input<Reader> {
    fn new(reader: Reader) -> (Self, Drained) {
        let (sender, receiver) = oneshot::channel();
        (
            Self {
                reader,
                _drained: sender,
            },
            Drained(Some(receiver)),
        )
    }
}

impl<Reader: AsyncRead + Unpin> AsyncRead for Input<Reader> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(context, output)
    }
}

/// HTTP/2 stream-one 的上行。Go 关闭连接时只重置流，因此读完后等 [`Stream`] 丢弃才结束正文。
struct Held<Reader> {
    input: Option<Input<Reader>>,
    release: oneshot::Receiver<Infallible>,
}

impl<Reader: AsyncRead + Unpin> AsyncRead for Held<Reader> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(input) = &mut self.input {
            let before = output.filled().len();
            ready!(Pin::new(input).poll_read(context, output))?;
            if output.filled().len() != before {
                return Poll::Ready(Ok(()));
            }
            self.input = None;
        }
        let _ = ready!(Pin::new(&mut self.release).poll(context));
        Poll::Ready(Ok(()))
    }
}

pub(super) struct Stream {
    writer: DuplexStream,
    response: Option<Response>,
    body: Option<Incoming>,
    pending: Bytes,
    drained: Drained,
    upload: Option<JoinHandle<io::Result<()>>>,
    _download_lease: Option<reuse::Lease>,
    /// 见 [`Held`]。
    _released: oneshot::Sender<Infallible>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(upload) = &self.upload {
            upload.abort();
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(upload) = &mut stream.upload
            && let Poll::Ready(result) = Pin::new(upload).poll(context)
        {
            stream.upload = None;
            result.map_err(io::Error::other)??;
        }
        if let Some(response) = &mut stream.response {
            let result = ready!(response.as_mut().poll(context));
            stream.response = None;
            stream.body = Some(result?);
        }
        while stream.pending.is_empty() {
            let Some(body) = &mut stream.body else {
                return Poll::Ready(Ok(()));
            };
            let Some(frame) = ready!(Pin::new(body).poll_frame(context)) else {
                stream.body = None;
                return Poll::Ready(Ok(()));
            };
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                stream.pending = data;
            }
        }
        let length = output.remaining().min(stream.pending.len());
        output.put_slice(&stream.pending[..length]);
        stream.pending.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(Pin::new(&mut stream.writer).poll_shutdown(context))?;
        ready!(stream.drained.poll(context));
        buffer::close_whole();
        Poll::Ready(Ok(()))
    }
}

fn positive_range(
    option: RangeOption,
    fallback: usize,
    name: &str,
) -> io::Result<RangeInclusive<usize>> {
    option
        .parse(fallback..=fallback)
        .filter(|range| *range.end() != 0)
        .ok_or_else(|| invalid(format!("invalid XHTTP {name}")))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packet_post_stops_at_the_limit_without_losing_the_tail() {
        for limit in [
            1,
            3,
            buffer::SMALL - 1,
            buffer::SMALL + 1,
            BUFFER_SIZE,
            1_000_000,
        ] {
            let bytes = (0..limit * 2 + 1)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>();
            let mut input = bytes.as_slice();
            for chunk in bytes.chunks(limit) {
                let data = read_packet(&mut input, limit, &(0..=0))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data.as_ref(), chunk);
            }
            assert!(
                read_packet(&mut input, limit, &(0..=0))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn packet_post_times_out_only_after_data_arrives() {
        use tokio::{io::AsyncWriteExt, time::timeout};

        let (mut writer, mut reader) = duplex(16);
        let interval = 2..=2;
        assert!(
            timeout(
                Duration::from_millis(10),
                read_packet(&mut reader, 16, &interval)
            )
            .await
            .is_err()
        );
        writer.write_all(b"part").await.unwrap();
        let data = timeout(
            Duration::from_secs(2),
            read_packet(&mut reader, 16, &interval),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(data.as_ref(), b"part");
        writer.write_all(b"last").await.unwrap();
        drop(writer);
        let start = Instant::now();
        let tail = read_packet(&mut reader, 16, &interval)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail.as_ref(), b"last");
        assert!(start.elapsed() >= Duration::from_millis(2));
    }
}
