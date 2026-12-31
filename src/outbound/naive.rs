//! Naive 的三种 CONNECT 传输。每个节点单独认证、验证证书与管理复用连接。
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use super::{
    Dialing, HealthHistory, datagram::quic_socket, group::invalid, http3_connect as h3, tls,
    v2ray_h2,
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, check_dialer_cycle, dial_endpoint_with, dial_via_proxy, go_http2,
        http3, naive, quic, statistics::make_id, uot,
    },
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, header};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::body::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use serde::Deserialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    sync::Mutex,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DEFAULT_VERSIONS, RootCertStore,
        client::EchConfig,
        crypto::aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES},
        pki_types::{CertificateDer, EchConfigListBytes, ServerName, pem::PemObject},
        version::TLS13,
    },
};

pub(crate) type Association = uot::Association<BoxedProxyStream>;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct NaiveOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    username: String,
    password: String,
    protocol: String,
    sni: String,
    ech_opts: tls::EchOptions,
    ca: String,
    insecure_concurrency: i64,
    idle_timeout: i64,
    tunnel_timeout: i64,
    extra_headers: String,
    udp: bool,
    udp_over_tcp: bool,
    udp_over_tcp_version: i64,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Naive {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub uot: Option<uot::Version>,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    protocol: Protocol,
    tls_name: String,
    roots: Option<Arc<RootCertStore>>,
    ech: Option<tls::EchSource>,
    headers: HeaderMap,
    concurrency: usize,
    next: AtomicUsize,
    idle: Duration,
    lifetime: Duration,
    sessions: Mutex<HashMap<usize, Arc<Slot>>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Http,
    Https,
    Quic,
}

type Slot = Mutex<Option<Arc<Session>>>;

struct Session {
    created: Instant,
    remote: IpAddr,
    driver: JoinHandle<()>,
    link: Link,
}

enum Link {
    H2(h2::client::SendRequest<Bytes>),
    H3 {
        connection: quinn::Connection,
        _control: quinn::SendStream,
        _endpoint: quinn::Endpoint,
    },
}

enum Dialed {
    Single(BoxedProxyStream, IpAddr),
    Shared(Arc<Session>),
}

fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || ((1..=254).contains(&host.len())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
}

fn request_headers(options: &NaiveOptions) -> io::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    if !options.username.is_empty() || !options.password.is_empty() {
        let auth = STANDARD.encode(format!("{}:{}", options.username, options.password));
        let mut value = HeaderValue::try_from(format!("Basic {auth}")).map_err(invalid)?;
        value.set_sensitive(true);
        headers.insert(header::PROXY_AUTHORIZATION, value);
    }
    for line in options.extra_headers.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.trim().as_bytes()),
            HeaderValue::try_from(value.trim()),
        ) else {
            continue;
        };
        // 认证、目标、消息边界和填充协商由客户端自己生成。
        if !matches!(
            name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "padding"
                | "padding-type-request"
        ) {
            headers.try_insert(name, value).map_err(invalid)?;
        }
    }
    Ok(headers)
}

fn custom_roots(ca: &str) -> io::Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    let (added, _) =
        roots.add_parsable_certificates(CertificateDer::pem_slice_iter(ca.as_bytes()).flatten());
    if added == 0 {
        return Err(invalid("naive: no usable CA certificate"));
    }
    Ok(Arc::new(roots))
}

impl Naive {
    pub fn new(options: NaiveOptions) -> io::Result<Self> {
        let protocol = match options.protocol.as_str() {
            "http" => Protocol::Http,
            "" | "https" => Protocol::Https,
            "quic" => Protocol::Quic,
            _ => return Err(invalid("naive: invalid protocol")),
        };
        let tls_name = if options.sni.is_empty() {
            options.server.clone()
        } else {
            options.sni.clone()
        };
        if !valid_host(&options.server)
            || !valid_host(&tls_name)
            || !(1..=65535).contains(&options.port)
        {
            return Err(invalid("naive: invalid server, port or SNI"));
        }
        let ech = options.ech_opts.parse(&tls_name)?;
        if protocol == Protocol::Http && ech.is_some() {
            return Err(invalid("naive: HTTP does not support ECH"));
        }
        let roots = (protocol != Protocol::Http && !options.ca.is_empty())
            .then(|| custom_roots(&options.ca))
            .transpose()?;
        let uot = match options.udp_over_tcp_version {
            0 | 1 => uot::Version::V1,
            2 => uot::Version::V2,
            _ => return Err(invalid("naive: invalid udp-over-tcp-version")),
        };
        for value in [
            options.insecure_concurrency,
            options.idle_timeout,
            options.tunnel_timeout,
        ] {
            if !(0..=i32::MAX as i64).contains(&value) {
                return Err(invalid("naive: invalid concurrency or timeout"));
            }
        }
        let duration = |seconds: i64, default, android| {
            Duration::from_secs(if seconds != 0 {
                seconds as u64
            } else if cfg!(target_os = "android") {
                android
            } else {
                default
            })
        };
        Ok(Self {
            headers: request_headers(&options)?,
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: options.port as u16,
            },
            udp: options.udp && options.udp_over_tcp,
            uot: options.udp_over_tcp.then_some(uot),
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            protocol,
            tls_name,
            roots,
            ech,
            concurrency: options.insecure_concurrency.max(1) as usize,
            next: AtomicUsize::new(0),
            idle: duration(options.idle_timeout, 600, 300),
            lifetime: duration(options.tunnel_timeout, 1800, 600),
            sessions: Mutex::default(),
        })
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let version = self
            .uot
            .filter(|_| self.udp)
            .ok_or(io::ErrorKind::Unsupported)?;
        let (stream, _) = self.connect(&version.target(), config, resolver).await?;
        Ok(Association::new(stream, version, address))
    }

    async fn tls(&self, config: &Config, resolver: Option<&Resolver>) -> io::Result<ClientConfig> {
        static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
            Arc::new(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
        });
        let builder = ClientConfig::builder_with_details(
            Arc::new(default_provider()),
            crate::ntp::time_provider(),
        );
        let quic = self.protocol == Protocol::Quic;
        let builder = if let Some(ech) = &self.ech {
            let bytes = ech.config_bytes(config, resolver).await?;
            let ech = EchConfig::new(
                EchConfigListBytes::from(bytes.as_ref()),
                ALL_SUPPORTED_SUITES,
            )
            .map_err(invalid)?;
            builder.with_ech(ech.into())
        } else if quic {
            builder.with_protocol_versions(&[&TLS13])
        } else {
            builder.with_protocol_versions(DEFAULT_VERSIONS)
        }
        .map_err(invalid)?;
        let roots = self.roots.as_ref().unwrap_or_else(|| &ROOTS);
        let mut tls = builder
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth();
        tls.alpn_protocols = if quic {
            vec![b"h3".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        Ok(tls)
    }

    async fn dial_tcp(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Dialed> {
        let dns = resolver.map(Arc::as_ref);
        let (socket, remote): (BoxedProxyStream, _) = if self.dialer_proxy.is_empty() {
            let (socket, remote) =
                dial_endpoint_with(&self.server, config, dns, Some(&self.dialing)).await?;
            (Box::new(socket), remote)
        } else {
            let (socket, remote) =
                dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                    .await?;
            (Box::new(socket), remote)
        };
        if self.protocol == Protocol::Http {
            return Ok(Dialed::Single(socket, remote));
        }
        let connector = TlsConnector::from(Arc::new(self.tls(config, dns).await?));
        let name = ServerName::try_from(self.tls_name.clone()).map_err(invalid)?;
        let io = connector.connect(name, socket).await?;
        if io.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Ok(Dialed::Single(Box::new(io), remote));
        }
        let (sender, connection) = go_http2::connect(io).await.map_err(io::Error::other)?;
        let upkeep = go_http2::Upkeep {
            close: Some(self.idle),
            ..Default::default()
        };
        Ok(Dialed::Shared(Arc::new(Session {
            created: Instant::now(),
            remote,
            link: Link::H2(sender),
            driver: tokio::spawn(go_http2::drive(connection, upkeep)),
        })))
    }

    async fn dial_quic(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Dialed> {
        let dns = resolver.map(Arc::as_ref);
        let tls = QuicClientConfig::try_from(self.tls(config, dns).await?).map_err(invalid)?;
        let mut client = quinn::ClientConfig::new(Arc::new(tls));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .max_idle_timeout(Some(self.idle.try_into().map_err(invalid)?));
        client.transport_config(Arc::new(transport));
        let mut addresses = config
            .lookup_proxy(&self.server.host, self.server.port, dns)
            .await?;
        if self.dialer_proxy.is_empty() {
            self.dialing.order_addresses(&mut addresses);
        }
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let attempt = async {
                let endpoint =
                    match quic_socket(address, &self.id, &self.dialer_proxy, config, resolver)
                        .await?
                    {
                        Some(socket) => quic::relayed_endpoint(socket)?,
                        None => quic::client_endpoint_with(address, self.dialing.socket_options())?,
                    };
                let (endpoint, connection) =
                    quic::connect_endpoint(endpoint, &client, address, &self.tls_name).await?;
                let (control, driver) = h3::start(&connection).await?;
                Ok::<_, io::Error>(Session {
                    created: Instant::now(),
                    remote: address.ip().to_canonical(),
                    driver,
                    link: Link::H3 {
                        connection,
                        _control: control,
                        _endpoint: endpoint,
                    },
                })
            };
            match attempt.await {
                Ok(session) => return Ok(Dialed::Shared(Arc::new(session))),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn dial(
        &self,
        slot: &Slot,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Dialed> {
        // 只在建连时等同一个分区，复用时不持锁等待 CONNECT 的应答。
        let mut current = slot.lock().await;
        if let Some(session) = &*current
            && !session.driver.is_finished()
            && session.created.elapsed() < self.lifetime
        {
            return Ok(Dialed::Shared(Arc::clone(session)));
        }
        *current = None;
        let opened = if self.protocol == Protocol::Quic {
            self.dial_quic(config, resolver).await?
        } else {
            self.dial_tcp(config, resolver).await?
        };
        if let Dialed::Shared(session) = &opened {
            *current = Some(Arc::clone(session));
        }
        Ok(opened)
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let address = if target.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let uri = Uri::try_from(address).map_err(invalid)?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .body(())
            .map_err(invalid)?;
        let headers = request.headers_mut();
        headers.clone_from(&self.headers);
        headers.insert(
            "padding",
            HeaderValue::try_from(naive::padding_header()).map_err(invalid)?,
        );
        headers.insert("padding-type-request", HeaderValue::from_static("1, 0"));
        let mut partition = None;
        let dialed = if self.protocol == Protocol::Http {
            self.dial_tcp(config, resolver).await?
        } else {
            // 逐一分配，配置中的最大并发数不应该触发等大的预分配。
            let index = self.next.fetch_add(1, Ordering::Relaxed) % self.concurrency;
            let slot = {
                let mut pool = self.sessions.lock().await;
                if index.is_multiple_of(64) {
                    pool.retain(|_, slot| {
                        Arc::strong_count(slot) > 1
                            || slot
                                .try_lock()
                                .is_ok_and(|s| s.as_ref().is_some_and(|s| !s.driver.is_finished()))
                    });
                }
                Arc::clone(pool.entry(index).or_default())
            };
            let dialed = self.dial(&slot, config, resolver).await?;
            partition = Some(slot);
            dialed
        };
        match dialed {
            Dialed::Single(io, remote) => Ok((http1(io, request).await?, remote)),
            Dialed::Shared(session) => {
                match session.open(request).await {
                    Ok(stream) => Ok((stream, session.remote)),
                    Err(error) => {
                        // 后续请求不再借用出错的连接。已建立的流继续持有旧连接。
                        if let Some(slot) = partition {
                            let mut current = slot.lock().await;
                            if current.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                                *current = None;
                            }
                        }
                        Err(error)
                    }
                }
            }
        }
    }
}

impl Session {
    async fn open(self: &Arc<Self>, request: Request<()>) -> io::Result<BoxedProxyStream> {
        match &self.link {
            Link::H2(sender) => {
                let (response, send) = sender
                    .clone()
                    .ready()
                    .await
                    .and_then(|mut sender| sender.send_request(request, false))
                    .map_err(io::Error::other)?;
                let response = response.await.map_err(io::Error::other)?;
                let pad = padding(response.status(), response.headers())?;
                let stream = v2ray_h2::Stream::from_streams(response.into_body(), send);
                Ok(naive::wrap(Box::new(stream), pad))
            }
            Link::H3 { connection, .. } => {
                let authority = request
                    .uri()
                    .authority()
                    .ok_or_else(|| invalid("naive: missing authority"))?;
                let headers: Vec<_> = request
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_bytes()))
                    .collect();
                let (send, mut receive) =
                    h3::connect(connection, authority.as_str(), &headers).await?;
                let block = h3::read_response_block(&mut receive).await?;
                let (status, headers) = http3::response_head(&block)?;
                let pad = padding(status, &headers)?;
                let stream =
                    h3::Tunnel::new(send, receive, true, Some(self.clone())).with_half_close();
                Ok(naive::wrap(Box::new(stream), pad))
            }
        }
    }
}

fn padding(status: StatusCode, headers: &HeaderMap) -> io::Result<bool> {
    if status != StatusCode::OK {
        return Err(io::Error::other(format!(
            "naive: CONNECT failed with {status}"
        )));
    }
    match headers.get("padding-type-reply").map(HeaderValue::as_bytes) {
        Some(b"1") => Ok(true),
        Some(b"0") => Ok(false),
        None => Ok(headers.contains_key("padding")),
        _ => Err(invalid("naive: unsupported padding type")),
    }
}

async fn http1(io: BoxedProxyStream, request: Request<()>) -> io::Result<BoxedProxyStream> {
    let authority = request
        .uri()
        .authority()
        .ok_or_else(|| invalid("naive: missing authority"))?;
    let mut head = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    )
    .into_bytes();
    for (name, value) in request.headers() {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    let mut stream = BufReader::new(io);
    stream.write_all(&head).await?;
    stream.flush().await?;
    head.clear();
    loop {
        let bytes = stream.fill_buf().await?;
        if bytes.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let len = bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1);
        if head.len() + len > 65536 {
            return Err(invalid("naive: response header too long"));
        }
        head.extend_from_slice(&bytes[..len]);
        stream.consume(len);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
    }
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut fields);
    if !response.parse(&head).map_err(invalid)?.is_complete() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let status = StatusCode::from_u16(response.code.unwrap_or_default()).map_err(invalid)?;
    let mut headers = HeaderMap::new();
    for field in response.headers.iter() {
        headers.append(
            HeaderName::from_bytes(field.name.as_bytes()).map_err(invalid)?,
            HeaderValue::from_bytes(field.value).map_err(invalid)?,
        );
    }
    let tunnel = Http1 {
        stream,
        finished: false,
    };
    Ok(naive::wrap(Box::new(tunnel), padding(status, &headers)?))
}

/// 应用先关闭写端时保留应答。代理先结束响应时，HTTP/1.1 的 CONNECT
/// 已经结束，需同时把结束信号发回代理，不能再把应用的写入送往目标。
struct Http1 {
    stream: BufReader<BoxedProxyStream>,
    finished: bool,
}

impl AsyncRead for Http1 {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if before > 0 && buf.remaining() == before {
            return self.poll_shutdown(cx);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http1 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.finished {
            ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}
