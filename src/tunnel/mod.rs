pub(crate) mod anytls;
pub(crate) mod bbr;
mod brutal;
pub(crate) mod buffer;
pub(crate) mod go_error;
pub(crate) mod go_http1;
pub(crate) mod go_http2;
pub(crate) mod grpc;
pub(crate) mod http;
pub(crate) mod http3;
pub(crate) mod huffman;
pub(crate) mod hysteria;
pub(crate) mod hysteria2;
pub(crate) mod inner;
pub(crate) mod ip_device;
pub(crate) mod ip_stream;
pub(crate) mod ip_tcp;
pub(crate) mod jls;
pub(crate) mod kcptun;
pub(crate) mod mekya;
pub(crate) mod mieru;
pub(crate) mod mkcp;
pub(crate) mod naive;
pub(crate) mod opening;
pub(crate) mod prefixed;
mod protobuf;
pub(crate) mod quic;
pub(crate) mod reality;
mod reject;
pub(crate) mod replay;
pub(crate) mod restls;
pub(crate) mod shadowaead;
pub(crate) mod shadowquic;
pub(crate) mod shadowtls;
pub(crate) mod shaped_tls;
pub(crate) mod snell;
pub(crate) mod sniffer;
pub(crate) mod ssr;
pub(crate) mod statistics;
pub(crate) mod sudoku;
pub(crate) mod tcp_relay;
pub(crate) mod tls_cbc;
pub(crate) mod tlsmirror;
pub(crate) mod trusttunnel;
pub(crate) mod tuic;
pub(crate) mod udp_fragments;
pub(crate) mod uot;
pub(crate) mod vision;
pub(crate) mod vless;
pub(crate) mod vless_encryption;
pub(crate) mod vmess;
pub(crate) mod websocket;
pub(crate) mod xudp;

use std::{
    cell::Cell,
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use futures_util::future::BoxFuture;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::{Duration, Instant, sleep, timeout, timeout_at},
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::{self, MappedHost, Resolver},
    egress,
    outbound::{
        Dialing, Entry, GroupType, Policy, Selection, SelectionContext, ShadowsocksStream, Stream,
        TrojanTransport, VlessStream, VmessStream,
    },
    process::Owner,
    rules::{Decision, RuleTable},
    runtime::Snapshot,
};
use statistics::DialReport;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Network {
    Tcp,
    Udp,
}

#[derive(Clone, Copy)]
pub(crate) struct RouteSource<'a> {
    pub address: SocketAddr,
    pub inbound_port: u16,
    pub tcp_listener: Option<&'a SocketAddr>,
    pub inbound_type: &'static str,
    pub dscp: u8,
    pub name: &'a str,
    pub proxy: &'a str,
    pub rule: &'a str,
    pub user: &'a str,
    pub sniff_host: &'a str,
}

impl<'a> RouteSource<'a> {
    pub(crate) fn inner_process(self, network: Network) -> Option<Arc<Owner>> {
        (self.inbound_type == "Inner" && matches!(network, Network::Udp))
            .then(|| Arc::new(Owner::inner()))
    }

    pub fn selection_context(
        self,
        host: &'a str,
        destination: Option<IpAddr>,
        network: Network,
    ) -> SelectionContext<'a> {
        SelectionContext {
            host,
            destination,
            source: Some(self.address.ip().to_canonical()),
            user: self.user,
            network: Some(network),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
}

pub(crate) struct Route {
    pub target: Target,
    pub selection: Selection,
    pub rule: Option<(&'static str, String)>,
    pub host: String,
    pub destination: Option<IpAddr>,
    pub source_ip: Option<IpAddr>,
    pub inbound_user: String,
    pub source_asn: String,
    pub destination_asn: String,
    pub dns_mode: &'static str,
    pub process: Option<Arc<Owner>>,
    pub rematch_name: String,
    pub special_rules: String,
    source: Option<crate::outbound::loopback::Connection>,
    /// 直连成功后登记的套接字两端，交给连接记录持有。
    pub loopback: Option<crate::outbound::loopback::Registration>,
}

pub(crate) trait ProxyIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<Io: AsyncRead + AsyncWrite + Unpin + Send> ProxyIo for Io {}

pub(crate) type WrappedStream<Io> = Either<Box<shaped_tls::Stream<Io>>, tokio::io::DuplexStream>;
pub(crate) type BoxedProxyStream = Box<dyn ProxyIo>;

tokio::task_local! {
    static DIALER_PATH: Vec<String>;
}

type MultiplexedStream = Either<
    Box<anytls::ClientStream>,
    Either<Box<quic::Stream>, Either<reject::Rejected, BoxedProxyStream>>,
>;
type FramedStream =
    Either<Box<VlessStream>, Either<Box<VmessStream>, Either<TrojanTransport, Box<snell::Stream>>>>;

pub(crate) type TcpTunnel = Either<
    Stream,
    Either<
        Box<BufReader<Stream>>,
        Either<Box<ShadowsocksStream>, Either<FramedStream, MultiplexedStream>>,
    >,
>;

/// The relay end for `REJECT` and `REJECT-DROP`, which mihomo tracks as
/// ordinary connections instead of failing the dial.
pub(crate) fn rejected(drop: bool) -> TcpTunnel {
    Either::Right(Either::Right(Either::Right(Either::Right(Either::Right(
        Either::Right(Either::Left(reject::Rejected::new(drop))),
    )))))
}

/// 规则拒绝的连接仍要登记和中继，但不能向等待拨号结果的客户端报告成功。
pub(crate) fn is_rejected(stream: &TcpTunnel) -> bool {
    use Either::{Left, Right};
    matches!(stream, Right(Right(Right(Right(Right(Right(Left(_))))))))
}

fn chained_stream(stream: BoxedProxyStream) -> TcpTunnel {
    Either::Right(Either::Right(Either::Right(Either::Right(Either::Right(
        Either::Right(Either::Right(stream)),
    )))))
}

const DIAL_BUDGET: Duration = Duration::from_secs(5);

struct Dial {
    /// When the dial gives up, so that the stage in progress reports its own timeout.
    deadline: Instant,
    /// The addresses of its last TCP connection, which Go's socket errors name.
    socket: Cell<Option<(SocketAddr, SocketAddr)>>,
}

impl Dial {
    fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            socket: Cell::new(None),
        }
    }
}

tokio::task_local! {
    static DIAL: Dial;
    /// Where the current dial logs its failed attempts.
    static DIAL_REPORT: Arc<DialReport>;
}

/// Runs a dial whose failed attempts are all logged through `report`, including the last one.
pub(crate) async fn reported<Value>(
    report: DialReport,
    dial: impl Future<Output = io::Result<Value>>,
) -> io::Result<Value> {
    let report = Arc::new(report);
    DIAL_REPORT
        .scope(Arc::clone(&report), dial)
        .await
        .inspect_err(|error| report.finish(error))
}

/// Tells the surrounding [`reported`] dial, if any, about the progress of a retry loop.
fn with_report(notify: impl FnOnce(&DialReport)) {
    let _ = DIAL_REPORT.try_with(|report| notify(report));
}

/// Retries a dial like mihomo's tunnel until its context expires.
pub(crate) async fn retry_within_budget<Value, Attempt>(
    attempt: impl Fn() -> Attempt,
) -> io::Result<Value>
where
    Attempt: Future<Output = io::Result<Value>>,
{
    /// Lets the stage that ran out of time return its own error first.
    const GRACE: Duration = Duration::from_millis(50);

    let deadline = Instant::now() + DIAL_BUDGET;
    let dial = retry_dial(attempt, retryable_dial_error, Some(deadline));
    timeout_at(deadline + GRACE, DIAL.scope(Dial::until(deadline), dial))
        .await
        .map_err(|_| crate::dns::deadline_exceeded())?
}

/// Runs one stage of a dial within the deadline of [`DIAL`], if there is one.
async fn within_dial<Value>(
    stage: impl Future<Output = io::Result<Value>>,
    expired: impl FnOnce() -> io::Error,
) -> io::Result<Value> {
    match DIAL.try_with(|dial| dial.deadline) {
        Ok(deadline) => timeout_at(deadline, stage)
            .await
            .unwrap_or_else(|_| Err(expired())),
        Err(_) => stage.await,
    }
}

/// 完成一次对节点服务器的建连，失败时像 mihomo 的出站一样包装为 `<服务器> connect error: …`。
/// 拨号期限先到时由正在进行的阶段报告，因此这里稍晚于 [`within_dial`] 的各阶段到期。
pub(crate) fn reach_server<Value>(
    endpoint: &Target,
    connect: impl Future<Output = io::Result<Value>>,
) -> impl Future<Output = io::Result<Value>> {
    let stage = go_stage(connect);
    async move { stage.await.map_err(|error| connect_error(endpoint, error)) }
}

/// 完成拨号的一个阶段，失败时给出 Go 的错误文本。
///
/// 各阶段层层嵌套，因此先移到堆上再返回，否则外层状态机要为每一层各留一份空间。
pub(crate) fn go_stage<Value>(
    stage: impl Future<Output = io::Result<Value>>,
) -> impl Future<Output = io::Result<Value>> {
    const MARGIN: Duration = Duration::from_millis(10);

    let stage = Box::pin(stage);
    async move {
        let result = match DIAL.try_with(|dial| dial.deadline + MARGIN) {
            Ok(deadline) => timeout_at(deadline, stage)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
            Err(_) => stage.await,
        };
        result.map_err(|error| {
            let socket = DIAL.try_with(|dial| dial.socket.get()).ok().flatten();
            go_error::socket_error(error, socket)
        })
    }
}

pub(crate) fn notify_groups_failed(snapshot: &Snapshot, selection: &Selection, error: &io::Error) {
    for name in &selection.groups {
        if let Some(group) = snapshot.config.outbounds.group(name) {
            group.on_dial_failed(snapshot, &selection.policy, error);
        }
    }
}

fn notify_groups_success(snapshot: &Snapshot, selection: &Selection) {
    for name in &selection.groups {
        if let Some(group) = snapshot.config.outbounds.group(name) {
            group.on_dial_success();
        }
    }
}

fn auto_group_retryable(error: &io::Error) -> bool {
    retryable_dial_error(error)
        && !matches!(
            error.kind(),
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
        )
}

/// 拨号期间从客户端预读到的首段数据。
///
/// mihomo 拨通后把已缓冲的数据与挂起的请求头一次写出；没有数据时只写请求头。
#[derive(Default)]
pub(crate) struct Early {
    data: std::sync::Mutex<Vec<u8>>,
    sent: std::sync::atomic::AtomicUsize,
}

impl Early {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self {
            data: data.into(),
            ..Default::default()
        }
    }

    pub(crate) fn received(&self, data: Vec<u8>) {
        *self.data.lock().unwrap() = data;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.lock().unwrap().is_empty()
    }

    /// 尚未发出的数据，以及已随请求头发出的字节数。
    pub(crate) fn finish(self) -> (Vec<u8>, usize) {
        let mut data = self.data.into_inner().unwrap();
        let sent = self.sent.into_inner();
        if sent == data.len() {
            return (Vec::new(), sent);
        }
        data.drain(..sent);
        (data, sent)
    }

    /// 让挂起请求头的出站开始发送。失败时数据保留，供重试再次发送。
    async fn open(&self, policy: &Policy, stream: &mut TcpTunnel) -> io::Result<()> {
        let Policy::Proxy(proxy) = policy else {
            return Ok(());
        };
        if !proxy.sends_request_with_data() {
            return Ok(());
        }
        let data = self.data.lock().unwrap().clone();
        stream.write_all(&data).await?;
        stream.flush().await?;
        self.sent
            .store(data.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// 随后写出的是预读到的数据。mihomo 的 Trojan 经 WebSocket 发送它时，帧首部与内容分开写。
pub(crate) fn expect_prefix(stream: &mut TcpTunnel) {
    if let Either::Right(Either::Right(Either::Right(Either::Left(Either::Right(
        Either::Right(Either::Left(Either::Left(Either::Left(websocket)))),
    ))))) = stream
    {
        crate::outbound::split_next_frame(websocket);
    }
}

/// `early` 为空时，挂起的请求头留给调用方首次写出。
pub(crate) async fn dial(
    route: &mut Route,
    snapshot: &Snapshot,
    limit: Option<Duration>,
    early: Option<&Early>,
) -> io::Result<(TcpTunnel, IpAddr)> {
    let config = &snapshot.config;
    let resolver = snapshot.resolver.as_ref();
    let has_auto_group = route.selection.groups.iter().any(|name| {
        config
            .outbounds
            .group(name)
            .is_some_and(|group| group.options.kind() != GroupType::Select)
    });
    if has_auto_group && let Some(top_group) = route.selection.groups.first().cloned() {
        let open = async {
            let deadline = Instant::now() + DIAL_BUDGET;
            let mut last_error = None;
            for attempt_index in 0..10u32 {
                if attempt_index > 0 {
                    let context = SelectionContext {
                        host: &route.host,
                        destination: route.destination,
                        source: route.source_ip,
                        user: &route.inbound_user,
                        network: Some(Network::Tcp),
                    };
                    route.selection = config.outbounds.resolve(&top_group, context);
                }
                with_report(DialReport::attempt);
                let result = match &route.selection.policy {
                    Policy::Reject => Ok((rejected(false), IpAddr::from([0, 0, 0, 0]))),
                    Policy::RejectDrop => Ok((rejected(true), IpAddr::from([0, 0, 0, 0]))),
                    Policy::Proxy(proxy)
                        if route.selection.policy.is_reject()
                            || matches!(proxy.as_ref(), Entry::Rematch(_)) =>
                    {
                        Ok((rejected(false), IpAddr::from([0, 0, 0, 0])))
                    }
                    policy => {
                        async {
                            let mut connected = dial_checked(
                                policy,
                                &route.target,
                                route.source,
                                &mut route.loopback,
                                config,
                                resolver,
                            )
                            .await?;
                            if let Some(early) = early {
                                go_stage(early.open(policy, &mut connected.0)).await?;
                            }
                            Ok(connected)
                        }
                        .await
                    }
                };
                match result {
                    Ok(connected) => {
                        notify_groups_success(snapshot, &route.selection);
                        return Ok(connected);
                    }
                    Err(error) => {
                        with_report(|report| report.failed(&error));
                        notify_groups_failed(snapshot, &route.selection, &error);
                        let retryable = auto_group_retryable(&error);
                        last_error = Some(error);
                        if !retryable {
                            break;
                        }
                        let wait = sleep(retry_delay(attempt_index));
                        if timeout_at(deadline, wait).await.is_err() || Instant::now() >= deadline {
                            break;
                        }
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| io::Error::from(io::ErrorKind::TimedOut)))
        };
        let open = DIAL.scope(Dial::until(Instant::now() + DIAL_BUDGET), open);
        return match limit {
            Some(limit) => timeout(limit, open)
                .await
                .map_err(|_| crate::dns::deadline_exceeded())?,
            None => open.await,
        };
    }

    let policy = &route.selection.policy;
    let detector = config.outbounds.policy_loopback(policy);
    if let (Some(detector), Some(source)) = (detector, route.source) {
        detector.check_connection(source, &route_label(&route.target))?;
    }
    let open = async {
        let attempt = || async {
            let mut connected = dial_policy(policy, &route.target, config, resolver).await?;
            if let Some(early) = early {
                early.open(policy, &mut connected.0).await?;
            }
            Ok(connected)
        };
        if matches!(policy, Policy::Direct | Policy::Compatible) || policy.direct_node().is_some() {
            retry_within_budget(attempt).await
        } else if let Policy::Proxy(_) = policy {
            retry_proxy_dial(attempt).await
        } else {
            attempt().await
        }
    };
    let result = match limit {
        Some(limit) => timeout(limit, open)
            .await
            .map_err(|_| crate::dns::deadline_exceeded())?,
        None => open.await,
    };
    if let (Ok((stream, _)), Some(detector)) = (&result, detector) {
        route.loopback = register_direct(detector, stream);
    }
    result
}

/// Dials through a proxy, retrying like mihomo's tunnel does for all of them. Protocols that send
/// their request lazily only fail here when the connection does, those with a handshake also on its
/// failure.
pub(crate) async fn retry_proxy_dial<Value, Attempt>(
    attempt: impl Fn() -> Attempt,
) -> io::Result<Value>
where
    Attempt: Future<Output = io::Result<Value>>,
{
    retry_within_budget(|| go_stage(attempt())).await
}

/// mihomo retries every dial error except unresolvable targets, unusable address families and
/// loopback rejections.
fn retryable_dial_error(error: &io::Error) -> bool {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::AddrNotAvailable => false,
        // Refusals of servers and of the system are retried, those of our own rules are not.
        io::ErrorKind::PermissionDenied => {
            error.raw_os_error().is_some()
                || error.get_ref().is_some() && !crate::outbound::loopback::is_rejection(error)
        }
        _ => true,
    }
}

async fn retry_dial<Value, Attempt>(
    attempt: impl Fn() -> Attempt,
    retryable: impl Fn(&io::Error) -> bool,
    retry_until: Option<Instant>,
) -> io::Result<Value>
where
    Attempt: Future<Output = io::Result<Value>>,
{
    let attempt = || async {
        with_report(DialReport::attempt);
        attempt()
            .await
            .inspect_err(|error| with_report(|report| report.failed(error)))
    };
    let mut result = attempt().await;
    for failure in 0..RETRY_ATTEMPTS {
        if !result.as_ref().is_err_and(&retryable) {
            break;
        }
        let wait = sleep(retry_delay(failure));
        if let Some(deadline) = retry_until {
            if timeout_at(deadline, wait).await.is_err() || Instant::now() >= deadline {
                break;
            }
        } else {
            wait.await;
        }
        // Like mihomo, the last failure is also followed by a delay.
        if failure + 1 == RETRY_ATTEMPTS {
            break;
        }
        result = attempt().await;
    }
    result
}

const RETRY_ATTEMPTS: u32 = 10;

/// mihomo's dial backoff: uniform between 10 ms and 10 ms × 2ⁿ after the n-th failure, at most
/// one second.
fn retry_delay(failure: u32) -> Duration {
    use rand::Rng;

    let ceiling = 10.0 * 2f64.powi(failure as i32);
    let delay = rand::rng().random_range(10.0..=ceiling);
    Duration::from_secs_f64(delay.min(1000.0) / 1000.0)
}

fn route_label(target: &Target) -> String {
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) => format!("[{address}]:{}", target.port),
        _ => format!("{}:{}", target.host, target.port),
    }
}

fn register_direct(
    detector: &Arc<crate::outbound::loopback::Detector>,
    stream: &TcpTunnel,
) -> Option<crate::outbound::loopback::Registration> {
    match stream {
        Either::Left(Either::Left(stream)) => {
            detector.register_connection(stream.local_addr(), stream.peer_addr())
        }
        _ => None,
    }
}

/// 拨号前检查直连策略的回环，成功后登记套接字两端。
async fn dial_checked(
    policy: &Policy,
    target: &Target,
    source: Option<crate::outbound::loopback::Connection>,
    loopback: &mut Option<crate::outbound::loopback::Registration>,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<(TcpTunnel, IpAddr)> {
    let Some(detector) = config.outbounds.policy_loopback(policy) else {
        return dial_policy(policy, target, config, resolver).await;
    };
    if let Some(source) = source {
        detector.check_connection(source, &route_label(target))?;
    }
    let (stream, remote) = dial_policy(policy, target, config, resolver).await?;
    *loopback = register_direct(detector, &stream);
    Ok((stream, remote))
}

pub(crate) async fn dial_policy(
    policy: &Policy,
    target: &Target,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<(TcpTunnel, IpAddr)> {
    go_stage(dial_policy_stream(policy, target, config, resolver, false)).await
}

async fn dial_policy_stream(
    policy: &Policy,
    target: &Target,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    proxy_server: bool,
) -> io::Result<(TcpTunnel, IpAddr)> {
    if let Policy::Proxy(proxy) = policy
        && let Entry::Mux(proxy) = proxy.as_ref()
    {
        let (stream, remote) = Box::pin(proxy.connect(target, config, resolver)).await?;
        return Ok((chained_stream(stream), remote));
    }
    if let Policy::Proxy(proxy) = policy
        && proxy.wraps_dialer_stream()
    {
        return Box::pin(dial_chain(proxy, target, config, resolver)).await;
    }
    dial_policy_endpoint(policy, target, config, resolver, proxy_server).await
}

async fn dial_chain(
    proxy: &Arc<Entry>,
    target: &Target,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
) -> io::Result<(TcpTunnel, IpAddr)> {
    let mut selection = Selection {
        policy: Policy::Proxy(Arc::clone(proxy)),
        groups: Vec::new(),
        provider: String::new(),
        udp: false,
    };
    let mut target = target.clone();
    let mut pending = Vec::new();
    let mut visited = HashSet::new();
    while let Policy::Proxy(proxy) = &selection.policy {
        let dialer = proxy.dialer_proxy();
        if !proxy.wraps_dialer_stream() {
            break;
        }
        if !visited.insert(proxy.id().to_owned()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dialer-proxy cycle",
            ));
        }
        let endpoint = proxy.server().ok_or(io::ErrorKind::Unsupported)?.clone();
        let next = select_dialer(config, dialer, &endpoint, Network::Tcp)?;
        pending.push((std::mem::replace(&mut selection, next), target));
        target = endpoint;
    }

    if selection.policy.is_direct()
        && let Some(ip) = config.hosts.resolve(&target.host).1
    {
        target.host = ip.to_string();
    }
    let (stream, remote) =
        dial_policy_endpoint(&selection.policy, &target, config, resolver, true).await?;
    let mut stream = inner::track_tcp(config, selection, &target, remote, Box::new(stream));
    let mut pending = pending.into_iter().rev().peekable();
    while let Some((selection, target)) = pending.next() {
        let Policy::Proxy(proxy) = &selection.policy else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        stream = match proxy.as_ref() {
            Entry::Http(proxy) => proxy.connect_chained(stream, &target).await?,
            Entry::Socks5(proxy) => proxy.connect_chained(stream, &target).await?,
            Entry::Ssr(proxy) => proxy.connect_chained(stream, &target).await?,
            Entry::Shadowsocks(proxy) => Box::new(
                proxy
                    .connect_chained(stream, &target, config, resolver.map(Arc::as_ref))
                    .await?,
            ),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        if pending.peek().is_some() {
            stream = inner::track_tcp(config, selection, &target, remote, stream);
        }
    }
    Ok((chained_stream(stream), remote))
}

// A background reconnect belongs to the same chain as the initial dial.
pub(crate) fn inherit_dialer_path<F: Future>(future: F) -> impl Future<Output = F::Output> {
    DIALER_PATH.scope(
        DIALER_PATH.try_with(Clone::clone).unwrap_or_default(),
        future,
    )
}

// Capture the current path before moving an outbound dial to another task.
pub(crate) fn with_dialer_path<F: Future>(
    owner: &str,
    future: F,
) -> impl Future<Output = F::Output> + use<F> {
    let mut path = DIALER_PATH.try_with(Clone::clone).unwrap_or_default();
    path.push(owner.to_owned());
    DIALER_PATH.scope(path, future)
}

pub(crate) fn dial_via_proxy<'a>(
    owner: &'a str,
    name: &'a str,
    target: &'a Target,
    config: &'a Arc<Config>,
    resolver: Option<&'a Arc<Resolver>>,
) -> BoxFuture<'a, io::Result<(BoxedProxyStream, IpAddr)>> {
    Box::pin(async move {
        check_dialer_cycle(owner)?;
        with_dialer_path(owner, async {
            let selected = select_dialer(config, name, target, Network::Tcp)?;
            let mut target = target.clone();
            if selected.policy.is_direct()
                && let Some(ip) = config.hosts.resolve(&target.host).1
            {
                target.host = ip.to_string();
            }
            let dial = dial_policy_stream(&selected.policy, &target, config, resolver, true);
            let (stream, remote) = go_stage(dial).await?;
            let stream = inner::track_tcp(config, selected, &target, remote, Box::new(stream));
            Ok((stream, remote))
        })
        .await
    })
}

pub(crate) fn check_dialer_cycle(owner: &str) -> io::Result<()> {
    if DIALER_PATH
        .try_with(|path| path.iter().any(|id| id == owner))
        .unwrap_or_default()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dialer-proxy cycle",
        ));
    }
    Ok(())
}

pub(crate) fn select_dialer(
    config: &Config,
    name: &str,
    target: &Target,
    network: Network,
) -> io::Result<Selection> {
    if !config.outbounds.contains(name) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("dialer-proxy {name:?} not found"),
        ));
    }
    Ok(config.outbounds.resolve(
        name,
        SelectionContext {
            host: &target.host,
            destination: target.host.parse().ok(),
            network: Some(network),
            ..Default::default()
        },
    ))
}

// 各协议的拨号分别装箱，否则每次拨号（包括直连）都要按状态最大的协议分配内存。
async fn dial_policy_endpoint(
    policy: &Policy,
    target: &Target,
    config: &Arc<Config>,
    resolver: Option<&Arc<Resolver>>,
    proxy_server: bool,
) -> io::Result<(TcpTunnel, IpAddr)> {
    let shared_resolver = resolver;
    let resolver = resolver.map(Arc::as_ref);
    if policy.is_dns() {
        let (stream, relay) = tokio::io::duplex(65536);
        tokio::spawn(dns::relay_connection(relay, config.dns_runtime.clone()));
        let address = target.host.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        return Ok((chained_stream(Box::new(stream)), address));
    }
    if matches!(policy, Policy::Proxy(_)) && policy.is_reject() {
        return Ok((rejected(false), IpAddr::from([0, 0, 0, 0])));
    }
    // 前置组实际选到直连时，目标仍是代理服务器。提前解析会让远端代理收到 IP，
    // 而走普通直连 DNS 可能又要经过正在拨号的节点。
    if let Some(node) = policy.direct_node() {
        let (stream, address) =
            dial_tcp(target, config, resolver, proxy_server, Some(&node.dialing)).await?;
        return Ok((Either::Left(Either::Left(stream)), address));
    }
    let endpoint = match policy {
        Policy::Proxy(proxy) => {
            if matches!(proxy.as_ref(), Entry::Rematch(_)) {
                return Ok((rejected(false), IpAddr::from([0, 0, 0, 0])));
            }
            if let Entry::Shadowsocks(proxy) = proxy.as_ref()
                && let Some(client) = proxy.kcptun()
            {
                let (stream, remote) =
                    Box::pin(proxy.connect_kcptun(client, target, config, shared_resolver)).await?;
                return Ok((chained_stream(Box::new(stream)), remote));
            }
            if let Entry::Vless(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((
                    Either::Right(Either::Right(Either::Right(Either::Left(Either::Left(
                        Box::new(stream),
                    ))))),
                    remote,
                ));
            }
            if let Entry::Vmess(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((
                    Either::Right(Either::Right(Either::Right(Either::Left(Either::Right(
                        Either::Left(Box::new(stream)),
                    ))))),
                    remote,
                ));
            }
            if let Entry::Trojan(proxy) = proxy.as_ref() {
                if !proxy.dialer_proxy.is_empty() {
                    let (stream, remote) =
                        Box::pin(proxy.connect_chained(1, target, config, shared_resolver)).await?;
                    return Ok((chained_stream(stream), remote));
                }
                let (stream, remote) = Box::pin(proxy.connect(target, config, resolver)).await?;
                let stream = match stream {
                    Either::Left(stream) => Either::Left(stream),
                    Either::Right(stream) => Either::Right(Either::Right(Either::Right(
                        Either::Left(Either::Right(Either::Right(Either::Left(stream)))),
                    ))),
                };
                return Ok((stream, remote));
            }
            if let Entry::Snell(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((
                    Either::Right(Either::Right(Either::Right(Either::Left(Either::Right(
                        Either::Right(Either::Right(Box::new(stream))),
                    ))))),
                    remote,
                ));
            }
            if let Entry::WireGuard(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(Box::new(stream)), remote));
            }
            if let Entry::EasyTier(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(Box::new(stream)), remote));
            }
            if let Entry::ZeroTier(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Tailscale(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Naive(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::TrustTunnel(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Ssh(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Masque(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::OpenVpn(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::ShadowQuic(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::GostRelay(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Ssr(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Sudoku(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            if let Entry::Mieru(proxy) = proxy.as_ref() {
                let (stream, remote) =
                    Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                return Ok((chained_stream(stream), remote));
            }
            let multiplexed = match proxy.as_ref() {
                Entry::AnyTls(proxy) => {
                    let (stream, remote) =
                        Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                    Some((Either::Left(Box::new(stream)), remote))
                }
                Entry::Hysteria(proxy) => {
                    let (stream, remote) =
                        Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                    Some((Either::Right(Either::Left(Box::new(stream))), remote))
                }
                Entry::Hysteria2(proxy) => {
                    let (stream, remote) =
                        Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                    Some((
                        Either::Right(Either::Right(Either::Right(
                            Box::new(stream) as BoxedProxyStream
                        ))),
                        remote,
                    ))
                }
                Entry::Tuic(proxy) => {
                    let (stream, remote) =
                        Box::pin(proxy.connect(target, config, shared_resolver)).await?;
                    Some((Either::Right(Either::Left(Box::new(stream))), remote))
                }
                _ => None,
            };
            if let Some((stream, remote)) = multiplexed {
                return Ok((
                    Either::Right(Either::Right(Either::Right(Either::Right(stream)))),
                    remote,
                ));
            }
            proxy.server().ok_or(io::ErrorKind::Unsupported)?
        }
        Policy::Direct | Policy::Compatible => target,
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    };
    let (stream, remote) = if let Policy::Proxy(proxy) = policy {
        dial_endpoint_with(endpoint, config, resolver, proxy.dialing())
            .await
            .map_err(|error| match proxy.as_ref() {
                // 这些 mihomo 出站把连接服务器的失败包装为 `<服务器> connect error: …`。
                Entry::Http(_)
                | Entry::Socks5(_)
                | Entry::Shadowsocks(_)
                | Entry::Snell(_)
                | Entry::Trojan(_)
                | Entry::Vmess(_)
                | Entry::Vless(_) => connect_error(endpoint, error),
                _ => error,
            })?
    } else {
        let proxy_server = proxy_server && matches!(policy, Policy::Direct);
        dial_tcp(endpoint, config, resolver, proxy_server, None).await?
    };
    let stream = match policy {
        Policy::Proxy(proxy) => match proxy.as_ref() {
            Entry::Socks5(proxy) => Either::Left(proxy.connect(stream, target).await?),
            Entry::Http(proxy) => {
                Either::Right(Either::Left(Box::new(proxy.connect(stream, target).await?)))
            }
            Entry::Shadowsocks(proxy) => Either::Right(Either::Right(Either::Left(Box::new(
                proxy.connect(stream, target, config, resolver).await?,
            )))),
            Entry::Local(_)
            | Entry::AnyTls(_)
            | Entry::Hysteria(_)
            | Entry::Hysteria2(_)
            | Entry::Snell(_)
            | Entry::Ssh(_)
            | Entry::Mieru(_)
            | Entry::Masque(_)
            | Entry::OpenVpn(_)
            | Entry::ShadowQuic(_)
            | Entry::GostRelay(_)
            | Entry::Ssr(_)
            | Entry::Sudoku(_)
            | Entry::Trojan(_)
            | Entry::Naive(_)
            | Entry::TrustTunnel(_)
            | Entry::Tuic(_)
            | Entry::Vless(_)
            | Entry::Vmess(_)
            | Entry::WireGuard(_)
            | Entry::EasyTier(_)
            | Entry::ZeroTier(_)
            | Entry::Tailscale(_)
            | Entry::Mux(_)
            | Entry::Rematch(_) => unreachable!(),
        },
        _ => Either::Left(Either::Left(stream)),
    };
    Ok((stream, remote))
}

/// Go 的拨号错误文本，例如 `dial tcp 127.0.0.1:1: connect: connection refused`。
/// 已带说明的错误保持原样。
pub(crate) fn go_dial_error(address: SocketAddr, error: io::Error) -> io::Error {
    if error.get_ref().is_some() {
        return error;
    }
    let detail = match error.kind() {
        io::ErrorKind::ConnectionRefused => "connect: connection refused",
        io::ErrorKind::NetworkUnreachable => "connect: network is unreachable",
        io::ErrorKind::HostUnreachable => "connect: no route to host",
        io::ErrorKind::AddrNotAvailable => "connect: cannot assign requested address",
        io::ErrorKind::TimedOut => "i/o timeout",
        _ => return error,
    };
    io::Error::new(error.kind(), format!("dial tcp {address}: {detail}"))
}

/// 多个地址都连不上时，mihomo 报告最后一个地址的错误。
pub(crate) fn dial_error(addresses: &[SocketAddr], error: io::Error) -> io::Error {
    match addresses.last() {
        Some(&address) => go_dial_error(address, error),
        None => error,
    }
}

/// mihomo 拨号器解析目标失败时的 `dns resolve failed: %w`。
pub(crate) fn resolve_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("dns resolve failed: {error}"))
}

/// mihomo 出站的 `fmt.Errorf("%s connect error: %w", addr, err)`，`addr` 为配置的服务器和端口。
fn connect_error(endpoint: &Target, error: io::Error) -> io::Error {
    server_error(endpoint, "connect error", error)
}

pub(crate) fn server_error(endpoint: &Target, label: &str, error: io::Error) -> io::Error {
    let host = if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    };
    io::Error::new(
        error.kind(),
        format!("{host}:{} {label}: {error}", endpoint.port),
    )
}

/// 连接节点服务器，失败时像 mihomo 的出站一样包装为 `<服务器> connect error: …`。
pub(crate) async fn dial_server(
    endpoint: &Target,
    config: &Config,
    resolver: Option<&Resolver>,
    dialing: Option<&Dialing>,
) -> io::Result<(TcpStream, IpAddr)> {
    dial_endpoint_with(endpoint, config, resolver, dialing)
        .await
        .map_err(|error| connect_error(endpoint, error))
}

pub(crate) async fn dial_endpoint_with(
    endpoint: &Target,
    config: &Config,
    resolver: Option<&Resolver>,
    dialing: Option<&Dialing>,
) -> io::Result<(TcpStream, IpAddr)> {
    let (stream, address) = dial_tcp(endpoint, config, resolver, true, dialing).await?;
    crate::outbound::mux::brutal::connected(&stream);
    Ok((stream, address))
}

async fn dial_tcp(
    endpoint: &Target,
    config: &Config,
    resolver: Option<&Resolver>,
    proxy_server: bool,
    dialing: Option<&Dialing>,
) -> io::Result<(TcpStream, IpAddr)> {
    let lookup = async {
        if proxy_server {
            config
                .lookup_proxy(&endpoint.host, endpoint.port, resolver)
                .await
        } else {
            config
                .lookup_direct(&endpoint.host, endpoint.port, resolver)
                .await
        }
    };
    let mut addresses = within_dial(lookup, crate::dns::deadline_exceeded)
        .await
        .map_err(resolve_error)?;
    // 与固定版一致，代理节点也可连到本进程的监听地址（例如经另一个入站换规则）；
    // 直连环路由回环检测在下一跳拒绝，代理环路不做额外拦截。
    if let Some(dialing) = dialing {
        dialing.order_addresses(&mut addresses);
    }
    let options = dialing.map(Dialing::socket_options).unwrap_or_default();
    let connect = egress::connect_with(&addresses, options);
    let (stream, address) = within_dial(connect, || io::ErrorKind::TimedOut.into())
        .await
        .map_err(|error| dial_error(&addresses, error))?;
    stream.set_nodelay(true)?;
    let _ = DIAL.try_with(|dial| {
        let local = stream.local_addr().ok();
        dial.socket.set(local.map(|local| (local, address)));
    });
    Ok((stream, address.ip().to_canonical()))
}

/// Logs a destination in the fake-IP range that no name maps to.
pub(crate) fn log_unmapped(error: &io::Error) {
    crate::logging::log(crate::config::LogLevel::Debug, || {
        format!("[Metadata PreHandle] error: {error}")
    });
}

pub(crate) async fn route_target(
    mut target: Target,
    source: RouteSource<'_>,
    config: &Config,
    resolver: Option<&Resolver>,
    network: Network,
) -> io::Result<Option<Route>> {
    target.host = target.host.trim_end_matches('.').to_owned();
    let literal = target
        .host
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_canonical());
    let mapping = match literal.zip(resolver) {
        Some((address, resolver)) => resolver.recover_host(address).inspect_err(|error| {
            log_unmapped(error);
            if matches!(network, Network::Tcp) {
                crate::logging::log(crate::config::LogLevel::Debug, || {
                    format!(
                        "[Metadata PreHandle] failed to sniff a domain for connection {} --> {}, give up",
                        source.address,
                        SocketAddr::new(address, target.port)
                    )
                });
            }
        })?,
        None => None,
    };
    let (host, destination, dial_ip) = match &mapping {
        Some(MappedHost::Fake(name)) => {
            let (_, address) = config.hosts.resolve(name);
            (name.as_str(), address, address)
        }
        Some(MappedHost::Real(name)) => {
            let (alias, address) = config.hosts.resolve(name);
            let host = if address.is_some() { name } else { alias };
            (host, address.or(literal), address)
        }
        None if literal.is_some() => ("", literal, literal),
        None => {
            let (host, address) = config.hosts.resolve(&target.host);
            (host, address, address)
        }
    };
    let mut decision = if source.proxy.is_empty() {
        RuleTable::policy(
            config,
            host,
            target.port,
            source,
            destination,
            resolver,
            network,
        )
        .await
    } else {
        if !config.outbounds.contains(source.proxy) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxy {:?} not found", source.proxy),
            ));
        }
        let selection = config.outbounds.resolve(
            source.proxy,
            source.selection_context(host, destination, network),
        );
        if matches!(network, Network::Udp) && !selection.udp {
            return Ok(None);
        }
        Decision {
            selection,
            rule: None,
            destination,
            source_asn: String::new(),
            destination_asn: String::new(),
            process: source.inner_process(network),
            rematch_name: String::new(),
            special_rules: source.rule.to_owned(),
        }
    };
    if matches!(decision.selection.policy, Policy::Pass | Policy::PassRule) {
        return Ok(None);
    }
    if let Policy::Proxy(proxy) = &decision.selection.policy
        && let Entry::Rematch(rematch) = proxy.as_ref()
    {
        if network == Network::Udp {
            return Ok(None);
        }
        rematch.apply(&mut decision.rematch_name, &mut decision.special_rules);
    }
    let dns_mode = if matches!(network, Network::Tcp) && dial_ip.is_some() && !host.is_empty() {
        "hosts"
    } else {
        match &mapping {
            Some(MappedHost::Fake(_)) => "fake-ip",
            Some(MappedHost::Real(_)) => "redir-host",
            None => "normal",
        }
    };
    let host = host.to_owned();
    // A real address may be shared by unrelated names. Use the recovered name for
    // routing and metadata, but keep the literal in SSH's direct-tcpip request:
    // sshd matches PermitOpen against that exact destination. Explicit hosts still win.
    let preserve_ssh_ip = network == Network::Tcp
        && matches!(mapping, Some(MappedHost::Real(_)))
        && matches!(&decision.selection.policy, Policy::Proxy(node) if matches!(node.as_ref(), Entry::Ssh(_)));
    if let Some(address) = dial_ip {
        target.host = address.to_string();
    } else if !preserve_ssh_ip && !host.is_empty() {
        target.host.clone_from(&host);
    }
    Ok(Some(Route {
        target,
        selection: decision.selection,
        rule: decision.rule,
        host,
        destination: decision.destination,
        source_ip: Some(source.address.ip().to_canonical()),
        inbound_user: source.user.to_owned(),
        source_asn: decision.source_asn,
        destination_asn: decision.destination_asn,
        dns_mode,
        process: decision.process,
        rematch_name: decision.rematch_name,
        special_rules: decision.special_rules,
        source: (network == Network::Tcp).then(|| {
            crate::outbound::loopback::Connection::new(source.address, source.tcp_listener.copied())
        }),
        loopback: None,
    }))
}
