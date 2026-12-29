use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::pin,
    sync::{Mutex, OnceLock, RwLock},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use http_body_util::Empty;
use hyper::{
    Method, Request,
    body::Bytes,
    client::conn::http1,
    header::{HOST, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Deserializer, Serialize, de};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Notify,
    time::{self, Instant, MissedTickBehavior, error::Elapsed, timeout},
};
use tokio_util::either::Either;
use url::{Position, Url};

use crate::{
    config::LogLevel,
    ranges::U16Ranges,
    runtime::Snapshot,
    tunnel::{Network, Target, dial_policy, opening::Quiet},
};

use super::{Member, Policy, SelectionContext, connect_origin, group::invalid};

const HISTORY_LIMIT: usize = 10;

pub(super) fn check_timeout(milliseconds: u32) -> Duration {
    Duration::from_millis(if milliseconds == 0 {
        5000
    } else {
        u64::from(milliseconds)
    })
}

#[derive(Clone, Default)]
pub(crate) struct ExpectedStatus {
    input: String,
    ranges: U16Ranges,
}

impl ExpectedStatus {
    pub fn parse(input: &str) -> io::Result<Self> {
        let input = input.trim();
        Ok(Self {
            input: input.to_owned(),
            ranges: U16Ranges::parse(input)?,
        })
    }

    pub fn label(&self) -> String {
        self.ranges.to_string()
    }

    pub fn input(&self) -> &str {
        if self.input.is_empty() {
            "*"
        } else {
            &self.input
        }
    }

    fn matches(&self, status: u16) -> bool {
        self.ranges.is_empty() || self.ranges.contains(status)
    }
}

impl<'de> Deserialize<'de> for ExpectedStatus {
    fn deserialize<Source: Deserializer<'de>>(source: Source) -> Result<Self, Source::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Value {
            Range(String),
            Number(u64),
        }
        let value = Value::deserialize(source)?;
        match value {
            Value::Range(ranges) => Self::parse(&ranges).map_err(de::Error::custom),
            Value::Number(status) => Self::parse(&status.to_string()).map_err(de::Error::custom),
        }
    }
}

#[derive(Clone, Serialize)]
struct Delay {
    time: String,
    delay: u16,
}

#[derive(Default, Serialize)]
struct Health {
    alive: bool,
    history: VecDeque<Delay>,
}

#[derive(Default)]
pub(crate) struct HealthHistory(RwLock<History>);

#[derive(Default)]
struct History {
    overall: Health,
    by_url: HashMap<String, Health>,
}

impl HealthHistory {
    fn record(&self, url: &str, delay: u16, expected: bool) {
        self.0.write().unwrap().record(url, delay, expected);
    }

    /// 一次读取同一节点的总体状态、历史和按 URL 分类的结果。
    pub(crate) fn view(&self) -> (bool, serde_json::Value, serde_json::Value) {
        let history = self.0.read().unwrap();
        (
            history.overall.is_alive(),
            serde_json::json!(history.overall.history),
            serde_json::json!(history.by_url),
        )
    }

    pub fn status(&self, url: &str) -> (bool, u16) {
        let history = self.0.read().unwrap();
        history.by_url.get(url).map_or_else(
            || (history.overall.is_alive(), u16::MAX),
            |state| {
                let delay = state.history.back().filter(|record| record.delay != 0);
                (
                    state.is_alive(),
                    delay.map_or(u16::MAX, |record| record.delay),
                )
            },
        )
    }
}

#[derive(Default)]
pub(super) struct CheckSchedule {
    last_use: Mutex<Option<Instant>>,
    changed: Notify,
}

impl CheckSchedule {
    pub fn touch(&self) {
        *self.last_use.lock().unwrap() = Some(Instant::now());
    }

    pub fn changed(&self) {
        self.changed.notify_one();
    }

    pub async fn watch<Check, Run>(&self, interval: Duration, lazy: bool, mut check: Check)
    where
        Check: FnMut() -> Run,
        Run: Future<Output = ()>,
    {
        if interval.is_zero() {
            return;
        }
        let mut ticks = time::interval_at(Instant::now() + interval, interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        check().await;
        loop {
            tokio::select! {
                _ = self.changed.notified() => check().await,
                _ = ticks.tick() => {
                    if !lazy || self.last_use.lock().unwrap()
                        .is_some_and(|last_use| last_use.elapsed() < interval)
                    {
                        check().await;
                    } else {
                        crate::logging::print(
                            LogLevel::Debug,
                            "Skip once health check because we are lazy",
                        );
                    }
                }
            }
        }
    }
}

impl History {
    fn record(&mut self, url: &str, delay: u16, expected: bool) {
        let time = crate::go_time::rfc3339_nano(std::time::SystemTime::now());
        self.overall.push(Delay {
            time: time.clone(),
            delay,
        });
        self.by_url.entry(url.to_owned()).or_default().push(Delay {
            time,
            delay: if expected { delay } else { 0 },
        });
    }
}

impl Health {
    fn is_alive(&self) -> bool {
        self.history.is_empty() || self.alive
    }

    fn push(&mut self, delay: Delay) {
        self.alive = delay.delay != 0;
        if self.history.len() == HISTORY_LIMIT {
            self.history.pop_front();
        }
        self.history.push_back(delay);
    }
}

pub(crate) enum ProbeError {
    Failed,
    Timeout,
}

pub(crate) struct Probe<'a> {
    pub url: &'a str,
    pub expected: &'a ExpectedStatus,
    pub timeout: Duration,
    /// 定时健康检查的编号，按 mihomo 记录每个成员的检查前后调试日志；接口测速为空。
    pub check_id: Option<&'a str>,
}

/// mihomo `HealthCheck.check` 的一轮检查：前后各记一条带随机编号的调试日志。
pub(super) async fn logged_check<Run: Future<Output = ()>>(run: impl FnOnce(String) -> Run) {
    let id = uuid::Uuid::new_v4().to_string();
    crate::logging::log(LogLevel::Debug, || {
        format!("Start New Health Checking {{{id}}}")
    });
    run(id.clone()).await;
    crate::logging::log(LogLevel::Debug, || {
        format!("Finish A Health Checking {{{id}}}")
    });
}

/// 一个订阅的主地址和组附加地址共用十个检查名额。按需生成待测成员，
/// 不展开整个「地址 × 节点」列表，也不为后台检查收集延迟映射。
pub(super) async fn check_scheduled(
    snapshot: &Snapshot,
    members: &[Member<'_>],
    checks: &[(Probe<'_>, &[crate::regexp2::Regex])],
) {
    let mut ongoing = FuturesUnordered::new();
    'checks: for (probe, filters) in checks {
        for member in members {
            if !filters.is_empty() && !filters.iter().any(|filter| filter.is_match(member.name())) {
                continue;
            }
            if ongoing.len() == 10 && ongoing.next().await == Some(false) {
                break 'checks;
            }
            // push 时尚未启动请求。首次轮询时再确认配置，重载后只等在途探测结束。
            ongoing.push(async move {
                if !snapshot.is_current() {
                    return false;
                }
                let _ = probe.member(snapshot, member.clone()).await;
                true
            });
        }
    }
    while ongoing.next().await.is_some() {}
}

impl Probe<'_> {
    pub async fn member(&self, snapshot: &Snapshot, member: Member<'_>) -> Result<u16, ProbeError> {
        if let Some(id) = self.check_id {
            crate::logging::log(LogLevel::Debug, || {
                format!(
                    "Health Checking, proxy: {}, url: {}, id: {{{id}}}",
                    member.name(),
                    self.url
                )
            });
        }
        let start = Instant::now();
        let result = if self.timeout.is_zero() {
            Err(ProbeError::Timeout)
        } else {
            let first = OnceLock::new();
            let head = http_head(snapshot, &member, self.url, start, &first);
            settle(timeout(self.timeout, head).await, &first).map(|(status, delay)| {
                let delay = delay.as_millis().clamp(1, u16::MAX.into()) as u16;
                (delay, self.expected.matches(status))
            })
        };
        let (delay, expected) = result.as_ref().copied().unwrap_or_default();
        let outbounds = &snapshot.config.outbounds;
        let name = member.name();
        let status = match &member {
            Member::Named(name) => match outbounds.group(name) {
                Some(group) => {
                    group.health.record(self.url, delay, expected);
                    group.health.status(self.url)
                }
                None => {
                    let policy = outbounds.leaf(name).expect("validated outbound name");
                    let health = outbounds.policy_health(&policy);
                    health.record(self.url, delay, expected);
                    health.status(self.url)
                }
            },
            Member::Provider { entry, .. } => {
                entry.health().record(self.url, delay, expected);
                entry.health().status(self.url)
            }
        };
        if let Some(id) = self.check_id {
            crate::logging::log(LogLevel::Debug, || {
                format!(
                    "Health Checked, proxy: {name}, url: {}, alive: {}, delay: {} ms uid: {{{id}}}",
                    self.url, status.0, status.1
                )
            });
        }
        result.map(|(delay, _)| delay)
    }

    async fn named_member(
        &self,
        snapshot: &Snapshot,
        member: Member<'_>,
    ) -> (String, Result<u16, ProbeError>) {
        let name = member.name().to_owned();
        let delay = self.member(snapshot, member).await;
        (name, delay)
    }

    pub async fn members(
        &self,
        snapshot: &Snapshot,
        members: Vec<Member<'_>>,
        limit: usize,
    ) -> HashMap<String, u16> {
        let mut members = members.into_iter();
        let mut ongoing = FuturesUnordered::new();
        for member in members.by_ref().take(limit.max(1)) {
            ongoing.push(self.named_member(snapshot, member));
        }
        let mut delays = HashMap::new();
        while let Some((name, result)) = ongoing.next().await {
            if let Ok(delay) = result {
                delays.insert(name, delay);
            }
            if let Some(member) = members.next() {
                ongoing.push(self.named_member(snapshot, member));
            }
        }
        delays
    }
}

/// 一次应答的状态码和延迟。
type Measured = (u16, Duration);

/// 首次请求有应答就说明节点可用。`unified-delay` 的第二次请求出错或等到超时，改用首次的延迟。
/// 固定版此时把等待第二次请求的时间也算进延迟，结果接近测速时限（#3612）。
fn settle(
    result: Result<io::Result<Measured>, Elapsed>,
    first: &OnceLock<Measured>,
) -> Result<Measured, ProbeError> {
    match (result, first.get()) {
        (Ok(Ok(measured)), _) => Ok(measured),
        (_, Some(measured)) => Ok(*measured),
        (Ok(Err(_)), None) => Err(ProbeError::Failed),
        (Err(_), None) => Err(ProbeError::Timeout),
    }
}

/// Sends the probe HEAD request and measures it from `start`. With `unified-delay`,
/// a second request on the same connection is timed instead.
async fn http_head(
    snapshot: &Snapshot,
    member: &Member<'_>,
    url: &str,
    start: Instant,
    first: &OnceLock<Measured>,
) -> io::Result<Measured> {
    let url = Url::parse(url).map_err(invalid)?;
    let tls = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return Err(invalid("probe URL must use HTTP or HTTPS")),
    };
    let host = match url.host() {
        Some(url::Host::Ipv6(address)) => address.to_string(),
        Some(address) => address.to_string(),
        None => return Err(invalid("missing probe host")),
    };
    let (alias, address) = snapshot.config.hosts.resolve(&host);
    let policy = match member {
        Member::Named(name) => {
            snapshot
                .config
                .outbounds
                .resolve(
                    name,
                    SelectionContext {
                        host: &host,
                        destination: host.parse().ok(),
                        network: Some(Network::Tcp),
                        ..SelectionContext::default()
                    },
                )
                .policy
        }
        Member::Provider { entry, .. } => Policy::Proxy(std::sync::Arc::clone(entry)),
    };
    let target = Target {
        host: address.map_or_else(|| alias.to_owned(), |ip| ip.to_string()),
        port: url.port_or_known_default().unwrap(),
    };
    let request = || {
        Request::builder()
            .method(Method::HEAD)
            .uri(&url[Position::BeforePath..Position::AfterQuery])
            .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
            .header(USER_AGENT, "Go-http-client/1.1")
            .body(Empty::<Bytes>::new())
            .map_err(invalid)
    };
    let initial = request()?;
    let (stream, _) = dial_policy(
        &policy,
        &target,
        &snapshot.config,
        snapshot.resolver.as_ref(),
    )
    .await?;
    let stream = if tls {
        Either::Right(Box::new(connect_origin(stream, &host).await?))
    } else {
        Either::Left(Quiet::new(stream))
    };
    let repeat = snapshot.config.unified_delay.then_some(request);
    exchange(stream, initial, repeat, start, first).await
}

/// 在已建立的连接上发出首次请求，把结果记入 `first`。有 `repeat` 时再请求一次，改用第二次的延迟。
async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    initial: Request<Empty<Bytes>>,
    repeat: Option<impl Fn() -> io::Result<Request<Empty<Bytes>>>>,
    start: Instant,
    first: &OnceLock<Measured>,
) -> io::Result<Measured> {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let mut exchange = pin!(async move {
        let status = sender
            .send_request(initial)
            .await
            .map_err(io::Error::other)?
            .status()
            .as_u16();
        let measured = *first.get_or_init(|| (status, start.elapsed()));
        let Some(request) = repeat else {
            return Ok(measured);
        };
        let second = Instant::now();
        let repeated = async {
            sender.ready().await.map_err(io::Error::other)?;
            sender
                .send_request(request()?)
                .await
                .map_err(io::Error::other)
        };
        Ok(match repeated.await {
            Ok(response) => (response.status().as_u16(), second.elapsed()),
            Err(_) => measured,
        })
    });
    tokio::select! {
        biased;
        result = &mut exchange => result,
        _ = connection => exchange.await,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    const LIMIT: Duration = Duration::from_millis(500);

    /// 源站只应答前 `answers` 次请求，之后按 `close` 关闭连接或一直不回复。
    async fn probe(answers: usize, close: bool, unified: bool) -> Result<Measured, ProbeError> {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut server = BufReader::new(server);
            let mut line = String::new();
            for _ in 0..answers {
                loop {
                    line.clear();
                    if server.read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                time::sleep(Duration::from_millis(50)).await;
                let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
                server.write_all(reply).await.unwrap();
            }
            if !close {
                std::future::pending::<()>().await;
            }
        });
        let request = || {
            Request::head("/")
                .body(Empty::<Bytes>::new())
                .map_err(invalid)
        };
        let first = OnceLock::new();
        let run = exchange(
            client,
            request().unwrap(),
            unified.then_some(request),
            Instant::now(),
            &first,
        );
        settle(timeout(LIMIT, run).await, &first)
    }

    #[tokio::test]
    async fn an_unanswered_second_request_keeps_the_first_delay() {
        for close in [false, true] {
            let Ok((status, delay)) = probe(1, close, true).await else {
                panic!("the first reply was dropped");
            };
            assert_eq!(status, 204);
            assert!(delay >= Duration::from_millis(50) && delay < LIMIT);
        }
        assert!(probe(2, false, true).await.is_ok());
        assert!(probe(1, false, false).await.is_ok());
        assert!(matches!(
            probe(0, false, true).await,
            Err(ProbeError::Timeout)
        ));
        assert!(matches!(
            probe(0, true, true).await,
            Err(ProbeError::Failed)
        ));
    }
}
