use std::{
    collections::{HashMap, VecDeque},
    io,
    ops::RangeInclusive,
    pin::pin,
    sync::{Mutex, RwLock},
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use http_body_util::Empty;
use hyper::{
    Method, Request,
    body::Bytes,
    client::conn::http1,
    header::{CONNECTION, HOST},
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Deserializer, Serialize, de};
use tokio::{
    sync::Notify,
    time::{self, Instant, MissedTickBehavior, timeout},
};
use tokio_util::either::Either;
use url::{Position, Url};

use crate::{
    runtime::Snapshot,
    tunnel::{Target, dial_policy},
};

use super::{Group, Member, Policy, connect_origin, group::invalid};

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
    ranges: Vec<RangeInclusive<u16>>,
}

impl ExpectedStatus {
    pub fn parse(input: &str) -> io::Result<Self> {
        let input = input.trim();
        if input.is_empty() || input == "*" {
            return Ok(Self::default());
        }
        let mut ranges = Vec::new();
        for (index, segment) in input.split(['/', ',']).enumerate() {
            if index >= 28 {
                return Err(invalid("too many expected status ranges"));
            }
            if segment.is_empty() {
                continue;
            }
            let parse = |bound: &str| -> io::Result<u16> {
                bound
                    .trim_matches(['[', ']', ' '])
                    .parse::<u64>()
                    .map(|number| number as u16)
                    .map_err(invalid)
            };
            let segment = segment.trim();
            let (start, end) = if segment.is_empty() {
                (0, 0)
            } else if let Some((start, end)) = segment.split_once('-') {
                (parse(start)?, parse(end)?)
            } else {
                let status = parse(segment)?;
                (status, status)
            };
            ranges.push(start.min(end)..=start.max(end));
        }
        Ok(Self {
            input: input.to_owned(),
            ranges,
        })
    }

    pub fn label(&self) -> String {
        if self.ranges.is_empty() {
            return "*".into();
        }
        self.ranges
            .iter()
            .map(|range| {
                if range.start() == range.end() {
                    range.start().to_string()
                } else {
                    format!("{}-{}", range.start(), range.end())
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    pub fn input(&self) -> &str {
        if self.input.is_empty() {
            "*"
        } else {
            &self.input
        }
    }

    fn matches(&self, status: u16) -> bool {
        self.ranges.is_empty() || self.ranges.iter().any(|range| range.contains(&status))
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
    pub fn view(&self, proxy: &mut serde_json::Value) {
        let history = self.0.read().unwrap();
        proxy["alive"] = history.overall.is_alive().into();
        proxy["history"] = serde_json::json!(history.overall.history);
        proxy["extra"] = serde_json::json!(history.by_url);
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
                    }
                }
            }
        }
    }
}

impl History {
    fn record(&mut self, url: &str, delay: u16, expected: bool) {
        let time = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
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
}

impl Probe<'_> {
    async fn run(
        &self,
        snapshot: &Snapshot,
        policy: &Policy,
        group: Option<&Group>,
    ) -> Result<u16, ProbeError> {
        let start = Instant::now();
        let result = if self.timeout.is_zero() {
            Err(ProbeError::Timeout)
        } else {
            match timeout(self.timeout, http_head(snapshot, policy, self.url)).await {
                Ok(Ok(status)) => {
                    let elapsed = start.elapsed().as_millis().clamp(1, u16::MAX.into()) as u16;
                    Ok((elapsed, self.expected.matches(status)))
                }
                Ok(Err(_)) => Err(ProbeError::Failed),
                Err(_) => Err(ProbeError::Timeout),
            }
        };
        let (delay, expected) = result.as_ref().copied().unwrap_or_default();
        let history = match group {
            Some(group) => &group.health,
            None => snapshot.config.outbounds.policy_health(policy),
        };
        history.0.write().unwrap().record(self.url, delay, expected);
        result.map(|(delay, _)| delay)
    }

    pub async fn member(&self, snapshot: &Snapshot, member: Member<'_>) -> Result<u16, ProbeError> {
        let outbounds = &snapshot.config.outbounds;
        let (policy, group) = match member {
            Member::Named(name) => (outbounds.resolve(name).policy, outbounds.group(name)),
            Member::Provider { entry, .. } => (Policy::Proxy(entry), None),
        };
        self.run(snapshot, &policy, group).await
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

async fn http_head(snapshot: &Snapshot, policy: &Policy, url: &str) -> io::Result<u16> {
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
    let target = Target {
        host: address.map_or_else(|| alias.to_owned(), |ip| ip.to_string()),
        port: url.port_or_known_default().unwrap(),
    };
    let request = Request::builder()
        .method(Method::HEAD)
        .uri(&url[Position::BeforePath..Position::AfterQuery])
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(invalid)?;
    let (stream, _) = dial_policy(
        policy,
        &target,
        &snapshot.config,
        snapshot.resolver.as_deref(),
    )
    .await?;
    let stream = if tls {
        Either::Right(Box::new(connect_origin(stream, &host).await?))
    } else {
        Either::Left(stream)
    };
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let mut request = pin!(sender.send_request(request));
    let response = tokio::select! {
        biased;
        result = &mut request => result,
        result = connection => {
            result.map_err(io::Error::other)?;
            request.await
        }
    };
    Ok(response.map_err(io::Error::other)?.status().as_u16())
}
