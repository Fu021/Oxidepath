mod override_expr;

use std::{
    collections::{HashMap, HashSet},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use reqwest::header::HeaderValue;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::{Map, Value};
use tokio::{
    sync::{Mutex, RwLock as AsyncRwLock},
    time::{self, Instant},
};

use crate::regexp2;
use crate::rules::provider::{
    DOWNLOAD_LIMIT, FileVersion, Store,
    remote::{self, Download, RemoteProvider},
};
use crate::runtime::Snapshot;

use super::{
    Entry, ExpectedStatus, Member, Probe, RawOutbound,
    group::{GroupOptions, invalid},
    health::{CheckSchedule, check_timeout},
    scalar::Scalar,
};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Vehicle {
    Inline,
    File,
    Http,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct HealthCheck {
    enable: bool,
    url: String,
    interval: u32,
    timeout: u32,
    lazy: Option<bool>,
    expected_status: ExpectedStatus,
}

struct ExtraCheck {
    url: String,
    expected: ExpectedStatus,
    filters: Vec<Filters>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Overrides {
    tfo: Option<OverrideFlag>,
    mptcp: Option<OverrideFlag>,
    udp: Option<OverrideFlag>,
    udp_over_tcp: Option<OverrideFlag>,
    skip_cert_verify: Option<OverrideFlag>,
    #[serde(deserialize_with = "override_text")]
    dialer_proxy: Option<String>,
    #[serde(deserialize_with = "override_text")]
    name_cert_verify: Option<String>,
    #[serde(deserialize_with = "override_text")]
    interface_name: Option<String>,
    routing_mark: Option<i64>,
    #[serde(deserialize_with = "override_text")]
    ip_version: Option<String>,
    #[serde(deserialize_with = "override_text")]
    up: Option<String>,
    #[serde(deserialize_with = "override_text")]
    down: Option<String>,
    #[serde(deserialize_with = "override_text")]
    additional_prefix: Option<String>,
    #[serde(deserialize_with = "override_text")]
    additional_suffix: Option<String>,
    proxy_name: Option<Vec<NameOverride>>,
    override_expr: Option<Vec<override_expr::OverrideExpr>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(untagged)]
enum OverrideFlag {
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
}

impl OverrideFlag {
    fn value(self) -> Value {
        Value::Bool(match self {
            Self::Bool(value) => value,
            Self::Integer(value) => value != 0,
            Self::Unsigned(value) => value != 0,
        })
    }
}

#[derive(Deserialize)]
struct NameOverride {
    #[serde(deserialize_with = "override_pattern")]
    pattern: regexp2::Regex,
    #[serde(default, deserialize_with = "override_text")]
    target: Option<String>,
}

fn override_pattern<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<regexp2::Regex, Input::Error> {
    regexp2::Regex::new(&String::deserialize(input)?, 0).map_err(Input::Error::custom)
}

fn override_text<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<Option<String>, Input::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(Scalar::text)
        .transpose()
        .map_err(Input::Error::custom)
}

impl Overrides {
    fn apply(&self, node: &mut Map<String, Value>, name: &str, kind: &str) -> io::Result<()> {
        if let Some(flag) = self.tfo {
            node.insert("tfo".into(), flag.value());
        }
        if let Some(flag) = self.mptcp {
            node.insert("mptcp".into(), flag.value());
        }
        if let Some(interface) = &self.interface_name {
            node.insert("interface-name".into(), interface.clone().into());
        }
        if let Some(mark) = self.routing_mark {
            node.insert("routing-mark".into(), mark.into());
        }
        if let Some(version) = &self.ip_version {
            node.insert("ip-version".into(), version.clone().into());
        }
        if let Some(dialer) = &self.dialer_proxy {
            if dialer.is_empty() {
                node.remove("dialer-proxy");
            } else {
                node.insert("dialer-proxy".into(), dialer.clone().into());
            }
        }
        if let Some(flag) = self.udp
            && kind != "http"
        {
            node.insert("udp".into(), flag.value());
        }
        if let Some(flag) = self.udp_over_tcp
            && kind == "ss"
        {
            node.insert("udp-over-tcp".into(), flag.value());
        }
        if !matches!(kind, "ss" | "snell") {
            if let Some(flag) = self.skip_cert_verify {
                node.insert("skip-cert-verify".into(), flag.value());
            }
            if let Some(name) = &self.name_cert_verify {
                node.insert("name-cert-verify".into(), name.clone().into());
            }
        }
        if kind == "hysteria2" {
            for (key, rate) in [("up", &self.up), ("down", &self.down)] {
                if let Some(rate) = rate {
                    node.insert(key.into(), rate.clone().into());
                }
            }
        }
        let rules = self.proxy_name.as_deref().unwrap_or_default();
        let prefix = self.additional_prefix.as_deref().unwrap_or_default();
        let suffix = self.additional_suffix.as_deref().unwrap_or_default();
        if !rules.is_empty() || !prefix.is_empty() || !suffix.is_empty() {
            let mut name = name.to_owned();
            for rule in rules {
                name = rule
                    .pattern
                    .replace_all(&name, rule.target.as_deref().unwrap_or_default())
                    .map_err(invalid)?;
            }
            node.insert("name".into(), format!("{prefix}{name}{suffix}").into());
        }
        for (index, expr) in self
            .override_expr
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            expr.apply(node).map_err(|error| {
                invalid(format!(
                    "override-expr[{index}] {:?}: {error}",
                    expr.source()
                ))
            })?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawProvider {
    #[serde(rename = "type")]
    vehicle: Vehicle,
    #[serde(default)]
    path: PathBuf,
    #[serde(default)]
    url: String,
    #[serde(default)]
    interval: u32,
    #[serde(default)]
    payload: Vec<serde_json::Value>,
    #[serde(default)]
    header: HashMap<String, Vec<String>>,
    #[serde(default)]
    proxy: String,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(default)]
    size_limit: i64,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    exclude_filter: String,
    #[serde(default)]
    exclude_type: String,
    #[serde(default)]
    health_check: HealthCheck,
    #[serde(rename = "override")]
    overrides: Option<Overrides>,
    #[serde(default)]
    age_secret_key: String,
}

#[derive(Default)]
pub(crate) struct Filters {
    include: Vec<regexp2::Regex>,
    exclude: Vec<regexp2::Regex>,
    excluded_types: Vec<String>,
}

impl Filters {
    pub fn new(include: &str, exclude: &str, excluded_types: &str) -> io::Result<Self> {
        fn compile(text: &str) -> io::Result<Vec<regexp2::Regex>> {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            text.split('`')
                .map(|pattern| regexp2::Regex::new(pattern, 0).map_err(invalid))
                .collect()
        }
        Ok(Self {
            include: compile(include)?,
            exclude: compile(exclude)?,
            // An empty `exclude-type` excludes nothing, while `a|` also excludes an empty type.
            excluded_types: if excluded_types.is_empty() {
                Vec::new()
            } else {
                excluded_types
                    .split('|')
                    .map(str::to_ascii_lowercase)
                    .collect()
            },
        })
    }

    fn matches(regex: &regexp2::Regex, name: &str) -> bool {
        regex.is_match(name)
    }

    pub fn allowed(&self, name: &str, kind: &str) -> bool {
        !self
            .excluded_types
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(kind))
            && !self.exclude.iter().any(|regex| Self::matches(regex, name))
    }

    pub fn includes(&self, name: &str) -> bool {
        self.include.is_empty() || self.include.iter().any(|regex| Self::matches(regex, name))
    }

    pub fn sort_members<T: Clone>(
        &self,
        members: &[T],
        name: impl Fn(&T) -> &str,
        keep_rest: bool,
    ) -> Vec<T> {
        if self.include.is_empty() {
            return members.to_vec();
        }
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();
        for regex in &self.include {
            for member in members {
                let member_name = name(member);
                if Self::matches(regex, member_name) && seen.insert(member_name.to_owned()) {
                    ordered.push(member.clone());
                }
            }
        }
        if keep_rest {
            for member in members {
                if seen.insert(name(member).to_owned()) {
                    ordered.push(member.clone());
                }
            }
        }
        ordered
    }

    pub fn reorder_across_providers(&self) -> bool {
        self.include.len() > 1
    }

    fn order<'a>(&self, values: &'a [serde_json::Value]) -> Vec<&'a serde_json::Value> {
        if self.include.is_empty() {
            return values.iter().collect();
        }
        self.include
            .iter()
            .flat_map(|regex| {
                values.iter().filter(move |value| {
                    value
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|name| Self::matches(regex, name))
                })
            })
            .collect()
    }
}

enum Source {
    Inline,
    File(Store),
    Http {
        cache: Store,
        remote: Box<RemoteProvider>,
        interval: Duration,
    },
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct SubscriptionInfo {
    upload: i64,
    download: i64,
    total: i64,
    expire: i64,
}

/// Converts a stored `subscription-userinfo` value to the cached JSON form.
pub(crate) fn subscription_info_json(value: &[u8]) -> Option<Vec<u8>> {
    let info = SubscriptionInfo::parse(&HeaderValue::from_bytes(value).ok()?)?;
    serde_json::to_vec(&info).ok()
}

impl SubscriptionInfo {
    fn parse(value: &HeaderValue) -> Option<Self> {
        if value.is_empty() {
            return None;
        }
        let value = String::from_utf8_lossy(value.as_bytes())
            .to_ascii_lowercase()
            .replace(' ', "");
        let mut info = Self::default();
        for (name, value) in value.split(';').filter_map(|field| field.split_once('=')) {
            let parsed = if let Ok(value) = value.parse::<i64>() {
                value
            } else if let Ok(value) = value.parse::<f64>()
                && value.is_finite()
            {
                value as i64
            } else {
                // mihomo checks every value before its name and, since v1.19.35, logs it with `%s`.
                crate::logging::print(
                    crate::config::LogLevel::Warning,
                    &format!(
                        "[Provider] get subscription-userinfo: failed to parse value '{value}'"
                    ),
                );
                continue;
            };
            match name {
                "upload" => info.upload = parsed,
                "download" => info.download = parsed,
                "total" => info.total = parsed,
                "expire" => info.expire = parsed,
                _ => {}
            }
        }
        Some(info)
    }
}

struct State {
    entries: Vec<Arc<Entry>>,
    generation: u64,
    updated_at: Option<SystemTime>,
    observed: Option<FileVersion>,
    etag: Option<HeaderValue>,
    hash: Option<[u8; 32]>,
    subscription_info: Option<SubscriptionInfo>,
}

pub(crate) struct ProxyProvider {
    pub name: String,
    health_check: HealthCheck,
    health_interval: Duration,
    extra_checks: Vec<ExtraCheck>,
    health_schedule: CheckSchedule,
    last_check: Mutex<Option<(u64, Instant)>>,
    source: Source,
    subscription_cache: Option<Store>,
    directory: PathBuf,
    filters: Filters,
    overrides: Overrides,
    age_secret_key: String,
    state: RwLock<State>,
    refresh: Mutex<()>,
    /// 远程下载连续失败的次数，成功后归零。
    failures: AtomicU32,
}

impl ProxyProvider {
    pub fn parse(
        name: String,
        raw: RawProvider,
        directory: &Path,
        etag_support: bool,
    ) -> io::Result<Self> {
        if name == "default" || name.is_empty() {
            return Err(invalid("invalid proxy provider name"));
        }
        let filters = Filters::new(&raw.filter, &raw.exclude_filter, &raw.exclude_type)?;
        if !raw.age_secret_key.is_empty() {
            crate::age::verify_secret_key(&raw.age_secret_key)
                .map_err(|error| invalid(format!("invalid age-secret-key: {error}")))?;
        }
        let mut overrides = raw.overrides.unwrap_or_default();
        if overrides.dialer_proxy.is_none() && !raw.dialer_proxy.is_empty() {
            overrides.dialer_proxy = Some(raw.dialer_proxy);
        }
        let entries = if raw.payload.is_empty() {
            Vec::new()
        } else {
            Self::parse_values(&raw.payload, directory, &filters, &overrides)?
        };
        let (source, updated_at) = match raw.vehicle {
            Vehicle::Inline => {
                if entries.is_empty() {
                    return Err(invalid("inline provider needs at least one proxy"));
                }
                (Source::Inline, Some(SystemTime::now()))
            }
            Vehicle::File => (
                Source::File(Store::for_proxies(directory, &raw.path)?),
                None,
            ),
            Vehicle::Http => {
                let path = if raw.path.as_os_str().is_empty() {
                    PathBuf::from("proxies").join(format!("{:x}", md5::compute(raw.url.as_bytes())))
                } else {
                    raw.path
                };
                let remote = RemoteProvider::new(
                    &raw.url,
                    raw.proxy,
                    raw.header,
                    raw.size_limit,
                    etag_support,
                )?;
                (
                    Source::Http {
                        cache: Store::for_proxies(directory, &path)?,
                        remote: Box::new(remote),
                        interval: Duration::from_secs(u64::from(raw.interval)),
                    },
                    None,
                )
            }
        };
        let health_interval = match (raw.health_check.enable, raw.health_check.url.is_empty()) {
            (true, false) => Duration::from_secs(u64::from(match raw.health_check.interval {
                0 => 300,
                interval => interval,
            })),
            _ => Duration::ZERO,
        };
        let subscription_cache = if matches!(source, Source::Inline) {
            None
        } else {
            let path = PathBuf::from("oxidepath-subscriptions")
                .join(format!("{:x}.json", md5::compute(name.as_bytes())));
            Some(Store::for_proxies(directory, &path)?)
        };
        Ok(Self {
            name,
            health_check: raw.health_check,
            health_interval,
            extra_checks: Vec::new(),
            health_schedule: CheckSchedule::default(),
            last_check: Mutex::default(),
            source,
            subscription_cache,
            directory: directory.to_owned(),
            filters,
            overrides,
            age_secret_key: raw.age_secret_key,
            state: RwLock::new(State {
                entries,
                generation: 0,
                updated_at,
                observed: None,
                etag: None,
                hash: None,
                subscription_info: None,
            }),
            refresh: Mutex::new(()),
            failures: AtomicU32::new(0),
        })
    }

    fn parse_values(
        values: &[serde_json::Value],
        directory: &Path,
        filters: &Filters,
        overrides: &Overrides,
    ) -> io::Result<Vec<Arc<Entry>>> {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for value in filters.order(values) {
            let Some(node) = value.as_object() else {
                continue;
            };
            // The reference only checks the type here with `exclude-type` set; otherwise a
            // missing or non-string type fails the whole provider in the proxy parser below.
            let kind = node.get("type").and_then(Value::as_str);
            if kind.is_none() && !filters.excluded_types.is_empty() {
                continue;
            }
            let kind = kind.unwrap_or_default();
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !filters.allowed(name, kind) || !seen.insert(name.to_owned()) {
                continue;
            }
            let mut node = node.clone();
            overrides.apply(&mut node, name, kind)?;
            let mut node = Value::Object(node);
            crate::config::structure::proxy(&mut node).map_err(invalid)?;
            let raw = serde_json::from_value::<RawOutbound>(node).map_err(invalid)?;
            entries.push(Arc::new(Entry::parse(raw, directory)?));
        }
        if entries.is_empty() {
            return Err(invalid("provider contains no matching proxies"));
        }
        Ok(entries)
    }

    fn parse_bytes(&self, contents: &[u8]) -> io::Result<Vec<Arc<Entry>>> {
        #[derive(Deserialize)]
        struct ProxyFile {
            proxies: Vec<serde_json::Value>,
        }
        let contents = crate::age::decrypt(contents, &[&self.age_secret_key])
            .map_err(|error| invalid(format!("decrypt config error: {error}")))?;
        let contents = str::from_utf8(&contents).map_err(invalid)?;
        // The reference decodes `proxies` as a list of mappings: any other element fails the
        // YAML decoding, and the contents are then read as share links.
        let values = match crate::config::yaml::from_str::<ProxyFile>(contents) {
            Ok(file)
                if file
                    .proxies
                    .iter()
                    .all(|value| value.is_object() || value.is_null()) =>
            {
                file.proxies
            }
            // mihomo 把 YAML 错误与分享链接的转换错误用逗号连起来。
            parsed => super::subscription::parse(contents).map_err(|error| match parsed {
                Err(yaml) => invalid(format!("{yaml}, {error}")),
                Ok(_) => error,
            })?,
        };
        Self::parse_values(&values, &self.directory, &self.filters, &self.overrides)
    }

    pub fn entries(&self) -> Vec<Arc<Entry>> {
        self.state.read().unwrap().entries.clone()
    }

    pub fn members(&self) -> Vec<Member<'_>> {
        self.entries()
            .into_iter()
            .map(|entry| Member::Provider {
                entry,
                provider: &self.name,
            })
            .collect()
    }

    pub fn test_url(&self) -> &str {
        &self.health_check.url
    }

    pub fn expected_status(&self) -> String {
        if self.test_url().is_empty() {
            "*".into()
        } else {
            self.health_check.expected_status.label()
        }
    }

    pub fn register_health_check(&mut self, group: &GroupOptions) -> io::Result<()> {
        let url = group.url.trim();
        if url.is_empty() || url == self.test_url() {
            crate::logging::log(crate::config::LogLevel::Debug, || {
                format!("ignore invalid health check url: {url}")
            });
            return Ok(());
        }
        if self.health_interval.is_zero() {
            self.health_interval = Duration::from_secs(u64::from(group.interval));
        }
        let filter = Filters::new(group.filter.trim(), "", "")?;
        let filters = (!filter.include.is_empty()).then_some(filter);
        if let Some(check) = self.extra_checks.iter_mut().find(|check| check.url == url) {
            check.filters.extend(filters);
            crate::logging::log(crate::config::LogLevel::Debug, || {
                format!("health check url: {url} exists")
            });
        } else {
            self.extra_checks.push(ExtraCheck {
                url: url.to_owned(),
                expected: group.expected_status.clone(),
                filters: filters.into_iter().collect(),
            });
        }
        Ok(())
    }

    pub fn touch(&self) {
        if self.health_check.lazy.unwrap_or(true) && !self.health_interval.is_zero() {
            self.health_schedule.touch();
        }
    }

    pub async fn watch_health(&self, snapshot: &Snapshot) {
        self.health_schedule
            .watch(
                self.health_interval,
                self.health_check.lazy.unwrap_or(true),
                || self.check_health(snapshot),
            )
            .await;
    }

    pub async fn check_health(&self, snapshot: &Snapshot) {
        let mut last_check = self.last_check.lock().await;
        let (generation, members) = {
            let state = self.state.read().unwrap();
            if last_check.is_some_and(|(generation, checked)| {
                generation == state.generation && checked.elapsed() < Duration::from_secs(1)
            }) {
                return;
            }
            let members = state
                .entries
                .iter()
                .map(|entry| Member::Provider {
                    entry: Arc::clone(entry),
                    provider: &self.name,
                })
                .collect::<Vec<_>>();
            (state.generation, members)
        };
        if members.is_empty() {
            return;
        }
        let timeout = check_timeout(self.health_check.timeout);
        let url = self.test_url().trim();
        super::health::logged_check(|id| async move {
            if !url.is_empty() {
                let probe = Probe {
                    url,
                    expected: &self.health_check.expected_status,
                    timeout,
                    check_id: Some(&id),
                };
                probe.members(snapshot, members.clone(), 10).await;
            } else {
                crate::logging::log(crate::config::LogLevel::Debug, || {
                    format!("Health Check has been skipped due to testUrl is empty, {{{id}}}")
                });
            }
            for check in &self.extra_checks {
                let probe = Probe {
                    url: &check.url,
                    expected: &check.expected,
                    timeout,
                    check_id: Some(&id),
                };
                let members = members
                    .iter()
                    .filter(|member| {
                        check.filters.is_empty()
                            || check
                                .filters
                                .iter()
                                .any(|filter| filter.includes(member.name()))
                    })
                    .cloned()
                    .collect();
                probe.members(snapshot, members, 10).await;
            }
        })
        .await;
        *last_check = Some((generation, Instant::now()));
    }

    pub fn kind(&self) -> &'static str {
        match self.source {
            Source::Inline => "Inline",
            Source::File(_) => "File",
            Source::Http { .. } => "HTTP",
        }
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        self.state.read().unwrap().updated_at
    }

    pub fn subscription_info(&self) -> Option<SubscriptionInfo> {
        self.state.read().unwrap().subscription_info
    }

    pub async fn initialize(&self, snapshot: &Snapshot) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        let store = match &self.source {
            Source::Inline => return Ok(()),
            Source::File(store) | Source::Http { cache: store, .. } => store,
        };
        match store.read_bytes().await.and_then(|(version, contents)| {
            let entries = self.parse_bytes(&contents)?;
            Ok((version, contents, entries))
        }) {
            Ok((version, contents, entries)) => {
                let modified = version.modified;
                self.apply(entries, modified, Some(version), None, &contents);
            }
            Err(error) => {
                if let Source::Http { cache, remote, .. } = &self.source {
                    self.fetch(cache, remote, snapshot).await?;
                } else {
                    let version = store.version().await.ok();
                    self.state.write().unwrap().observed = version;
                    return Err(error);
                }
            }
        }
        if self.subscription_info().is_none()
            && let Some(cache) = &self.subscription_cache
            && let Ok((_, data)) = cache.read_bytes().await
            && let Ok(info) = serde_json::from_slice(&data)
        {
            self.state.write().unwrap().subscription_info = Some(info);
        }
        Ok(())
    }

    pub async fn refresh(&self, snapshot: &Snapshot) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        match &self.source {
            Source::Inline => {
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                Ok(())
            }
            Source::File(store) => self.refresh_file(store).await.map(drop),
            Source::Http { cache, remote, .. } => {
                self.fetch(cache, remote, snapshot).await.map(drop)
            }
        }
    }

    /// 返回内容是否变化。
    async fn refresh_file(&self, store: &Store) -> io::Result<bool> {
        let (version, contents) = store.read_bytes().await?;
        let entries = self.parse_bytes(&contents)?;
        let changed = self.changes(&contents);
        self.apply(entries, SystemTime::now(), Some(version), None, &contents);
        Ok(changed)
    }

    fn changes(&self, contents: &[u8]) -> bool {
        self.state.read().unwrap().hash != Some(crate::rules::provider::content_hash(contents))
    }

    async fn fetch(
        &self,
        cache: &Store,
        remote: &RemoteProvider,
        snapshot: &Snapshot,
    ) -> io::Result<bool> {
        let result = self.download(cache, remote, snapshot).await;
        if result.is_ok() {
            self.failures.store(0, Ordering::Release);
        } else {
            self.failures.fetch_add(1, Ordering::AcqRel);
        }
        result
    }

    async fn download(
        &self,
        cache: &Store,
        remote: &RemoteProvider,
        snapshot: &Snapshot,
    ) -> io::Result<bool> {
        let _permit = DOWNLOAD_LIMIT.acquire().await.map_err(io::Error::other)?;
        let etag = if remote.etag_support() {
            let (mem_etag, hash) = {
                let state = self.state.read().unwrap();
                (state.etag.clone(), state.hash)
            };
            mem_etag.or_else(|| {
                hash.and_then(|hash| {
                    crate::rules::provider::lookup_etag(&self.directory, remote.url(), &hash)
                })
            })
        } else {
            None
        };
        let downloaded = remote
            .download(snapshot, etag, async |headers| {
                if let Some(info) = headers
                    .get("subscription-userinfo")
                    .and_then(SubscriptionInfo::parse)
                {
                    self.state.write().unwrap().subscription_info = Some(info);
                    if let Some(cache) = &self.subscription_cache
                        && let Ok(bytes) = serde_json::to_vec(&info)
                    {
                        let _ = cache.write(&bytes).await;
                    }
                }
            })
            .await?;
        let (contents, etag) = match downloaded {
            Download::NotModified => {
                let _ = cache.touch().await;
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                return Ok(false);
            }
            Download::Changed { contents, etag } => (contents, etag),
        };
        let entries = self.parse_bytes(&contents)?;
        let hash = crate::rules::provider::content_hash(&contents);
        let changed = self.changes(&contents);
        cache.write(&contents).await?;
        if remote.etag_support() {
            crate::rules::provider::store_etag(&self.directory, remote.url(), &hash, etag.as_ref());
        }
        self.apply(entries, SystemTime::now(), None, etag, &contents);
        Ok(changed)
    }

    fn apply(
        &self,
        entries: Vec<Arc<Entry>>,
        updated_at: SystemTime,
        observed: Option<FileVersion>,
        etag: Option<HeaderValue>,
        contents: &[u8],
    ) {
        use aws_lc_rs::digest::{SHA256, digest};
        let hash: [u8; 32] = digest(&SHA256, contents).as_ref().try_into().unwrap();
        let mut state = self.state.write().unwrap();
        if state.hash != Some(hash) {
            state.entries = entries;
            state.generation = state.generation.wrapping_add(1);
            state.hash = Some(hash);
            self.health_schedule.changed();
        }
        state.updated_at = Some(updated_at);
        state.observed = observed;
        state.etag = etag;
    }

    pub async fn watch(&self, snapshot: &Snapshot, active: &AsyncRwLock<()>) {
        match &self.source {
            Source::Inline => {}
            Source::File(store) => loop {
                time::sleep(Duration::from_millis(250)).await;
                let _active = active.read().await;
                if let Ok(version) = store.version().await {
                    let _refresh = self.refresh.lock().await;
                    if self.state.read().unwrap().observed.as_ref() != Some(&version) {
                        let result = self.refresh_file(store).await;
                        crate::rules::provider::log_update(&self.name, &result);
                        if result.is_err() {
                            self.state.write().unwrap().observed = Some(version);
                        }
                    }
                }
            },
            Source::Http {
                cache,
                remote,
                interval,
            } if !interval.is_zero() => {
                // 与规则集共用 mihomo 资源获取器的计时：内容早于一个间隔时先强制刷新，
                // 首个定时器随后立即到期；失败后按退避间隔重试。
                let interval = *interval;
                let updated_at = self.updated_at();
                let mut wait = remote::first_wait(interval, updated_at);
                let stale = updated_at.is_some_and(|updated| {
                    updated.elapsed().is_ok_and(|elapsed| elapsed > interval)
                });
                if stale {
                    crate::rules::provider::log_stale(&self.name);
                    let _active = active.read().await;
                    let _refresh = self.refresh.lock().await;
                    let result = self.fetch(cache, remote, snapshot).await;
                    crate::rules::provider::log_update(&self.name, &result);
                }
                loop {
                    let failures = self.failures.load(Ordering::Acquire);
                    if let Some(backoff) = remote::backoff(interval, failures) {
                        wait = wait.min(backoff);
                    }
                    let updated_at = self.updated_at();
                    time::sleep(wait).await;
                    let _active = active.read().await;
                    let _refresh = self.refresh.lock().await;
                    let current = self.updated_at();
                    if current != updated_at {
                        // 期间已手动刷新，按新的更新时间重新计时。
                        wait = remote::first_wait(interval, current);
                        continue;
                    }
                    let result = self.fetch(cache, remote, snapshot).await;
                    crate::rules::provider::log_update(&self.name, &result);
                    wait = interval;
                }
            }
            Source::Http { .. } => {}
        }
    }
}
