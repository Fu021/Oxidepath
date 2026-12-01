use std::{
    collections::{HashMap, HashSet},
    io,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use fancy_regex::Regex;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use tokio::{
    fs,
    sync::{Mutex, RwLock as AsyncRwLock},
    time::{self, Instant},
};

use crate::rules::provider::{
    DOWNLOAD_LIMIT, FileVersion, Store,
    remote::{Download, RemoteProvider},
};
use crate::runtime::Snapshot;

use super::{
    Entry, ExpectedStatus, Member, Probe, RawOutbound,
    group::{GroupOptions, invalid},
    health::{CheckSchedule, check_timeout},
};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Vehicle {
    Inline,
    File,
    Http,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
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

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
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
    size_limit: i64,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    exclude_filter: String,
    #[serde(default)]
    exclude_type: String,
    #[serde(default)]
    health_check: HealthCheck,
}

#[derive(Default)]
pub(crate) struct Filters {
    include: Vec<Regex>,
    exclude: Vec<Regex>,
    excluded_types: Vec<String>,
}

impl Filters {
    pub fn new(include: &str, exclude: &str, excluded_types: &str) -> io::Result<Self> {
        fn compile(text: &str) -> io::Result<Vec<Regex>> {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            text.split('`')
                .map(|pattern| Regex::new(pattern).map_err(invalid))
                .collect()
        }
        Ok(Self {
            include: compile(include)?,
            exclude: compile(exclude)?,
            excluded_types: excluded_types
                .split('|')
                .map(str::to_ascii_lowercase)
                .collect(),
        })
    }

    fn matches(regex: &Regex, name: &str) -> bool {
        regex.is_match(name).unwrap_or(false)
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

struct State {
    entries: Vec<Arc<Entry>>,
    generation: u64,
    updated_at: Option<SystemTime>,
    observed: Option<FileVersion>,
    etag: Option<HeaderValue>,
    hash: Option<[u8; 32]>,
}

pub(crate) struct ProxyProvider {
    pub name: String,
    health_check: HealthCheck,
    health_interval: Duration,
    extra_checks: Vec<ExtraCheck>,
    health_schedule: CheckSchedule,
    last_check: Mutex<Option<(u64, Instant)>>,
    source: Source,
    directory: PathBuf,
    filters: Filters,
    state: RwLock<State>,
    refresh: Mutex<()>,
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
        let entries = if raw.payload.is_empty() {
            Vec::new()
        } else {
            Self::parse_values(&raw.payload, directory, &filters)?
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
                if !matches!(raw.proxy.as_str(), "" | "DIRECT") {
                    return Err(invalid("HTTP proxy providers support the DIRECT proxy"));
                }
                let path = if raw.path.as_os_str().is_empty() {
                    PathBuf::from("proxies").join(format!("{:x}", md5::compute(raw.url.as_bytes())))
                } else {
                    raw.path
                };
                let remote =
                    RemoteProvider::new(&raw.url, raw.header, raw.size_limit, etag_support)?;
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
        Ok(Self {
            name,
            health_check: raw.health_check,
            health_interval,
            extra_checks: Vec::new(),
            health_schedule: CheckSchedule::default(),
            last_check: Mutex::default(),
            source,
            directory: directory.to_owned(),
            filters,
            state: RwLock::new(State {
                entries,
                generation: 0,
                updated_at,
                observed: None,
                etag: None,
                hash: None,
            }),
            refresh: Mutex::new(()),
        })
    }

    fn parse_values(
        values: &[serde_json::Value],
        directory: &Path,
        filters: &Filters,
    ) -> io::Result<Vec<Arc<Entry>>> {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for value in filters.order(values) {
            let Some(name) = value.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(kind) = value.get("type").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !filters.allowed(name, kind) || !seen.insert(name.to_owned()) {
                continue;
            }
            let raw = serde_json::from_value::<RawOutbound>(value.clone()).map_err(invalid)?;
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
        let contents = str::from_utf8(contents).map_err(invalid)?;
        let file: ProxyFile = serde_saphyr::from_str(contents).map_err(invalid)?;
        Self::parse_values(&file.proxies, &self.directory, &self.filters)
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
            return Ok(());
        }
        if self.health_interval.is_zero() {
            self.health_interval = Duration::from_secs(u64::from(group.interval));
        }
        let filter = Filters::new(group.filter.trim(), "", "")?;
        let filters = (!filter.include.is_empty()).then_some(filter);
        if let Some(check) = self.extra_checks.iter_mut().find(|check| check.url == url) {
            check.filters.extend(filters);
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
        if !url.is_empty() {
            let probe = Probe {
                url,
                expected: &self.health_check.expected_status,
                timeout,
            };
            probe.members(snapshot, members.clone(), 10).await;
        }
        for check in &self.extra_checks {
            let probe = Probe {
                url: &check.url,
                expected: &check.expected,
                timeout,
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

    pub async fn initialize(&self) -> io::Result<()> {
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
                Ok(())
            }
            Err(error) => {
                if let Source::Http { cache, remote, .. } = &self.source {
                    return self.fetch(cache, remote).await;
                }
                let version = store.version().await.ok();
                self.state.write().unwrap().observed = version;
                Err(error)
            }
        }
    }

    pub async fn refresh(&self) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        match &self.source {
            Source::Inline => {
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                Ok(())
            }
            Source::File(store) => self.refresh_file(store).await,
            Source::Http { cache, remote, .. } => self.fetch(cache, remote).await,
        }
    }

    async fn refresh_file(&self, store: &Store) -> io::Result<()> {
        let (version, contents) = store.read_bytes().await?;
        let entries = self.parse_bytes(&contents)?;
        self.apply(entries, SystemTime::now(), Some(version), None, &contents);
        Ok(())
    }

    async fn fetch(&self, cache: &Store, remote: &RemoteProvider) -> io::Result<()> {
        let _permit = DOWNLOAD_LIMIT.acquire().await.map_err(io::Error::other)?;
        let mut etag = self.state.read().unwrap().etag.clone();
        if etag.is_some() && !fs::try_exists(&cache.path).await? {
            etag = None;
        }
        let (contents, etag) = match remote.download(etag).await? {
            Download::NotModified => {
                cache.touch().await?;
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                return Ok(());
            }
            Download::Changed { contents, etag } => (contents, etag),
        };
        let entries = self.parse_bytes(&contents)?;
        cache.write(&contents).await?;
        self.apply(entries, SystemTime::now(), None, etag, &contents);
        Ok(())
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

    pub async fn watch(&self, active: &AsyncRwLock<()>) {
        match &self.source {
            Source::Inline => {}
            Source::File(store) => loop {
                time::sleep(Duration::from_millis(250)).await;
                let _active = active.read().await;
                if let Ok(version) = store.version().await {
                    let _refresh = self.refresh.lock().await;
                    if self.state.read().unwrap().observed.as_ref() != Some(&version)
                        && self.refresh_file(store).await.is_err()
                    {
                        self.state.write().unwrap().observed = Some(version);
                    }
                }
            },
            Source::Http { interval, .. } if !interval.is_zero() => {
                let elapsed = self
                    .updated_at()
                    .and_then(|updated| updated.elapsed().ok())
                    .unwrap_or_default();
                let mut deadline = Instant::now() + interval.saturating_sub(elapsed);
                loop {
                    time::sleep_until(deadline).await;
                    let _active = active.read().await;
                    let _ = self.refresh().await;
                    deadline = Instant::now() + *interval;
                }
            }
            Source::Http { .. } => {}
        }
    }
}
