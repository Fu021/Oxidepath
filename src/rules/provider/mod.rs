use std::{
    collections::HashMap,
    io,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, LazyLock, RwLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use ipnet::IpNet;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, RwLock as AsyncRwLock, Semaphore},
    time,
};

pub(crate) static DOWNLOAD_LIMIT: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(16));

mod bundle;
mod classical;
mod mrs;
pub(crate) mod remote;

use crate::{
    config::LogLevel,
    dns::domain_set::DomainSet,
    logging,
    rules::{Match, geodata::Geodata},
    runtime::Snapshot,
};
pub(super) use classical::{Classical, Entry as ClassicalEntry};
pub(super) use mrs::IpRanges;
use mrs::MrsDomains;

pub(crate) mod convert;
use remote::{Download, RemoteProvider};
pub(crate) use remote::{content_hash, log_stale, log_update, lookup_etag, store_etag};

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Behavior {
    Domain,
    Ipcidr,
    Classical,
}

impl Behavior {
    fn name(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::Ipcidr => "IPCIDR",
            Self::Classical => "Classical",
        }
    }

    fn mrs_byte(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::Ipcidr => 1,
            Self::Classical => 2,
        }
    }
}

/// Compiles rule entries one at a time, so that a list is never held as separate strings.
struct Compiler<'a> {
    rules: Rules,
    networks: Vec<IpNet>,
    count: usize,
    geodata: &'a Geodata,
}

impl<'a> Compiler<'a> {
    fn new(behavior: Behavior, geodata: &'a Geodata) -> Self {
        Self {
            rules: match behavior {
                Behavior::Domain => Rules::Domain(DomainSet::default()),
                Behavior::Ipcidr => Rules::Ipcidr(IpRanges::from_networks(Vec::new())),
                Behavior::Classical => Rules::Classical(Classical::default()),
            },
            networks: Vec::new(),
            count: 0,
            geodata,
        }
    }

    fn add(&mut self, entry: &str) {
        match &mut self.rules {
            Rules::Domain(domains) => {
                if !entry.contains('/') && domains.insert(entry) {
                    self.count += 1;
                }
            }
            Rules::Ipcidr(_) => {
                if let Ok(network) = entry.parse() {
                    self.networks.push(network);
                    self.count += 1;
                }
            }
            // mihomo 跳过空条目。
            Rules::Classical(_) if entry.is_empty() => {}
            Rules::Classical(rules) => match Match::parse_provider(entry, self.geodata) {
                Ok(rule) => {
                    rules.push(rule);
                    self.count += 1;
                }
                Err(error) => logging::print(
                    LogLevel::Warning,
                    &format!("parse classical rule [{entry}] error: {error}"),
                ),
            },
            Rules::MrsDomain(_) => unreachable!("MRS files are decoded separately"),
        }
    }

    fn finish(self) -> (Rules, usize) {
        let rules = match self.rules {
            Rules::Domain(domains) => Rules::Domain(domains.finish()),
            Rules::Ipcidr(_) => Rules::Ipcidr(IpRanges::from_networks(self.networks)),
            Rules::Classical(rules) => Rules::Classical(rules.finish()),
            rules @ Rules::MrsDomain(_) => rules,
        };
        (rules, self.count)
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    #[default]
    Yaml,
    Text,
    Mrs,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Yaml => "YamlRule",
            Self::Text => "TextRule",
            Self::Mrs => "MrsRule",
        }
    }

    fn compile(
        self,
        behavior: Behavior,
        contents: &[u8],
        geodata: &Geodata,
    ) -> io::Result<(Rules, usize)> {
        let mut compiler = Compiler::new(behavior, geodata);
        match self {
            Self::Mrs => return mrs::decode(contents, behavior.mrs_byte()),
            Self::Text => convert::text_entries(contents, |entry| compiler.add(&entry)),
            Self::Yaml => convert::yaml_entries(contents, |entry| compiler.add(&entry))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
        }
        Ok(compiler.finish())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Vehicle {
    Inline,
    File,
    Http,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RawProvider {
    #[serde(rename = "type")]
    vehicle: Vehicle,
    behavior: Behavior,
    #[serde(default)]
    format: Format,
    #[serde(default)]
    path: PathBuf,
    #[serde(default)]
    payload: Vec<String>,
    #[serde(default)]
    interval: u32,
    #[serde(default)]
    url: String,
    #[serde(default)]
    proxy: String,
    #[serde(default)]
    header: HashMap<String, Vec<String>>,
    #[serde(default)]
    size_limit: i64,
    #[serde(default)]
    path_in_bundle: String,
}

enum Source {
    Inline(Vec<String>),
    File(Store),
    Http {
        cache: Store,
        remote: Box<RemoteProvider>,
        interval: Duration,
    },
}

pub(crate) struct Store {
    root: Option<PathBuf>,
    pub(crate) path: PathBuf,
    format: Format,
}

pub enum Rules {
    Domain(DomainSet),
    MrsDomain(MrsDomains),
    Ipcidr(IpRanges),
    Classical(Classical),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct FileVersion {
    pub(crate) modified: SystemTime,
    len: u64,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl FileVersion {
    fn read(metadata: &std::fs::Metadata) -> io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        Ok(Self {
            modified: metadata.modified()?,
            len: metadata.len(),
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
        })
    }
}

struct State {
    rules: Arc<Rules>,
    count: usize,
    updated_at: Option<SystemTime>,
    observed_file: Option<FileVersion>,
    etag: Option<HeaderValue>,
    hash: Option<[u8; 32]>,
}

pub struct RuleProvider {
    name: String,
    behavior: Behavior,
    geodata: Geodata,
    directory: PathBuf,
    source: Source,
    bundle: Option<String>,
    state: RwLock<State>,
    refresh: Mutex<()>,
    /// 远程下载连续失败的次数，成功后归零。
    failures: AtomicU32,
}

impl RuleProvider {
    pub(crate) fn parse(
        name: &str,
        raw: RawProvider,
        directory: &Path,
        etag_support: bool,
        geodata: Geodata,
    ) -> io::Result<Self> {
        let mut compiler = Compiler::new(raw.behavior, &geodata);
        for entry in &raw.payload {
            compiler.add(entry);
        }
        let (rules, count) = compiler.finish();
        let (source, updated_at) = match raw.vehicle {
            Vehicle::Inline => (Source::Inline(raw.payload), Some(SystemTime::now())),
            Vehicle::File => (
                Source::File(Store::new(directory, &raw.path, raw.format)?),
                None,
            ),
            Vehicle::Http => {
                let path = if raw.path.as_os_str().is_empty() {
                    PathBuf::from("rules").join(format!("{:x}", md5::compute(raw.url.as_bytes())))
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
                        cache: Store::new(directory, &path, raw.format)?,
                        remote: Box::new(remote),
                        interval: Duration::from_secs(u64::from(raw.interval)),
                    },
                    None,
                )
            }
        };
        Ok(Self {
            name: name.to_owned(),
            behavior: raw.behavior,
            geodata,
            directory: directory.to_owned(),
            bundle: (!matches!(source, Source::Inline(_)) && !raw.path_in_bundle.is_empty())
                .then_some(raw.path_in_bundle),
            source,
            state: RwLock::new(State {
                rules: Arc::new(rules),
                count,
                updated_at,
                observed_file: None,
                etag: None,
                hash: None,
            }),
            refresh: Mutex::new(()),
            failures: AtomicU32::new(0),
        })
    }

    /// mihomo 在只取域名或 IP 规则的位置引用 classical 规则集时告警，`kind` 为 `domain` 或 `ip`。
    pub(crate) fn warn_partial(&self, kind: &str) {
        if matches!(self.behavior, Behavior::Classical) {
            logging::print(
                LogLevel::Warning,
                &format!(
                    "{} provider is Classical, only matching it contain {kind} rule",
                    self.name
                ),
            );
        }
    }

    /// `fake-ip-filter-mode: rule` 的 `RULE-SET` 引用 classical 规则集时的告警。
    pub(crate) fn warn_fake_ip_rule(&self) {
        if matches!(self.behavior, Behavior::Classical) {
            logging::print(
                LogLevel::Warning,
                &format!(
                    "{} provider is Classical, only matching domain rules in fake-ip-filter",
                    self.name
                ),
            );
        }
    }

    pub fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.state.read().unwrap().rules)
    }

    pub(crate) fn behavior_name(&self) -> &'static str {
        self.behavior.name()
    }

    pub(crate) fn supports_domain_matching(&self) -> bool {
        !matches!(self.behavior, Behavior::Ipcidr)
    }

    pub(crate) fn supports_ip_matching(&self) -> bool {
        !matches!(self.behavior, Behavior::Domain)
    }

    pub(crate) fn matches_ip(&self, address: std::net::IpAddr) -> bool {
        match &*self.rules() {
            Rules::Ipcidr(networks) => networks.contains(address),
            Rules::Classical(rules) => rules.matches_ip(address),
            Rules::Domain(_) | Rules::MrsDomain(_) => false,
        }
    }

    pub(crate) fn matches_domain(&self, host: &str) -> bool {
        match &*self.rules() {
            Rules::Domain(domains) => domains.contains(host),
            Rules::MrsDomain(domains) => domains.contains(host),
            Rules::Classical(rules) => rules.matches_domain(host),
            Rules::Ipcidr(_) => false,
        }
    }

    pub fn view(&self, name: &str) -> Value {
        let state = self.state.read().unwrap();
        let (format, vehicle) = match &self.source {
            Source::Inline(_) => ("", "Inline"),
            Source::File(store) => (store.format.name(), "File"),
            Source::Http { cache, .. } => (cache.format.name(), "HTTP"),
        };
        let updated_at = state.updated_at.map_or_else(
            || "0001-01-01T00:00:00Z".to_owned(),
            crate::go_time::rfc3339_nano,
        );
        let mut view = json!({
            "behavior": self.behavior.name(), "format": format, "name": name,
            "ruleCount": state.count, "type": "Rule", "vehicleType": vehicle, "updatedAt": updated_at
        });
        if let Source::Inline(payload) = &self.source
            && !payload.is_empty()
        {
            view["payload"] = json!(payload);
        }
        view
    }

    pub async fn initialize(&self, snapshot: &Snapshot) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        let store = match &self.source {
            Source::Inline(_) => return Ok(()),
            Source::File(store) | Source::Http { cache: store, .. } => store,
        };
        match store.read(self.behavior, &self.geodata).await {
            Ok((version, hash, compiled)) => {
                let updated_at = version.modified;
                self.apply(compiled, updated_at, Some(version), None, Some(hash));
                Ok(())
            }
            Err(error) => {
                if self.bundle.is_some() {
                    let name = &self.name;
                    match self.load_bundle(store).await {
                        Ok(()) => {
                            logging::print(
                                LogLevel::Info,
                                &format!("[Provider] {name} extract successful from bundle file"),
                            );
                            return Ok(());
                        }
                        Err(error) => logging::print(
                            LogLevel::Warning,
                            &format!("[Provider] {name} read bundle file error: {error}"),
                        ),
                    }
                }
                if let Source::Http { cache, remote, .. } = &self.source {
                    return self.fetch(cache, remote, snapshot).await.map(drop);
                }
                let version = store.version().await.ok();
                self.state.write().unwrap().observed_file = version;
                Err(error)
            }
        }
    }

    /// 本地内容不可用时从规则包载入，并写入订阅路径。更新时间取包内条目的修改时间。
    async fn load_bundle(&self, store: &Store) -> io::Result<()> {
        let Some(path) = self.bundle.clone() else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let directory = self.directory.clone();
        let (contents, modified) =
            tokio::task::spawn_blocking(move || bundle::read(&directory, &path))
                .await
                .map_err(io::Error::other)??;
        let compiled = store
            .format
            .compile(self.behavior, &contents, &self.geodata)?;
        store.write(&contents).await?;
        let version = store.version().await.ok();
        self.apply(
            compiled,
            SystemTime::now(),
            version,
            None,
            Some(remote::content_hash(&contents)),
        );
        self.state.write().unwrap().updated_at = modified;
        Ok(())
    }

    pub async fn refresh(&self, snapshot: &Snapshot) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        match &self.source {
            Source::Inline(_) => {
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                Ok(())
            }
            Source::File(store) => self.refresh_file(store).await.map(drop),
            Source::Http { cache, remote, .. } => {
                self.fetch(cache, remote, snapshot).await.map(drop)
            }
        }
    }

    pub async fn watch(&self, snapshot: &Snapshot, active: &AsyncRwLock<()>) {
        match &self.source {
            Source::Inline(_) => {}
            Source::File(store) => loop {
                time::sleep(Duration::from_millis(250)).await;
                let _active = active.read().await;
                if let Ok(version) = store.version().await {
                    let _refresh = self.refresh.lock().await;
                    let changed =
                        self.state.read().unwrap().observed_file.as_ref() != Some(&version);
                    if changed {
                        let result = self.refresh_file(store).await;
                        remote::log_update(&self.name, &result);
                        if result.is_err() {
                            self.state.write().unwrap().observed_file = Some(version);
                        }
                    }
                }
            },
            Source::Http {
                cache,
                remote,
                interval,
            } if !interval.is_zero() => {
                self.watch_remote(cache, remote, *interval, snapshot, active)
                    .await;
            }
            Source::Http { .. } => {}
        }
    }

    async fn watch_remote(
        &self,
        cache: &Store,
        remote: &RemoteProvider,
        interval: Duration,
        snapshot: &Snapshot,
        active: &AsyncRwLock<()>,
    ) {
        // mihomo 的首个定时器按启动时的更新时间计算。本地内容早于一个间隔时先强制刷新一次，
        // 随后定时器按负的剩余时间立即到期，因此启动时连续下载两次。
        let updated_at = self.state.read().unwrap().updated_at;
        let mut wait = remote::first_wait(interval, updated_at);
        let stale = updated_at
            .is_some_and(|updated| updated.elapsed().is_ok_and(|elapsed| elapsed > interval));
        if stale {
            remote::log_stale(&self.name);
            let _active = active.read().await;
            let _refresh = self.refresh.lock().await;
            remote::log_update(&self.name, &self.fetch(cache, remote, snapshot).await);
        }
        loop {
            let failures = self.failures.load(Ordering::Acquire);
            if let Some(backoff) = remote::backoff(interval, failures) {
                wait = wait.min(backoff);
            }
            let updated_at = self.state.read().unwrap().updated_at;
            time::sleep(wait).await;
            let _active = active.read().await;
            let _refresh = self.refresh.lock().await;
            let current = self.state.read().unwrap().updated_at;
            if current != updated_at {
                // 期间已手动刷新，按新的更新时间重新计时。
                wait = remote::first_wait(interval, current);
                continue;
            }
            remote::log_update(&self.name, &self.fetch(cache, remote, snapshot).await);
            wait = interval;
        }
    }

    /// 返回内容是否变化。
    async fn refresh_file(&self, store: &Store) -> io::Result<bool> {
        let (version, hash, compiled) = store.read(self.behavior, &self.geodata).await?;
        let changed = self.state.read().unwrap().hash != Some(hash);
        self.apply(compiled, SystemTime::now(), Some(version), None, Some(hash));
        Ok(changed)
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
                hash.and_then(|hash| remote::lookup_etag(&self.directory, remote.url(), &hash))
            })
        } else {
            None
        };
        let (contents, etag) = match remote.download(snapshot, etag, async |_| {}).await? {
            Download::Changed { contents, etag } => (contents, etag),
            Download::NotModified => {
                let _ = cache.touch().await;
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                return Ok(false);
            }
        };
        let compiled = cache
            .format
            .compile(self.behavior, &contents, &self.geodata)?;
        let hash = remote::content_hash(&contents);
        let changed = self.state.read().unwrap().hash != Some(hash);
        cache.write(&contents).await?;
        if remote.etag_support() {
            remote::store_etag(&self.directory, remote.url(), &hash, etag.as_ref());
        }
        self.apply(compiled, SystemTime::now(), None, etag, Some(hash));
        Ok(changed)
    }

    fn apply(
        &self,
        (rules, count): (Rules, usize),
        updated_at: SystemTime,
        observed_file: Option<FileVersion>,
        etag: Option<HeaderValue>,
        hash: Option<[u8; 32]>,
    ) {
        *self.state.write().unwrap() = State {
            rules: Arc::new(rules),
            count,
            updated_at: Some(updated_at),
            observed_file,
            etag,
            hash,
        };
        crate::memory::release_soon();
    }
}

impl Store {
    fn new(directory: &Path, path: &Path, format: Format) -> io::Result<Self> {
        let (path, root) = crate::controller::ui::check_safe_path(directory, path)?;
        Ok(Self { root, path, format })
    }

    pub(crate) fn for_proxies(directory: &Path, path: &Path) -> io::Result<Self> {
        Self::new(directory, path, Format::Yaml)
    }

    pub(crate) async fn version(&self) -> io::Result<FileVersion> {
        FileVersion::read(&fs::metadata(&self.path).await?)
    }

    pub(crate) async fn read_bytes(&self) -> io::Result<(FileVersion, Vec<u8>)> {
        if let Some(root) = &self.root {
            ensure_no_symlinks(root, &self.path).await?;
        }
        if !fs::metadata(&self.path).await?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a file",
            ));
        }
        let mut file = fs::File::open(&self.path).await?;
        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a file",
            ));
        }
        let version = FileVersion::read(&metadata)?;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).await?;
        Ok((version, contents))
    }

    async fn read(
        &self,
        behavior: Behavior,
        geodata: &Geodata,
    ) -> io::Result<(FileVersion, [u8; 32], (Rules, usize))> {
        let (version, contents) = self.read_bytes().await?;
        let hash = remote::content_hash(&contents);
        Ok((
            version,
            hash,
            self.format.compile(behavior, &contents, geodata)?,
        ))
    }

    pub(crate) async fn write(&self, contents: &[u8]) -> io::Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|parent| {
                self.root
                    .as_ref()
                    .is_none_or(|root| parent.starts_with(root))
            })
            .ok_or_else(|| outside_directory(&self.path))?;
        if let Some(root) = &self.root {
            ensure_no_symlinks(root, &self.path).await?;
        }
        {
            let parent = parent.to_owned();
            tokio::task::spawn_blocking(move || crate::files::create_dir_all(&parent))
                .await
                .map_err(io::Error::other)??;
        }
        if let Some(root) = &self.root {
            ensure_no_symlinks(root, &self.path).await?;
        }
        let (file, path) =
            crate::files::temporary_for(&self.path, crate::files::FILE_MODE)?.into_parts();
        let mut file = fs::File::from_std(file);
        file.write_all(contents).await?;
        file.sync_all().await?;
        drop(file);
        if let Some(root) = &self.root {
            ensure_no_symlinks(root, &self.path).await?;
        }
        path.persist(&self.path).map_err(|error| error.error)
    }

    pub(crate) async fn touch(&self) -> io::Result<()> {
        if let Some(root) = &self.root {
            ensure_no_symlinks(root, &self.path).await?;
        }
        #[cfg(not(windows))]
        let file = fs::File::open(&self.path).await?.into_std().await;
        // Windows refuses to change the time of a file that is only open for reading.
        #[cfg(windows)]
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .await?
            .into_std()
            .await;
        file.set_modified(SystemTime::now())
    }
}

async fn ensure_no_symlinks(directory: &Path, path: &Path) -> io::Result<()> {
    let relative = path
        .strip_prefix(directory)
        .map_err(|_| outside_directory(path))?;
    let mut current = directory.to_owned();
    for component in relative.components() {
        if matches!(component, Component::ParentDir | Component::RootDir) {
            return Err(outside_directory(path));
        }
        current.push(component);
        match fs::symlink_metadata(&current).await {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("rule path contains a symbolic link: {}", current.display()),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn outside_directory(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("path is not subpath of home directory: {}", path.display()),
    )
}
