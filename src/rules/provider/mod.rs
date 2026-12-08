use std::{
    collections::HashMap,
    io,
    path::{Component, Path, PathBuf},
    sync::{Arc, LazyLock, RwLock},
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
    time::{self, Instant},
};

pub(crate) static DOWNLOAD_LIMIT: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(16));

mod mrs;
pub(crate) mod remote;

use crate::{
    dns::hosts::DomainSet,
    rules::{Condition, geodata::Geodata},
    runtime::Snapshot,
};
pub(super) use mrs::IpRanges;
use mrs::MrsDomains;
use remote::{Download, RemoteProvider};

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

    fn compile(self, entries: &[String], geodata: &Geodata) -> (Rules, usize) {
        match self {
            Self::Domain => {
                let mut domains = DomainSet::default();
                let count = entries
                    .iter()
                    .filter(|entry| !entry.contains('/') && domains.insert(entry))
                    .count();
                (Rules::Domain(domains), count)
            }
            Self::Ipcidr => {
                let networks: Vec<IpNet> = entries
                    .iter()
                    .filter_map(|entry| entry.parse().ok())
                    .collect();
                let count = networks.len();
                (Rules::Ipcidr(IpRanges::from_networks(networks)), count)
            }
            Self::Classical => {
                let conditions: Vec<_> = entries
                    .iter()
                    .filter_map(|entry| Condition::parse_provider(entry, geodata).ok())
                    .collect();
                let count = conditions.len();
                (Rules::Classical(conditions), count)
            }
        }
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
        let text = || {
            str::from_utf8(contents)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        };
        let entries: Vec<String> = match self {
            Self::Mrs => return mrs::decode(contents, behavior.mrs_byte()),
            Self::Text => text()?
                .lines()
                .map(str::trim)
                .filter(|line| {
                    !line.is_empty() && !line.starts_with('#') && !line.starts_with("//")
                })
                .map(str::to_owned)
                .collect(),
            Self::Yaml => {
                #[derive(Deserialize)]
                struct RuleFile {
                    payload: Option<Vec<String>>,
                    rules: Option<Vec<String>>,
                }

                let file: RuleFile = serde_saphyr::from_str(text()?).map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
                })?;
                file.payload.or(file.rules).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "file must have a `payload` field",
                    )
                })?
            }
        };
        Ok(behavior.compile(&entries, geodata))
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
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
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
    directory: PathBuf,
    pub(crate) path: PathBuf,
    format: Format,
}

pub enum Rules {
    Domain(DomainSet),
    MrsDomain(MrsDomains),
    Ipcidr(IpRanges),
    Classical(Vec<Condition>),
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
}

pub struct RuleProvider {
    behavior: Behavior,
    geodata: Geodata,
    source: Source,
    state: RwLock<State>,
    refresh: Mutex<()>,
}

impl RuleProvider {
    pub(crate) fn parse(
        raw: RawProvider,
        directory: &Path,
        etag_support: bool,
        geodata: Geodata,
    ) -> io::Result<Self> {
        let (rules, count) = raw.behavior.compile(&raw.payload, &geodata);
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
            behavior: raw.behavior,
            geodata,
            source,
            state: RwLock::new(State {
                rules: Arc::new(rules),
                count,
                updated_at,
                observed_file: None,
                etag: None,
            }),
            refresh: Mutex::new(()),
        })
    }

    pub fn rules(&self) -> Arc<Rules> {
        Arc::clone(&self.state.read().unwrap().rules)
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
            Rules::Classical(conditions) => conditions
                .iter()
                .any(|condition| condition.matches_ip(address)),
            Rules::Domain(_) | Rules::MrsDomain(_) => false,
        }
    }

    pub(crate) fn matches_domain(&self, host: &str) -> bool {
        match &*self.rules() {
            Rules::Domain(domains) => domains.contains(host),
            Rules::MrsDomain(domains) => domains.contains(host),
            Rules::Classical(conditions) => conditions
                .iter()
                .any(|condition| condition.matches_domain(host)),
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
            |time| {
                chrono::DateTime::<chrono::Utc>::from(time)
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
            },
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
            Ok((version, compiled)) => {
                let updated_at = version.modified;
                self.apply(compiled, updated_at, Some(version), None);
                Ok(())
            }
            Err(error) => {
                if let Source::Http { cache, remote, .. } = &self.source {
                    return self.fetch(cache, remote, snapshot).await;
                }
                let version = store.version().await.ok();
                self.state.write().unwrap().observed_file = version;
                Err(error)
            }
        }
    }

    pub async fn refresh(&self, snapshot: &Snapshot) -> io::Result<()> {
        let _refresh = self.refresh.lock().await;
        match &self.source {
            Source::Inline(_) => {
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                Ok(())
            }
            Source::File(store) => self.refresh_file(store).await,
            Source::Http { cache, remote, .. } => self.fetch(cache, remote, snapshot).await,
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
                    if changed && self.refresh_file(store).await.is_err() {
                        self.state.write().unwrap().observed_file = Some(version);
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
        let first_retry = Instant::now() + interval;
        let mut retry_at = None;
        loop {
            let updated_at = self.state.read().unwrap().updated_at;
            let now = Instant::now();
            let deadline = updated_at.map_or(first_retry, |updated| {
                now + interval.saturating_sub(updated.elapsed().unwrap_or_default())
            });
            time::sleep_until(deadline.max(retry_at.unwrap_or(now))).await;
            let _active = active.read().await;
            let _refresh = self.refresh.lock().await;
            if self.state.read().unwrap().updated_at != updated_at {
                continue;
            }
            retry_at = self
                .fetch(cache, remote, snapshot)
                .await
                .err()
                .map(|_| Instant::now() + interval);
        }
    }

    async fn refresh_file(&self, store: &Store) -> io::Result<()> {
        let (version, compiled) = store.read(self.behavior, &self.geodata).await?;
        self.apply(compiled, SystemTime::now(), Some(version), None);
        Ok(())
    }

    async fn fetch(
        &self,
        cache: &Store,
        remote: &RemoteProvider,
        snapshot: &Snapshot,
    ) -> io::Result<()> {
        let _permit = DOWNLOAD_LIMIT.acquire().await.map_err(io::Error::other)?;
        let mut etag = self.state.read().unwrap().etag.clone();
        if etag.is_some() && !fs::try_exists(&cache.path).await? {
            etag = None;
        }
        let (contents, etag) = match remote.download(snapshot, etag, async |_| {}).await? {
            Download::Changed { contents, etag } => (contents, etag),
            Download::NotModified => {
                cache.touch().await?;
                self.state.write().unwrap().updated_at = Some(SystemTime::now());
                return Ok(());
            }
        };
        let compiled = cache
            .format
            .compile(self.behavior, &contents, &self.geodata)?;
        cache.write(&contents).await?;
        self.apply(compiled, SystemTime::now(), None, etag);
        Ok(())
    }

    fn apply(
        &self,
        (rules, count): (Rules, usize),
        updated_at: SystemTime,
        observed_file: Option<FileVersion>,
        etag: Option<HeaderValue>,
    ) {
        *self.state.write().unwrap() = State {
            rules: Arc::new(rules),
            count,
            updated_at: Some(updated_at),
            observed_file,
            etag,
        };
    }
}

impl Store {
    fn new(directory: &Path, path: &Path, format: Format) -> io::Result<Self> {
        let directory = clean_path(&std::path::absolute(directory)?);
        let path = clean_path(&directory.join(path));
        if !path.starts_with(&directory) {
            return Err(outside_directory(&path));
        }
        Ok(Self {
            directory,
            path,
            format,
        })
    }

    pub(crate) fn for_proxies(directory: &Path, path: &Path) -> io::Result<Self> {
        Self::new(directory, path, Format::Yaml)
    }

    pub(crate) async fn version(&self) -> io::Result<FileVersion> {
        FileVersion::read(&fs::metadata(&self.path).await?)
    }

    pub(crate) async fn read_bytes(&self) -> io::Result<(FileVersion, Vec<u8>)> {
        ensure_no_symlinks(&self.directory, &self.path).await?;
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
    ) -> io::Result<(FileVersion, (Rules, usize))> {
        let (version, contents) = self.read_bytes().await?;
        Ok((version, self.format.compile(behavior, &contents, geodata)?))
    }

    pub(crate) async fn write(&self, contents: &[u8]) -> io::Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|parent| parent.starts_with(&self.directory))
            .ok_or_else(|| outside_directory(&self.path))?;
        ensure_no_symlinks(&self.directory, &self.path).await?;
        fs::create_dir_all(parent).await?;
        ensure_no_symlinks(&self.directory, &self.path).await?;
        let (file, path) = tempfile::NamedTempFile::new_in(parent)?.into_parts();
        let mut file = fs::File::from_std(file);
        file.write_all(contents).await?;
        file.sync_all().await?;
        drop(file);
        ensure_no_symlinks(&self.directory, &self.path).await?;
        path.persist(&self.path).map_err(|error| error.error)
    }

    pub(crate) async fn touch(&self) -> io::Result<()> {
        ensure_no_symlinks(&self.directory, &self.path).await?;
        let file = fs::File::open(&self.path).await?.into_std().await;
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

fn clean_path(path: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            clean.pop();
        } else {
            clean.push(component);
        }
    }
    clean
}

fn outside_directory(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("path is not subpath of home directory: {}", path.display()),
    )
}
