use std::{
    collections::HashMap,
    error::Error,
    fs,
    io::{self, Write},
    path::Path,
    sync::atomic::Ordering,
    time::{Duration, SystemTime},
};

use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use tokio::{runtime, task, time};

use super::{Contents, Geodata, MAX_DATABASE_SIZE, database_path, find_group, read_file};
use crate::{
    config::LogLevel,
    rules::provider::remote::RemoteProvider,
    runtime::{Runtime, Snapshot},
};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct Urls {
    #[serde(rename(serialize = "geo-ip"))]
    geoip: String,
    mmdb: String,
    asn: String,
    #[serde(rename(serialize = "geo-site"))]
    geosite: String,
}

impl Default for Urls {
    fn default() -> Self {
        let base = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest";
        Self {
            geoip: format!("{base}/geoip.dat"),
            mmdb: format!("{base}/geoip.metadb"),
            asn: format!("{base}/GeoLite2-ASN.mmdb"),
            geosite: format!("{base}/geosite.dat"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    GeoIp = 1,
    Mmdb = 2,
    Asn = 4,
    GeoSite = 8,
}

impl Kind {
    const ALL: [Self; 4] = [Self::GeoIp, Self::Mmdb, Self::Asn, Self::GeoSite];

    fn files(self) -> &'static [&'static str] {
        match self {
            Self::GeoIp => &["GeoIP.dat"],
            Self::Mmdb => &["geoip.metadb", "Country.mmdb", "geoip.db"],
            Self::Asn => &["ASN.mmdb"],
            Self::GeoSite => &["GeoSite.dat"],
        }
    }

    /// The file name in mihomo's start-up download logs.
    fn file_label(self) -> &'static str {
        match self {
            Self::GeoIp => "GeoIP.dat",
            Self::Mmdb => "MMDB",
            Self::Asn => "ASN.mmdb",
            Self::GeoSite => "GeoSite.dat",
        }
    }

    /// The database name in mihomo's update errors.
    fn label(self) -> &'static str {
        match self {
            Self::GeoIp => "GeoIP",
            Self::Mmdb => "MMDB",
            Self::Asn => "ASN",
            Self::GeoSite => "GeoSite",
        }
    }

    /// The validation error as mihomo's standard loader or maxminddb reports it.
    fn go_error(self, error: &dyn Error) -> String {
        let text = error.to_string();
        match self {
            Self::GeoIp | Self::GeoSite if text == "missing CN group" => {
                let kind = if matches!(self, Self::GeoIp) {
                    "country"
                } else {
                    "list"
                };
                format!("{kind} cn not found")
            }
            Self::GeoIp | Self::GeoSite => "proto: cannot parse invalid wire-format data".into(),
            _ if text.contains("metadata") => {
                "error opening database: invalid MaxMind DB file".into()
            }
            _ => text,
        }
    }

    fn url(self, urls: &Urls) -> &str {
        match self {
            Self::GeoIp => &urls.geoip,
            Self::Mmdb => &urls.mmdb,
            Self::Asn => &urls.asn,
            Self::GeoSite => &urls.geosite,
        }
    }

    pub(super) fn validate(self, contents: &[u8]) -> Result<(), Box<dyn Error>> {
        match self {
            Self::GeoIp | Self::GeoSite => {
                let group = find_group(contents, "cn")?.ok_or("missing CN group")?;
                match self {
                    Self::GeoIp => super::geoip::read_ranges(group).map(|_| ())?,
                    _ => super::geosite::validate_group(group)?,
                }
                Ok(())
            }
            _ => {
                Reader::from_source(contents)?;
                Ok(())
            }
        }
    }
}

impl Geodata {
    pub(super) fn load(&self, kind: Kind) -> Result<Contents, Box<dyn Error>> {
        let directory = &self.cache.directory;
        let path = database_path(directory, kind.files())?;
        let verify = self.cache.initialized.load(Ordering::Relaxed) & kind as u8 == 0;
        let existing = read_file(&path);
        let missing = existing
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
        match existing.and_then(|contents| {
            if verify {
                kind.validate(&contents).map_err(database_error)?;
            }
            Ok(contents)
        }) {
            Ok(contents) => {
                if verify {
                    self.verified(kind, true);
                }
                self.cache
                    .initialized
                    .fetch_or(kind as u8, Ordering::Relaxed);
                return Ok(contents);
            }
            // mihomo's `Init*`: a missing file is downloaded, an invalid one replaced.
            Err(_) if missing => log(
                LogLevel::Info,
                &format!("Can't find {}, start download", kind.file_label()),
            ),
            Err(error) => {
                if verify {
                    self.verified(kind, false);
                }
                let message = match kind {
                    Kind::GeoIp | Kind::GeoSite => format!(
                        "{} invalid, remove and download: {}",
                        kind.file_label(),
                        kind.go_error(&error)
                    ),
                    Kind::Mmdb => "MMDB invalid, remove and download".into(),
                    Kind::Asn => "ASN invalid, remove and download".into(),
                };
                log(LogLevel::Warning, &message);
            }
        }
        let contents = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(self.download(kind, None))
                })
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("geodata download panicked")))
        })
        .map_err(|error| format!("download {}: {error}", path.display()))?;
        kind.validate(&contents)?;
        save(&path, &contents)?;
        drop(contents);
        if missing {
            if !matches!(kind, Kind::Mmdb) {
                log(
                    LogLevel::Info,
                    &format!("Download {} finish", kind.file_label()),
                );
            }
            // mihomo verifies the downloaded file once more.
            self.verified(kind, true);
        }
        self.cache
            .initialized
            .fetch_or(kind as u8, Ordering::Relaxed);
        Ok(read_file(&path)?)
    }

    /// mihomo verifies a dat database by loading its `CN` list, which logs
    /// and, on success, caches that list.
    fn verified(&self, kind: Kind, ok: bool) {
        match (kind, ok) {
            (Kind::GeoSite, true) => self.cache.sites.announce("cn"),
            (Kind::GeoSite, false) => log(LogLevel::Info, "Load GeoSite rule: cn"),
            (Kind::GeoIp, true) => self.cache.dat.announce("cn"),
            (Kind::GeoIp, false) => {
                log(LogLevel::Info, "Load GeoIP rule: cn");
                log(LogLevel::Warning, "Load GeoIP rule: cn");
            }
            _ => {}
        }
    }

    async fn download(&self, kind: Kind, snapshot: Option<&Snapshot>) -> io::Result<Vec<u8>> {
        let remote = RemoteProvider::new(
            kind.url(&self.urls),
            String::new(),
            HashMap::new(),
            MAX_DATABASE_SIZE as i64 + 1,
            false,
        )?;
        let contents = remote.download_database(snapshot).await?;
        if contents.len() as u64 > MAX_DATABASE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata exceeds the database size limit",
            ));
        }
        Ok(contents)
    }

    pub(crate) async fn refresh(&self, snapshot: &Snapshot) -> io::Result<()> {
        log(LogLevel::Info, "[GEO] Start updating GEO database");
        let _update = self
            .cache
            .update
            .clone()
            .try_lock_owned()
            .map_err(|_| io::Error::other("GEO database is updating, skip"))?;
        log(LogLevel::Info, "[GEO] Updating GEO database");
        let used = self.cache.used.load(Ordering::Relaxed);
        let active = if self.dat_mode {
            Kind::GeoIp
        } else {
            Kind::Mmdb
        };
        let updates = Kind::ALL.into_iter().filter(|kind| match kind {
            Kind::GeoIp | Kind::Mmdb => {
                *kind as u8 == active as u8 && used & (Kind::GeoIp as u8 | Kind::Mmdb as u8) != 0
            }
            _ => used & *kind as u8 != 0,
        });
        let results = futures_util::future::join_all(updates.map(|kind| async move {
            let label = kind.label();
            let contents = self.download(kind, Some(snapshot)).await.map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("can't download {label} database file: {error}"),
                )
            })?;
            let cache = self.cache.clone();
            task::spawn_blocking(move || {
                let path = database_path(&cache.directory, kind.files())?;
                if read_file(&path).is_ok_and(|previous| *previous == *contents) {
                    return Ok(());
                }
                if contents.is_empty() {
                    return Err(io::Error::other(format!(
                        "can't download {label} database file: no data"
                    )));
                }
                kind.validate(&contents).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "invalid {label} database file: {}",
                            kind.go_error(error.as_ref())
                        ),
                    )
                })?;
                match kind {
                    Kind::GeoSite => cache.sites.replace(|| save(&path, &contents))?,
                    Kind::GeoIp => cache.dat.replace_dat(|| save(&path, &contents))?,
                    Kind::Mmdb => cache.mmdb.replace_mmdb(|| {
                        save(&path, &contents)?;
                        read_file(&path)
                    })?,
                    Kind::Asn => cache.asn.replace(|| {
                        save(&path, &contents)?;
                        read_file(&path)
                    })?,
                }
                cache.initialized.fetch_or(kind as u8, Ordering::Relaxed);
                Ok(())
            })
            .await?
        }))
        .await;
        let result = results.into_iter().collect();
        if let Err(error) = &result {
            log(
                LogLevel::Error,
                &format!("[GEO] update GEO database error: {error}"),
            );
        }
        result
    }

    /// mihomo's `RegisterGeoUpdater`: updates at once when the newest
    /// database is older than the interval, then on every tick.
    pub(crate) async fn watch(runtime: &Runtime, hours: u64) {
        let duration = Duration::from_secs(hours.saturating_mul(3600));
        let Some(mut deadline) = time::Instant::now().checked_add(duration) else {
            return;
        };
        let modified = match update_time(runtime.directory()) {
            Ok(modified) => modified,
            Err(error) => {
                log(
                    LogLevel::Error,
                    &format!("[GEO] Get GEO database update time error: {error}"),
                );
                return;
            }
        };
        log(
            LogLevel::Info,
            &format!(
                "[GEO] last update time {}",
                crate::logging::go_time(modified)
            ),
        );
        let refresh = async || {
            let snapshot = runtime.snapshot();
            snapshot.config.geodata.refresh(&snapshot).await
        };
        if SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default()
            > duration
        {
            log(
                LogLevel::Info,
                &format!(
                    "[GEO] Database has not been updated for {}, update now",
                    crate::logging::go_duration(duration.as_nanos() as u64)
                ),
            );
            if let Err(error) = refresh().await {
                log(
                    LogLevel::Error,
                    &format!("[GEO] Failed to update GEO database: {error}"),
                );
                return;
            }
        }
        loop {
            time::sleep_until(deadline).await;
            log(
                LogLevel::Info,
                &format!("[GEO] updating database every {hours} hours"),
            );
            if let Err(error) = refresh().await {
                log(
                    LogLevel::Error,
                    &format!("[GEO] Failed to update GEO database: {error}"),
                );
            }
            deadline += duration;
        }
    }
}

/// The modification time of the first database in mihomo's order; the last
/// `stat` error when none exists.
fn update_time(directory: &Path) -> io::Result<SystemTime> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for kind in Kind::ALL {
        let path = database_path(directory, kind.files())?;
        match fs::metadata(&path).and_then(|metadata| metadata.modified()) {
            Ok(modified) => return Ok(modified),
            Err(error) => {
                last = io::Error::new(
                    error.kind(),
                    format!(
                        "stat {}: {}",
                        path.display(),
                        crate::logging::go_errno(&error)
                    ),
                );
            }
        }
    }
    Err(last)
}

fn log(level: LogLevel, message: &str) {
    crate::logging::print(level, message);
}

pub(super) fn save(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    crate::files::create_dir_all(parent)?;
    let mut file = crate::files::temporary_for(path, crate::files::DATABASE_MODE)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    #[cfg(windows)]
    crate::files::replace_mapped(file, path)?;
    #[cfg(not(windows))]
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(super) fn database_error(error: Box<dyn Error>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
