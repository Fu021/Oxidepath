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

use super::{Geodata, MAX_DATABASE_SIZE, database_path, find_group, read_file};
use crate::{
    rules::provider::remote::RemoteProvider,
    runtime::{Runtime, Snapshot},
};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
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

    fn url(self, urls: &Urls) -> &str {
        match self {
            Self::GeoIp => &urls.geoip,
            Self::Mmdb => &urls.mmdb,
            Self::Asn => &urls.asn,
            Self::GeoSite => &urls.geosite,
        }
    }

    pub(super) fn validate(self, contents: Vec<u8>) -> Result<Vec<u8>, Box<dyn Error>> {
        match self {
            Self::GeoIp | Self::GeoSite => {
                let group = find_group(&contents, "cn")?.ok_or("missing CN group")?;
                match self {
                    Self::GeoIp => super::geoip::read_ranges(group).map(|_| ())?,
                    _ => super::geosite::validate_group(group)?,
                }
                Ok(contents)
            }
            _ => {
                Reader::from_source(contents.as_slice())?;
                Ok(contents)
            }
        }
    }
}

impl Geodata {
    pub(super) fn load(&self, kind: Kind) -> Result<Vec<u8>, Box<dyn Error>> {
        let directory = &self.cache.directory;
        let path = database_path(directory, kind.files())?;
        let verify = self.cache.initialized.load(Ordering::Relaxed) & kind as u8 == 0;
        if let Ok(contents) = read_file(&path).and_then(|contents| {
            if verify {
                kind.validate(contents).map_err(database_error)
            } else {
                Ok(contents)
            }
        }) {
            self.cache
                .initialized
                .fetch_or(kind as u8, Ordering::Relaxed);
            return Ok(contents);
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
        let contents = kind.validate(contents)?;
        save(&path, &contents)?;
        self.cache
            .initialized
            .fetch_or(kind as u8, Ordering::Relaxed);
        Ok(contents)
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
        let _update = self
            .cache
            .update
            .clone()
            .try_lock_owned()
            .map_err(|_| io::Error::other("GEO database is updating, skip"))?;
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
            let contents = self.download(kind, Some(snapshot)).await?;
            let cache = self.cache.clone();
            task::spawn_blocking(move || {
                let path = database_path(&cache.directory, kind.files())?;
                if read_file(&path).is_ok_and(|previous| previous == contents) {
                    return Ok(());
                }
                let contents = kind.validate(contents).map_err(database_error)?;
                match kind {
                    Kind::GeoSite => cache.sites.replace(|| save(&path, &contents))?,
                    Kind::GeoIp => cache.dat.replace_dat(|| save(&path, &contents))?,
                    Kind::Mmdb => cache
                        .mmdb
                        .replace_mmdb(contents, |data| save(&path, data))?,
                    Kind::Asn => cache.asn.replace(contents, |data| save(&path, data))?,
                }
                cache.initialized.fetch_or(kind as u8, Ordering::Relaxed);
                Ok(())
            })
            .await?
        }))
        .await;
        results.into_iter().collect()
    }

    pub(crate) async fn watch(runtime: &Runtime, hours: u64) -> io::Result<()> {
        let duration = Duration::from_secs(hours.saturating_mul(3600));
        let Some(mut deadline) = time::Instant::now().checked_add(duration) else {
            return Ok(());
        };
        let modified = Kind::ALL
            .into_iter()
            .filter_map(|kind| database_path(runtime.directory(), kind.files()).ok())
            .find_map(|path| fs::metadata(path).ok()?.modified().ok())
            .ok_or_else(|| io::Error::other("cannot determine GEO database update time"))?;
        let refresh = async || {
            let snapshot = runtime.snapshot();
            snapshot.config.geodata.refresh(&snapshot).await
        };
        if SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default()
            > duration
        {
            refresh().await?;
        }
        loop {
            time::sleep_until(deadline).await;
            let _ = refresh().await;
            deadline += duration;
        }
    }
}

pub(super) fn save(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub(super) fn database_error(error: Box<dyn Error>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
