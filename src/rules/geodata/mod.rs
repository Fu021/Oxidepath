mod asn;
mod geoip;
mod geosite;
mod update;

use std::{
    error::Error,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use crate::dns::domain::lower_simple;

pub(crate) use asn::Asn;
pub(crate) use geoip::{GeoIp, is_lan};
pub(crate) use geosite::GeoSite;
use update::Kind;
pub(crate) use update::Urls;

const MAX_DATABASE_SIZE: u64 = 128 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Geodata {
    cache: Arc<Cache>,
    dat_mode: bool,
    urls: Arc<Urls>,
}

struct Cache {
    directory: PathBuf,
    sites: Arc<geosite::GeoSites>,
    dat: Arc<geoip::GeoIps>,
    mmdb: Arc<geoip::GeoIps>,
    asn: Arc<asn::Database>,
    used: AtomicU8,
    initialized: AtomicU8,
    update: Arc<tokio::sync::Mutex<()>>,
}

impl Geodata {
    /// `dat_mode` 是命令行 `-m` 设定的初始值，配置未写 `geodata-mode` 时沿用。
    pub(crate) fn new(directory: &Path, dat_mode: bool) -> Self {
        Self {
            cache: Arc::new(Cache {
                directory: directory.to_owned(),
                sites: Arc::new(geosite::GeoSites::new(directory)),
                dat: Arc::new(geoip::GeoIps::new(directory, true)),
                mmdb: Arc::new(geoip::GeoIps::new(directory, false)),
                asn: Arc::new(asn::Database::new(directory)),
                used: AtomicU8::new(0),
                initialized: AtomicU8::new(0),
                update: Arc::default(),
            }),
            dat_mode,
            urls: Arc::default(),
        }
    }

    pub(crate) fn configure(mut self, dat_mode: Option<bool>, urls: Urls) -> Self {
        self.dat_mode = dat_mode.unwrap_or(self.dat_mode);
        self.urls = Arc::new(urls);
        self
    }

    pub(crate) fn dat_mode(&self) -> bool {
        self.dat_mode
    }

    pub(crate) fn urls(&self) -> &Urls {
        &self.urls
    }

    pub(crate) fn site(&self, selector: &str) -> Result<GeoSite, Box<dyn Error>> {
        self.cache
            .used
            .fetch_or(Kind::GeoSite as u8, Ordering::Relaxed);
        self.cache
            .sites
            .select(selector, || self.load(Kind::GeoSite))
    }

    pub(crate) fn ip(&self, country: &str) -> Result<GeoIp, Box<dyn Error>> {
        let (database, kind) = if self.dat_mode {
            (&self.cache.dat, Kind::GeoIp)
        } else {
            (&self.cache.mmdb, Kind::Mmdb)
        };
        database.select(country, || {
            self.cache.used.fetch_or(kind as u8, Ordering::Relaxed);
            self.load(kind)
        })
    }

    pub(crate) fn asn(&self, number: &str) -> Result<Asn, Box<dyn Error>> {
        self.cache.used.fetch_or(Kind::Asn as u8, Ordering::Relaxed);
        self.cache.asn.select(number, || self.load(Kind::Asn))
    }
}

type Loader<'a> = &'a dyn Fn() -> Result<Contents, Box<dyn Error>>;

/// A database file mapped into memory, so that its pages stay in the page cache instead of the
/// heap. Updates replace the file by renaming, which leaves existing mappings intact.
struct Contents(memmap2::Mmap);

impl std::ops::Deref for Contents {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Contents {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn read_database(directory: &Path, names: &[&str]) -> io::Result<Contents> {
    let path = database_path(directory, names)?;
    read_file(&path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

fn database_path(directory: &Path, names: &[&str]) -> io::Result<PathBuf> {
    let candidates = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(directory.join(names[0]));
        }
        Err(error) => return Err(error),
    };
    let mut selected: Option<PathBuf> = None;
    for entry in candidates {
        let entry = entry?;
        let filename = entry.file_name();
        if filename
            .to_str()
            .is_some_and(|filename| names.iter().any(|name| filename.eq_ignore_ascii_case(name)))
            && !entry.file_type()?.is_dir()
        {
            let path = entry.path();
            if selected.as_ref().is_none_or(|current| path < *current) {
                selected = Some(path);
            }
        }
    }
    Ok(selected.unwrap_or_else(|| directory.join(names[0])))
}

fn read_file(path: &Path) -> io::Result<Contents> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file",
        ));
    }
    if metadata.len() > MAX_DATABASE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geodata exceeds the database size limit",
        ));
    }
    // SAFETY: the mapping is private and read-only, and Oxidepath only replaces the file by
    // renaming. As in mihomo, truncating it from outside while it is in use is not supported.
    unsafe { memmap2::Mmap::map(&File::open(path)?) }.map(Contents)
}

fn find_group<'a>(database: &'a [u8], name: &str) -> io::Result<Option<&'a [u8]>> {
    let mut entries = Fields(database);
    while let Some((tag, entry)) = entries.next()? {
        if tag == 1 {
            let entry = entry.bytes()?;
            if lower_simple(group_name(entry)?) == name {
                return Ok(Some(entry));
            }
        }
    }
    Ok(None)
}

fn group_name(entry: &[u8]) -> io::Result<&str> {
    let mut fields = Fields(entry);
    while let Some((tag, value)) = fields.next()? {
        if tag == 1 {
            return value.text();
        }
    }
    Ok("")
}

struct Fields<'a>(&'a [u8]);

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Fixed,
}

impl<'a> Fields<'a> {
    /// The number of fields with `tag`.
    fn filter_tags(mut self, tag: u64) -> io::Result<usize> {
        let mut count = 0;
        while let Some((current, _)) = self.next()? {
            count += usize::from(current == tag);
        }
        Ok(count)
    }

    fn next(&mut self) -> io::Result<Option<(u64, Value<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let tag = key >> 3;
        if tag == 0 || tag >= (1 << 29) {
            return Err(invalid_field());
        }
        let value = match key & 7 {
            0 => Value::Number(self.varint()?),
            2 => {
                let length = usize::try_from(self.varint()?).map_err(|_| invalid_field())?;
                Value::Bytes(self.take(length)?)
            }
            1 | 5 => {
                self.take(if key & 7 == 1 { 8 } else { 4 })?;
                Value::Fixed
            }
            _ => return Err(invalid_field()),
        };
        Ok(Some((tag, value)))
    }

    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let (data, rest) = self.0.split_at_checked(length).ok_or_else(invalid_field)?;
        self.0 = rest;
        Ok(data)
    }

    fn varint(&mut self) -> io::Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            if shift == 63 && byte > 1 {
                return Err(invalid_field());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid_field())
    }
}

impl<'a> Value<'a> {
    fn number(self) -> io::Result<u64> {
        match self {
            Self::Number(value) => Ok(value),
            _ => Err(invalid_field()),
        }
    }

    fn bytes(self) -> io::Result<&'a [u8]> {
        match self {
            Self::Bytes(value) => Ok(value),
            _ => Err(invalid_field()),
        }
    }

    fn text(self) -> io::Result<&'a str> {
        str::from_utf8(self.bytes()?).map_err(|_| invalid_field())
    }
}

fn invalid_field() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid geodata protobuf field")
}
