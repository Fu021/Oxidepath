use std::{
    collections::{HashMap, HashSet},
    error::Error,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use ipnet::IpNet;
use maxminddb::{PathElement, Reader};
use serde::Deserialize;

use super::{Fields, Loader, find_group, read_database};
use crate::{config::LogLevel, dns::domain::lower_simple, rules::provider::IpRanges};

fn log(message: &str) {
    crate::logging::print(LogLevel::Info, message);
}

const MMDB_FILES: [&str; 3] = ["geoip.metadb", "Country.mmdb", "geoip.db"];

pub(crate) struct GeoIps {
    directory: PathBuf,
    database: Mutex<Database>,
    generation: AtomicU64,
    /// Countries already logged since the last update (dat), or whether the
    /// MMDB reader was announced (`"mmdb"`), as mihomo logs each load once.
    announced: Mutex<HashSet<String>>,
}

enum Database {
    /// Ranges per country with the number of CIDR entries, mihomo's `records`.
    Dat(HashMap<String, (Arc<IpRanges>, usize)>),
    Mmdb(Option<Arc<Reader<Vec<u8>>>>),
}

pub struct GeoIp {
    pub(in crate::rules) country: String,
    matcher: Matcher,
}

enum Matcher {
    Lan,
    Database {
        database: Arc<GeoIps>,
        cached: RwLock<(u64, Option<Resolved>)>,
    },
}

#[derive(Clone)]
enum Resolved {
    Dat {
        ranges: Arc<IpRanges>,
        count: usize,
        inverted: bool,
    },
    Mmdb(Arc<Reader<Vec<u8>>>),
}

impl GeoIps {
    pub(super) fn new(directory: &Path, dat: bool) -> Self {
        let database = if dat {
            Database::Dat(HashMap::new())
        } else {
            Database::Mmdb(None)
        };
        Self {
            directory: directory.to_owned(),
            database: Mutex::new(database),
            generation: AtomicU64::new(0),
            announced: Mutex::default(),
        }
    }

    /// Logs `Load GeoIP rule` the first time a dat country is loaded.
    pub(super) fn announce(&self, country: &str) {
        if self.announced.lock().unwrap().insert(country.to_owned()) {
            log(&format!("Load GeoIP rule: {country}"));
        }
    }

    /// mihomo opens the MMDB reader at its first lookup and logs the path.
    fn announce_mmdb(&self) {
        if self.announced.lock().unwrap().insert(String::new()) {
            let path = super::database_path(&self.directory, &MMDB_FILES)
                .unwrap_or_else(|_| self.directory.join(MMDB_FILES[0]));
            log(&format!("Load MMDB file: {}", path.display()));
        }
    }

    pub(super) fn select(
        self: &Arc<Self>,
        country: &str,
        load: impl Fn() -> Result<Vec<u8>, Box<dyn Error>>,
    ) -> Result<GeoIp, Box<dyn Error>> {
        let country = lower_simple(country);
        if country.is_empty() {
            return Err("empty GeoIP country code".into());
        }
        let matcher = if country == "lan" {
            Matcher::Lan
        } else {
            let generation = self.generation.load(Ordering::Acquire);
            let resolved = self.resolve(&country, Some(&load))?;
            Matcher::Database {
                database: Arc::clone(self),
                cached: RwLock::new((generation, Some(resolved))),
            }
        };
        Ok(GeoIp { country, matcher })
    }

    fn resolve(&self, country: &str, load: Option<Loader<'_>>) -> Result<Resolved, Box<dyn Error>> {
        Ok(match &mut *self.database.lock().unwrap() {
            Database::Dat(countries) => {
                let (code, inverted) = country
                    .strip_prefix('!')
                    .map_or((country, false), |code| (code, true));
                let (ranges, count) = if let Some((ranges, count)) = countries.get(code) {
                    (Arc::clone(ranges), *count)
                } else {
                    let contents = match load {
                        Some(load) => load()?,
                        None => read_database(&self.directory, &["GeoIP.dat"])?,
                    };
                    self.announce(code);
                    let entry = find_group(&contents, code)?
                        .ok_or_else(|| format!("GeoIP country {code:?} not found"))?;
                    let count = Fields(entry)
                        .filter_tags(2)
                        .map_err(|error| error.to_string())?;
                    let ranges = Arc::new(read_ranges(entry)?);
                    countries.insert(code.to_owned(), (Arc::clone(&ranges), count));
                    (ranges, count)
                };
                Resolved::Dat {
                    ranges,
                    count,
                    inverted,
                }
            }
            Database::Mmdb(reader) => {
                if reader.is_none() {
                    let contents = match load {
                        Some(load) => load()?,
                        None => read_database(&self.directory, &MMDB_FILES)?,
                    };
                    *reader = Some(Arc::new(Reader::from_source(contents)?));
                }
                Resolved::Mmdb(Arc::clone(reader.as_ref().unwrap()))
            }
        })
    }

    pub(super) fn replace_dat(&self, save: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut database = self.database.lock().unwrap();
        save()?;
        *database = Database::Dat(HashMap::new());
        self.announced.lock().unwrap().clear();
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(super) fn replace_mmdb(
        &self,
        contents: Vec<u8>,
        save: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut database = self.database.lock().unwrap();
        // mihomo closes the open reader before overwriting, opening it first if needed.
        self.announce_mmdb();
        save(&contents)?;
        let reader = Reader::from_source(contents).map_err(io::Error::other)?;
        *database = Database::Mmdb(Some(Arc::new(reader)));
        self.announced.lock().unwrap().clear();
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

impl GeoIp {
    /// The number of CIDR entries for a dat country, logged when a rule is
    /// built; `None` for `lan` and MMDB, which mihomo does not log.
    pub(crate) fn records(&self) -> Option<usize> {
        match self.current()? {
            Resolved::Dat { count, .. } => Some(count),
            Resolved::Mmdb(_) => None,
        }
    }

    fn current(&self) -> Option<Resolved> {
        let Matcher::Database { database, cached } = &self.matcher else {
            return None;
        };
        let generation = database.generation.load(Ordering::Acquire);
        {
            let current = cached.read().unwrap();
            if current.0 == generation {
                return current.1.clone();
            }
        }
        let resolved = database.resolve(&self.country, None).ok();
        *cached.write().unwrap() = (generation, resolved.clone());
        resolved
    }

    pub(crate) fn matches(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let Matcher::Database { database, .. } = &self.matcher else {
            return is_lan(address);
        };
        match self.current() {
            Some(Resolved::Dat {
                ranges, inverted, ..
            }) => ranges.contains(address) != inverted,
            Some(Resolved::Mmdb(reader)) => {
                database.announce_mmdb();
                mmdb_matches(&reader, address, &self.country)
            }
            None => false,
        }
    }
}

pub(crate) fn is_lan(address: IpAddr) -> bool {
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || match address {
            IpAddr::V4(address) => address.is_private() || address.is_link_local(),
            IpAddr::V6(address) => address.is_unique_local() || address.is_unicast_link_local(),
        }
}

pub(super) fn read_ranges(entry: &[u8]) -> Result<IpRanges, Box<dyn Error>> {
    let mut fields = Fields(entry);
    let mut networks = Vec::new();
    while let Some((tag, value)) = fields.next()? {
        if tag == 2 {
            let mut record = Fields(value.bytes()?);
            let mut address = None;
            let mut prefix = 0;
            while let Some((tag, value)) = record.next()? {
                match tag {
                    1 => {
                        address = Some(match value.bytes()? {
                            bytes if bytes.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(bytes)?),
                            bytes if bytes.len() == 16 => {
                                IpAddr::from(<[u8; 16]>::try_from(bytes)?)
                            }
                            _ => return Err("invalid GeoIP address length".into()),
                        });
                    }
                    2 => prefix = u8::try_from(value.number()?)?,
                    _ => {}
                }
            }
            networks.push(IpNet::new(address.ok_or("missing GeoIP address")?, prefix)?);
        }
    }
    Ok(IpRanges::from_networks(networks))
}

fn mmdb_matches(reader: &Reader<Vec<u8>>, address: IpAddr, country: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum MetaRecord<'a> {
        Country(&'a str),
        Countries(Vec<&'a str>),
    }

    let Ok(record) = reader.lookup(address) else {
        return false;
    };
    match reader.metadata.database_type.as_str() {
        "Meta-geoip0" => match record.decode::<MetaRecord<'_>>() {
            Ok(Some(MetaRecord::Country(code))) => code == country,
            Ok(Some(MetaRecord::Countries(codes))) => codes.contains(&country),
            _ => false,
        },
        "sing-geoip" => record.decode::<&str>().ok().flatten() == Some(country),
        _ => record
            .decode_path::<&str>(&[PathElement::Key("country"), PathElement::Key("iso_code")])
            .ok()
            .flatten()
            .is_some_and(|code| code.eq_ignore_ascii_case(country)),
    }
}
