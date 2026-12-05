use std::{
    collections::HashMap,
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
use crate::{dns::domain::lower_simple, rules::provider::IpRanges};

const MMDB_FILES: [&str; 3] = ["geoip.metadb", "Country.mmdb", "geoip.db"];

pub(crate) struct GeoIps {
    directory: PathBuf,
    database: Mutex<Database>,
    generation: AtomicU64,
}

enum Database {
    Dat(HashMap<String, Arc<IpRanges>>),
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
                let ranges = if let Some(ranges) = countries.get(code) {
                    Arc::clone(ranges)
                } else {
                    let contents = match load {
                        Some(load) => load()?,
                        None => read_database(&self.directory, &["GeoIP.dat"])?,
                    };
                    let entry = find_group(&contents, code)?
                        .ok_or_else(|| format!("GeoIP country {code:?} not found"))?;
                    let ranges = Arc::new(read_ranges(entry)?);
                    countries.insert(code.to_owned(), Arc::clone(&ranges));
                    ranges
                };
                Resolved::Dat { ranges, inverted }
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
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(super) fn replace_mmdb(
        &self,
        contents: Vec<u8>,
        save: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut database = self.database.lock().unwrap();
        save(&contents)?;
        let reader = Reader::from_source(contents).map_err(io::Error::other)?;
        *database = Database::Mmdb(Some(Arc::new(reader)));
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

impl GeoIp {
    pub(crate) fn matches(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let Matcher::Database { database, cached } = &self.matcher else {
            return is_lan(address);
        };
        let generation = database.generation.load(Ordering::Acquire);
        let resolved = {
            let current = cached.read().unwrap();
            (current.0 == generation).then(|| current.1.clone())
        };
        let resolved = resolved.unwrap_or_else(|| {
            let resolved = database.resolve(&self.country, None).ok();
            *cached.write().unwrap() = (generation, resolved.clone());
            resolved
        });
        match resolved {
            Some(Resolved::Dat { ranges, inverted }) => ranges.contains(address) != inverted,
            Some(Resolved::Mmdb(reader)) => mmdb_matches(&reader, address, &self.country),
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
