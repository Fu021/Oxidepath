use std::{
    error::Error,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use maxminddb::{PathElement, Reader};

use super::{Loader, read_database};

type SharedReader = Arc<Reader<Vec<u8>>>;

pub(super) struct Database {
    directory: PathBuf,
    reader: Mutex<Option<SharedReader>>,
    generation: AtomicU64,
    /// mihomo opens the reader at its first lookup and logs the path once
    /// per database update.
    announced: AtomicBool,
}

pub struct Asn {
    pub(in crate::rules) number: String,
    database: Arc<Database>,
    cached: RwLock<(u64, Option<SharedReader>)>,
}

impl Database {
    pub(super) fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            reader: Mutex::new(None),
            generation: AtomicU64::new(0),
            announced: AtomicBool::new(false),
        }
    }

    fn announce(&self) {
        if !self.announced.swap(true, Ordering::AcqRel) {
            let path = super::database_path(&self.directory, &["ASN.mmdb"])
                .unwrap_or_else(|_| self.directory.join("ASN.mmdb"));
            crate::logging::print(
                crate::config::LogLevel::Info,
                &format!("Load ASN file: {}", path.display()),
            );
        }
    }

    pub(super) fn select(
        self: &Arc<Self>,
        number: &str,
        load: impl Fn() -> Result<Vec<u8>, Box<dyn Error>>,
    ) -> Result<Asn, Box<dyn Error>> {
        let generation = self.generation.load(Ordering::Acquire);
        let reader = self.reader(Some(&load))?;
        Ok(Asn {
            number: number.to_owned(),
            database: Arc::clone(self),
            cached: RwLock::new((generation, Some(reader))),
        })
    }

    fn reader(&self, load: Option<Loader<'_>>) -> Result<SharedReader, Box<dyn Error>> {
        let mut reader = self.reader.lock().unwrap();
        if reader.is_none() {
            let contents = match load {
                Some(load) => load()?,
                None => read_database(&self.directory, &["ASN.mmdb"])?,
            };
            *reader = Some(Arc::new(Reader::from_source(contents)?));
        }
        Ok(Arc::clone(reader.as_ref().unwrap()))
    }

    pub(super) fn replace(
        &self,
        contents: Vec<u8>,
        save: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut reader = self.reader.lock().unwrap();
        // mihomo closes the open reader before overwriting, opening it first if needed.
        self.announce();
        save(&contents)?;
        *reader = Some(Arc::new(
            Reader::from_source(contents).map_err(io::Error::other)?,
        ));
        self.announced.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

impl Asn {
    fn current(&self) -> Option<SharedReader> {
        let generation = self.database.generation.load(Ordering::Acquire);
        {
            let cached = self.cached.read().unwrap();
            if cached.0 == generation {
                return cached.1.clone();
            }
        }
        let reader = self.database.reader(None).ok();
        *self.cached.write().unwrap() = (generation, reader.clone());
        reader
    }

    pub(in crate::rules) fn lookup(&self, address: IpAddr) -> Option<(String, String)> {
        let reader = self.current()?;
        self.database.announce();
        let record = reader.lookup(address.to_canonical()).ok();
        match reader.metadata.database_type.as_str() {
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => {
                let number = record
                    .as_ref()
                    .and_then(|record| {
                        record
                            .decode_path::<u32>(&[PathElement::Key("autonomous_system_number")])
                            .ok()
                            .flatten()
                    })
                    .unwrap_or_default();
                let organization = record
                    .as_ref()
                    .and_then(|record| {
                        record
                            .decode_path::<&str>(&[PathElement::Key(
                                "autonomous_system_organization",
                            )])
                            .ok()
                            .flatten()
                    })
                    .unwrap_or_default();
                Some((number.to_string(), organization.to_owned()))
            }
            "ipinfo generic_asn_free.mmdb" => {
                let record = record?;
                let value = record
                    .decode_path::<&str>(&[PathElement::Key("asn")])
                    .ok()
                    .flatten()?;
                let number = value.get(2..)?;
                let name = record
                    .decode_path::<&str>(&[PathElement::Key("name")])
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                Some((number.to_owned(), name.to_owned()))
            }
            _ => Some((String::new(), String::new())),
        }
    }
}
