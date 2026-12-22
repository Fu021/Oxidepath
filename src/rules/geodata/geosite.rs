use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    error::Error,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::dns::{domain::lower_simple, hosts::DomainSet};
use crate::go_regexp::Regex;

use super::{Fields, Loader, find_group, group_name, read_database};

pub(crate) struct GeoSites {
    directory: PathBuf,
    state: Mutex<State>,
    generation: AtomicU64,
    /// Matcher names already logged since the last database update, as
    /// mihomo's single-flight cache logs each name once.
    announced: Mutex<HashSet<String>>,
}

#[derive(Default)]
struct State {
    groups: HashMap<String, Vec<u8>>,
    matchers: HashMap<String, Arc<Domains>>,
}

pub struct GeoSite {
    pub(in crate::rules) payload: String,
    inverted: bool,
    name: String,
    attributes: Vec<String>,
    sites: Arc<GeoSites>,
    domains: RwLock<(u64, Option<Arc<Domains>>)>,
}

#[derive(Default)]
struct Domains {
    /// Entries kept after the attribute filter, mihomo's `records`.
    count: usize,
    names: DomainSet,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
}

impl GeoSites {
    pub(super) fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            state: Mutex::new(State::default()),
            generation: AtomicU64::new(0),
            announced: Mutex::default(),
        }
    }

    /// Logs `Load GeoSite rule` the first time a matcher name is loaded.
    pub(super) fn announce(&self, name: &str) {
        if self.announced.lock().unwrap().insert(name.to_owned()) {
            crate::logging::print(
                crate::config::LogLevel::Info,
                &format!("Load GeoSite rule: {name}"),
            );
        }
    }

    pub(super) fn select(
        self: &Arc<Self>,
        payload: &str,
        load: impl Fn() -> Result<Vec<u8>, Box<dyn Error>>,
    ) -> Result<GeoSite, Box<dyn Error>> {
        let (inverted, selector) = payload
            .strip_prefix('!')
            .map_or((false, payload), |value| (true, value));
        let selector = lower_simple(selector);
        let mut parts = selector.split('@').map(str::trim);
        let name = parts
            .next()
            .filter(|name| !name.is_empty())
            .ok_or("empty GeoSite name")?;
        let attributes: Vec<_> = parts
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        let generation = self.generation.load(Ordering::Acquire);
        let domains = self.domains(name, &attributes, Some((&load, &selector)))?;
        Ok(GeoSite {
            payload: payload.to_owned(),
            inverted,
            name: name.to_owned(),
            attributes,
            sites: Arc::clone(self),
            domains: RwLock::new((generation, Some(domains))),
        })
    }

    fn domains(
        &self,
        name: &str,
        attributes: &[String],
        load: Option<(Loader<'_>, &str)>,
    ) -> Result<Arc<Domains>, Box<dyn Error>> {
        // mihomo's matcher name: the list, then `@` and the attributes joined by commas.
        let key = if attributes.is_empty() {
            name.to_owned()
        } else {
            format!("{name}@{}", attributes.join(","))
        };
        let mut state = self.state.lock().unwrap();
        if let Some(domains) = state.matchers.get(&key) {
            return Ok(Arc::clone(domains));
        }
        let group = match state.groups.entry(name.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let contents = match load {
                    Some((load, _)) => load()?,
                    None => read_database(&self.directory, &["geosite.dat"])?,
                };
                let group = find_group(&contents, name)?
                    .ok_or_else(|| format!("GeoSite group {name:?} not found"))?;
                entry.insert(group.to_vec())
            }
        };
        self.announce(&key);
        let domains = Arc::new(Domains::compile_group(group, attributes)?);
        // mihomo 只在首次建立匹配器时检查属性选择器，`code` 为去掉 `!` 后的小写原文。
        if let Some((_, code)) = load {
            let warning = if attributes.is_empty() {
                code.contains('@')
                    .then(|| format!("empty attribute list: {code}"))
            } else {
                (domains.count == 0).then(|| format!("attribute match no rule: geosite: {code}"))
            };
            if let Some(warning) = warning {
                crate::logging::print(crate::config::LogLevel::Warning, &warning);
            }
        }
        state.matchers.insert(key, Arc::clone(&domains));
        Ok(domains)
    }

    pub(super) fn replace(&self, save: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        save()?;
        *state = State::default();
        self.announced.lock().unwrap().clear();
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

impl GeoSite {
    /// The number of domains in the list, logged when a rule is built.
    pub(crate) fn records(&self) -> usize {
        self.current().map_or(0, |domains| domains.count)
    }

    fn current(&self) -> Option<Arc<Domains>> {
        let generation = self.sites.generation.load(Ordering::Acquire);
        {
            let cached = self.domains.read().unwrap();
            if cached.0 == generation {
                return cached.1.clone();
            }
        }
        let domains = self.sites.domains(&self.name, &self.attributes, None).ok();
        *self.domains.write().unwrap() = (generation, domains.clone());
        domains
    }

    pub(crate) fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        let Some(domains) = self.current() else {
            return false;
        };
        let matches = domains.names.contains(host)
            || domains
                .keywords
                .iter()
                .any(|keyword| host.contains(keyword))
            || domains.regexes.iter().any(|regex| regex.is_match(host));
        matches != self.inverted
    }
}

pub(super) fn validate_group(group: &[u8]) -> Result<(), Box<dyn Error>> {
    Domains::compile_group(group, &[]).map(|_| ())
}

impl Domains {
    fn compile_group(entry: &[u8], attributes: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut domains = Self::default();
        let mut fields = Fields(entry);
        while let Some((tag, value)) = fields.next()? {
            if tag != 2 {
                continue;
            }
            let mut entry = Fields(value.bytes()?);
            let mut kind = 0;
            let mut domain = "";
            let mut keys = Vec::new();
            while let Some((tag, value)) = entry.next()? {
                match tag {
                    1 => kind = value.number()?,
                    2 => domain = value.text()?,
                    3 if !attributes.is_empty() => keys.push(group_name(value.bytes()?)?),
                    _ => {}
                }
            }
            if !attributes
                .iter()
                .all(|attribute| keys.iter().any(|key| lower_simple(key) == *attribute))
            {
                continue;
            }
            domains.count += 1;
            match kind {
                0 => domains.keywords.push(domain.to_owned()),
                1 => domains.regexes.push(Regex::new(domain)?),
                2 | 3 => {
                    let pattern = if kind == 2 {
                        format!("+.{domain}")
                    } else {
                        domain.to_owned()
                    };
                    if !domains.names.insert(&pattern) {
                        return Err(format!("invalid GeoSite domain {domain:?}").into());
                    }
                }
                _ => {}
            }
        }
        Ok(domains)
    }
}
