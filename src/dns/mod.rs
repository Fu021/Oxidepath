use std::{
    borrow::Cow,
    collections::HashMap,
    error::Error,
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME, svcb::SvcParamValue},
    },
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};
use ipnet::IpNet;
use lru::LruCache;
use serde::{Deserialize, Serialize};
use socket2::Type;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::{Semaphore, watch},
    time::timeout,
};

pub(crate) mod domain;
pub(crate) mod domain_set;
mod fake_ip_filter;
pub(crate) mod hosts;
pub(crate) mod legacy;
mod payload;
pub(crate) mod qtype;
mod trace;
mod upstream;

use crate::{
    config::{Config, LogLevel},
    inbound::tcp_options::TcpOptions,
    rules::RuleSources,
    runtime::{bind_marked_socket, bind_tcp_listener},
};
use fake_ip_filter::{Filter, FilterMode};
use hosts::{HostValue, Hosts};
pub(crate) use upstream::{ExcludedSystemServers, exclude_system_servers};
pub(crate) use upstream::{
    HttpServer as DohServer, QuicServer as DoqServer, TlsServer as DotServer, UpstreamWrapper,
    exchange_frame, first_response, parse_datagram, proxy_datagram_exchange,
};
use upstream::{RawFallbackFilter, RawPolicy, Upstreams};

#[cfg(unix)]
use libc::{EAFNOSUPPORT as NO_FAMILY, EPROTONOSUPPORT as NO_PROTOCOL};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    WSAEAFNOSUPPORT as NO_FAMILY, WSAEPROTONOSUPPORT as NO_PROTOCOL,
};

/// Whether the last applied `dns` section used `/etc/hosts`, which stays in force once a reload
/// disables that section.
static SYSTEM_HOSTS: AtomicBool = AtomicBool::new(false);

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Relayed queries end with their exchange, which has the margin to report its failure.
const RELAY_TIMEOUT: Duration = Duration::from_millis(5100);
const HIJACK_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Only the TCP relay (DNS policy and TUN hijack) limits incoming queries.
/// A listening DNS server accepts the entire u16 range, as do all replies.
const RELAY_QUERY_LIMIT: usize = 16 * 1024;
pub(crate) const HIJACK_UDP_LIMIT: u16 = 2048;
const MAX_DNS_PACKET: usize = u16::MAX as usize;
const RESPONSE_EDNS_SIZE: u16 = 1232;
const HOSTS_TTL: u32 = 10;
pub(crate) const MAX_CONCURRENT: usize = 128;

tokio::task_local! {
    static PROXY_LOOKUPS: Vec<Query>;
}

#[derive(Default)]
enum EnhancedMode {
    Normal,
    #[default]
    RedirHost,
    FakeIp,
}

crate::config::case_insensitive!(EnhancedMode "invalid mode" {
    "normal" => Normal,
    "redir-host" => RedirHost,
    "fake-ip" => FakeIp,
});

#[derive(Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawDnsConfig {
    enable: bool,
    prefer_h3: bool,
    listen: String,
    listen_routing_mark: i64,
    ipv6: bool,
    ipv6_timeout: u64,
    use_hosts: bool,
    use_system_hosts: bool,
    respect_rules: bool,
    enhanced_mode: EnhancedMode,
    nameserver: Vec<String>,
    direct_nameserver: Vec<String>,
    direct_nameserver_follow_policy: bool,
    proxy_server_nameserver: Vec<String>,
    default_nameserver: Vec<String>,
    nameserver_policy: Option<RawPolicy>,
    proxy_server_nameserver_policy: Option<RawPolicy>,
    fallback: Vec<String>,
    fallback_filter: RawFallbackFilter,
    fallback_lazy_query: bool,
    #[serde(rename = "cache-algorithm")]
    _cache_algorithm: String,
    cache_max_size: i64,
    fake_ip_range: String,
    fake_ip_range6: String,
    fake_ip_filter: Vec<String>,
    fake_ip_filter_mode: FilterMode,
    fake_ip_ttl: i32,
    fake_ip_disable_mapping: bool,
}

impl Default for RawDnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            prefer_h3: false,
            listen: String::new(),
            listen_routing_mark: 0,
            ipv6: false,
            ipv6_timeout: 100,
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            enhanced_mode: EnhancedMode::default(),
            nameserver: ["https://doh.pub/dns-query", "tls://223.5.5.5:853"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
            proxy_server_nameserver: Vec::new(),
            default_nameserver: ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            nameserver_policy: None,
            proxy_server_nameserver_policy: None,
            fallback: Vec::new(),
            fallback_filter: RawFallbackFilter::default(),
            fallback_lazy_query: false,
            _cache_algorithm: String::new(),
            cache_max_size: 4096,
            fake_ip_range: "198.18.0.1/16".to_owned(),
            fake_ip_range6: String::new(),
            fake_ip_filter: [
                "dns.msftncsi.com",
                "www.msftncsi.com",
                "www.msftconnecttest.com",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            fake_ip_filter_mode: FilterMode::default(),
            fake_ip_ttl: 1,
            fake_ip_disable_mapping: false,
        }
    }
}

pub struct DnsConfig {
    pub(crate) listen: Option<ListenAddress>,
    /// Logged on every apply, as mihomo retries an address it failed to serve on.
    pub(crate) listen_errors: Vec<String>,
    pub(crate) listen_routing_mark: u32,
    ipv6: bool,
    ipv6_timeout: Duration,
    use_hosts: bool,
    upstreams: Upstreams,
    cache_max_size: NonZeroUsize,
    map_hosts: bool,
    /// Whether answers from upstream servers are remembered for reverse lookups. mihomo
    /// v1.19.35 skips this in fake-ip mode with `fake-ip-disable-mapping`.
    map_answers: bool,
    fake_ip: Option<FakeIpConfig>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ListenAddress {
    pub address: SocketAddr,
    pub(crate) requested: String,
}

impl ListenAddress {
    /// Returns the address to serve on, or the error lines mihomo logs when it cannot.
    fn parse(requested: String) -> Result<Option<Self>, Vec<String>> {
        if requested.is_empty() {
            return Ok(None);
        }
        let (_, port) = crate::logging::go_split_host_port(&requested)
            .map_err(|error| vec![format!("Start DNS server error: {error}")])?;
        if port.is_empty() || port == "0" {
            return Ok(None);
        }
        if !crate::logging::go_port_valid(port) {
            return Err(["UDP", "TCP"]
                .into_iter()
                .map(|network| {
                    format!(
                        "Start DNS server({network}) error: listen {}: address {port}: invalid port",
                        network.to_ascii_lowercase()
                    )
                })
                .collect());
        }
        Ok(Self::resolve(requested))
    }

    fn resolve(requested: String) -> Option<Self> {
        let (host, port) = requested.rsplit_once(':')?;
        let port = port.parse::<u16>().ok().filter(|&port| port != 0)?;
        let address = match host {
            "" | "0.0.0.0" => (Ipv6Addr::UNSPECIFIED, port).into(),
            "localhost" => (Ipv4Addr::LOCALHOST, port).into(),
            _ => requested.parse().ok()?,
        };
        Some(Self { address, requested })
    }

    fn bind<T>(&self, bind: impl Fn(SocketAddr) -> io::Result<T>) -> io::Result<T> {
        let error = match bind(self.address) {
            Ok(listener) => return Ok(listener),
            Err(error) => error,
        };
        let unavailable = matches!(
            error.kind(),
            io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
        ) || matches!(error.raw_os_error(), Some(NO_FAMILY | NO_PROTOCOL));
        if self.address.is_ipv6() && self.address.ip().is_unspecified() && unavailable {
            bind((Ipv4Addr::UNSPECIFIED, self.address.port()).into())
        } else {
            Err(error)
        }
    }

    pub(crate) fn bind_tcp(&self, mark: u32, options: TcpOptions) -> io::Result<TcpListener> {
        self.bind(|address| bind_tcp_listener(address, mark, options))
    }

    pub(crate) fn bind_udp(&self, mark: u32, options: TcpOptions) -> io::Result<UdpSocket> {
        let udp = self.bind(|address| bind_marked_socket(address, Type::DGRAM, mark, options))?;
        UdpSocket::from_std(udp.into())
    }
}

struct FakeIpConfig {
    ipv4: Option<IpNet>,
    ipv6: Option<IpNet>,
    filter: Filter,
    ttl: u32,
    store_ipv4: Option<PathBuf>,
    store_ipv6: Option<PathBuf>,
}

impl RawDnsConfig {
    pub(crate) fn clear_fake_ip_range6(&mut self) {
        self.fake_ip_range6.clear();
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enable
    }

    pub(crate) fn listen_text(&self) -> &str {
        &self.listen
    }

    pub(super) fn resolved_cache_max_size(&self) -> NonZeroUsize {
        usize::try_from(self.cache_max_size)
            .ok()
            .and_then(NonZeroUsize::new)
            .unwrap_or_else(|| NonZeroUsize::new(4096).unwrap())
    }

    pub(super) fn resolved_ipv6_timeout(&self) -> Duration {
        Duration::from_millis(if self.ipv6_timeout == 0 {
            100
        } else {
            self.ipv6_timeout
        })
    }

    pub(crate) fn tun_address(&self) -> Result<std::net::Ipv4Addr, String> {
        match self.fake_ip_range.parse::<IpNet>() {
            Ok(IpNet::V4(network)) => Ok(network.addr()),
            _ => Err("TUN requires an IPv4 fake-ip-range".into()),
        }
    }

    pub fn use_system_hosts(&self) -> bool {
        let wanted = if self.enable {
            self.use_system_hosts
        } else {
            SYSTEM_HOSTS.load(Ordering::Relaxed)
        };
        wanted
            && !std::env::var("DISABLE_SYSTEM_HOSTS").is_ok_and(|value| {
                matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
            })
    }

    pub(crate) fn parse(
        mut self,
        ipv6: bool,
        sources: RuleSources<'_>,
        directory: &Path,
        store_fake_ip: bool,
        hosts: Arc<Hosts>,
    ) -> Result<Option<DnsConfig>, Box<dyn Error>> {
        if !self.enable {
            return Ok(None);
        }
        let (listen, listen_errors) = match ListenAddress::parse(std::mem::take(&mut self.listen)) {
            Ok(listen) => (listen, Vec::new()),
            Err(errors) => (None, errors),
        };
        let skipped_fallback = (matches!(self.enhanced_mode, EnhancedMode::FakeIp)
            && !matches!(self.fake_ip_filter_mode, FilterMode::Rule))
        .then(|| self.fallback.clone());
        let mut upstreams = Upstreams::parse(
            &mut self,
            sources,
            listen.as_ref().map(|listen| listen.address),
            ipv6,
            hosts,
        )?;
        let cache_max_size = self.resolved_cache_max_size();
        let ipv6_timeout = self.resolved_ipv6_timeout();
        let fake_ip = if matches!(self.enhanced_mode, EnhancedMode::FakeIp) {
            let ipv4 = parse_fake_range(&self.fake_ip_range, true)?;
            let ipv6 = parse_fake_range(&self.fake_ip_range6, false)?;
            if ipv4.is_none() && ipv6.is_none() {
                return Err("fake-ip mode requires at least one address range".into());
            }
            let seed = skipped_fallback
                .map(|values| upstream::fake_ip_seed(&values))
                .unwrap_or_default();
            Some(FakeIpConfig {
                ipv4,
                ipv6,
                filter: Filter::parse(
                    std::mem::take(&mut self.fake_ip_filter_mode),
                    std::mem::take(&mut self.fake_ip_filter),
                    seed,
                    sources,
                )?,
                ttl: self.fake_ip_ttl.max(1) as u32,
                store_ipv4: store_fake_ip.then(|| directory.join("oxidepath-fakeip.json")),
                store_ipv6: store_fake_ip.then(|| directory.join("oxidepath-fakeip6.json")),
            })
        } else {
            None
        };
        upstreams.parse_fallback(&mut self, sources.geodata)?;
        Ok(Some(DnsConfig {
            listen,
            listen_errors,
            listen_routing_mark: self.listen_routing_mark as u32,
            ipv6: self.ipv6 && ipv6,
            ipv6_timeout,
            use_hosts: self.use_hosts,
            upstreams,
            cache_max_size,
            map_hosts: !matches!(self.enhanced_mode, EnhancedMode::Normal),
            map_answers: match self.enhanced_mode {
                EnhancedMode::Normal => false,
                EnhancedMode::FakeIp => !self.fake_ip_disable_mapping,
                _ => true,
            },
            fake_ip,
        }))
    }
}

fn parse_fake_range(value: &str, ipv4: bool) -> Result<Option<IpNet>, Box<dyn Error>> {
    if value.is_empty() {
        return Ok(None);
    }
    let network: IpNet = value.parse()?;
    if matches!(network, IpNet::V4(_)) != ipv4 {
        return Err("fake-ip range has the wrong address family".into());
    }
    let bits = if ipv4 { 32 } else { 128 };
    if network.prefix_len() > bits - 3 {
        return Err("fake-ip range has no usable addresses".into());
    }
    Ok(Some(network.trunc()))
}

#[derive(Serialize, Deserialize)]
struct StoredFakePool<'a> {
    /// Absent after importing a mihomo cache that never saved its offset.
    #[serde(default)]
    offset: Option<IpAddr>,
    cycle: bool,
    entries: Cow<'a, HashMap<String, IpAddr>>,
}

#[derive(Clone)]
enum FakeStorage {
    Memory(LruCache<String, IpAddr>),
    Persistent {
        /// `None` once a reload hands the file to the next pool.
        path: Option<PathBuf>,
        hosts: HashMap<String, IpAddr>,
        /// Whether the file lacks a change.
        changed: bool,
        /// Whether a task is writing the file.
        saving: bool,
    },
}

impl FakeStorage {
    fn get(&mut self, name: &str) -> Option<IpAddr> {
        match self {
            Self::Memory(hosts) => hosts.get(name).copied(),
            Self::Persistent { hosts, .. } => hosts.get(name).copied(),
        }
    }

    fn touch(&mut self, name: &str) {
        if let Self::Memory(hosts) = self {
            hosts.get(name);
        }
    }

    fn insert(&mut self, name: String, ip: IpAddr) -> Option<IpAddr> {
        match self {
            Self::Memory(hosts) => hosts.push(name, ip).map(|(_, old)| old),
            Self::Persistent { hosts, .. } => hosts.insert(name, ip),
        }
    }

    fn remove(&mut self, name: &str) {
        match self {
            Self::Memory(hosts) => {
                hosts.pop(name);
            }
            Self::Persistent { hosts, .. } => {
                hosts.remove(name);
            }
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Memory(hosts) => hosts.clear(),
            Self::Persistent { hosts, .. } => hosts.clear(),
        }
    }
}

#[derive(Clone)]
struct FakePool {
    network: IpNet,
    first: u128,
    last: u128,
    offset: u128,
    cycle: bool,
    storage: FakeStorage,
    reverse: HashMap<IpAddr, String>,
}

impl FakePool {
    fn new(network: IpNet, store: Option<PathBuf>, warn: bool) -> Self {
        let first = ip_number(network.network()) + 4;
        let last = match network {
            IpNet::V4(network) => u128::from(u32::from(network.broadcast())),
            IpNet::V6(network) => u128::from(network.broadcast()),
        };
        let storage = match store {
            Some(path) => FakeStorage::Persistent {
                path: Some(path),
                hosts: HashMap::new(),
                changed: false,
                saving: false,
            },
            None => FakeStorage::Memory(LruCache::new(NonZeroUsize::new(1000).unwrap())),
        };
        let mut pool = Self {
            network,
            first,
            last,
            offset: first - 1,
            cycle: false,
            storage,
            reverse: HashMap::new(),
        };
        pool.restore(warn);
        pool
    }

    fn restore(&mut self, warn: bool) {
        let FakeStorage::Persistent {
            path: Some(path),
            hosts,
            ..
        } = &mut self.storage
        else {
            return;
        };
        let file = match fs::File::open(&*path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                if warn {
                    read_failed(path, &error);
                }
                let _ = remove_file(path);
                return;
            }
        };
        let stored: StoredFakePool = match serde_json::from_reader(io::BufReader::new(file)) {
            Ok(stored) => stored,
            Err(error) => {
                if warn {
                    read_failed(path, &error);
                }
                let _ = remove_file(path);
                return;
            }
        };
        let offset_number = stored.offset.map_or(self.first - 1, ip_number);
        // Without a saved offset, mihomo starts over if the first address is taken.
        let unsaved_conflict = stored.offset.is_none()
            && stored
                .entries
                .values()
                .any(|ip| ip_number(*ip) == self.first);
        if unsaved_conflict
            || stored
                .offset
                .is_some_and(|offset| !self.network.contains(&offset))
            || offset_number < self.first - 1
            || offset_number >= self.last
        {
            let _ = remove_file(path);
            return;
        }
        self.offset = offset_number;
        self.cycle = stored.cycle;
        for (host, ip) in stored.entries.into_owned() {
            if !self.network.contains(&ip) {
                continue;
            }
            let number = ip_number(ip);
            if number < self.first || number >= self.last {
                continue;
            }
            let host = host.to_ascii_lowercase();
            if let Some(previous) = self.reverse.insert(ip, host.clone()) {
                hosts.remove(&previous);
            }
            if let Some(old_ip) = hosts.insert(host, ip)
                && old_ip != ip
            {
                self.reverse.remove(&old_ip);
            }
        }
    }

    fn mark_changed(&mut self) {
        if let FakeStorage::Persistent { changed, .. } = &mut self.storage {
            *changed = true;
        }
    }

    /// Takes the contents of the file if it lacks a change.
    fn take_changes(&mut self) -> Option<(PathBuf, Vec<u8>)> {
        let offset = number_ip(self.network, self.offset);
        let FakeStorage::Persistent {
            path,
            hosts,
            changed,
            ..
        } = &mut self.storage
        else {
            return None;
        };
        if !std::mem::take(changed) {
            return None;
        }
        let path = path.clone()?;
        let mut contents = serde_json::to_vec(&StoredFakePool {
            offset: Some(offset),
            cycle: self.cycle,
            entries: Cow::Borrowed(hosts),
        })
        .unwrap();
        contents.push(b'\n');
        Some((path, contents))
    }

    /// Whether a task has to be started to write the file.
    fn begin_saving(&mut self) -> bool {
        match &mut self.storage {
            FakeStorage::Persistent {
                changed: true,
                saving,
                ..
            } => !std::mem::replace(saving, true),
            _ => false,
        }
    }

    /// Returns whether there is nothing left to write.
    fn end_saving(&mut self) -> bool {
        match &mut self.storage {
            FakeStorage::Persistent { changed: true, .. } => false,
            FakeStorage::Persistent { saving, .. } => {
                *saving = false;
                true
            }
            FakeStorage::Memory(_) => true,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let FakeStorage::Persistent {
            path: Some(path), ..
        } = &self.storage
        {
            remove_file(path)?;
        }
        self.storage.clear();
        self.reverse.clear();
        self.offset = self.first - 1;
        self.cycle = false;
        if let FakeStorage::Persistent { changed, .. } = &mut self.storage {
            *changed = false;
        }
        Ok(())
    }

    fn inherit(&mut self, previous: &mut FakePool) {
        let same = self.first == previous.first && self.last == previous.last;
        match (&mut self.storage, &mut previous.storage) {
            (FakeStorage::Memory(current), FakeStorage::Memory(old)) if same => {
                *current = old.clone();
                self.reverse.clone_from(&previous.reverse);
            }
            (
                FakeStorage::Persistent { hosts, changed, .. },
                FakeStorage::Persistent {
                    hosts: old,
                    changed: unsaved,
                    path,
                    ..
                },
            ) => {
                *path = None;
                if same {
                    hosts.clone_from(old);
                    self.reverse.clone_from(&previous.reverse);
                    *changed = *unsaved;
                }
            }
            (FakeStorage::Persistent { changed, .. }, FakeStorage::Memory(_)) if same => {
                *changed |= self.offset != previous.offset || self.cycle != previous.cycle;
            }
            _ => {}
        }
        if same {
            self.offset = previous.offset;
            self.cycle = previous.cycle;
        }
    }

    fn address(&mut self, name: &str) -> IpAddr {
        let name = name.to_ascii_lowercase();
        if let Some(ip) = self.storage.get(&name) {
            return ip;
        }
        self.offset += 1;
        if self.offset >= self.last {
            self.cycle = true;
            self.offset = self.first;
        }
        let ip = number_ip(self.network, self.offset);
        if (self.cycle || self.reverse.contains_key(&ip))
            && let Some(previous) = self.reverse.remove(&ip)
        {
            self.storage.remove(&previous);
        }
        if let Some(old_ip) = self.storage.insert(name.clone(), ip) {
            self.reverse.remove(&old_ip);
        }
        self.reverse.insert(ip, name);
        self.mark_changed();
        ip
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.network.contains(&ip)
            && ip_number(ip) != ip_number(self.network.network()) + 1
            && ip_number(ip) != self.last
    }
}

fn ip_number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn number_ip(network: IpNet, number: u128) -> IpAddr {
    match network {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::from(number as u32)),
        IpNet::V6(_) => IpAddr::V6(Ipv6Addr::from(number)),
    }
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// An unreadable fake-IP cache is discarded, as mihomo replaces an invalid cache file.
fn read_failed(path: &Path, error: &dyn std::fmt::Display) {
    crate::logging::print(
        LogLevel::Warning,
        &format!(
            "[CacheFile] read cache from {} failed: {error}",
            path.display()
        ),
    );
}

/// Held while a fake-IP file is written, so that an older copy never replaces a newer one.
static FAKE_FILES: Mutex<()> = Mutex::new(());

/// Writes the unsaved changes of a pool and returns the size of the file. The pool stays
/// usable while the disk is busy.
fn save_fake_pool(pool: &Mutex<FakePool>, warn: bool) -> usize {
    let _files = FAKE_FILES.lock().unwrap();
    let Some((path, contents)) = pool.lock().unwrap().take_changes() else {
        return 0;
    };
    if let Err(error) = write_fake_pool(&path, &contents)
        && warn
    {
        crate::logging::print(
            LogLevel::Warning,
            &format!(
                "[CacheFile] write cache to {} failed: {error}",
                path.display()
            ),
        );
    }
    contents.len()
}

fn write_fake_pool(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::files::create_dir_all(directory)?;
    let mut file = crate::files::temporary_for(path, crate::files::FILE_MODE)?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Writes a changed pool right away, then combines further changes. The file is rewritten as
/// a whole, so a larger one waits longer.
fn save_fake_pool_later(pool: &Arc<Mutex<FakePool>>, warn: bool) {
    let pool = Arc::clone(pool);
    tokio::spawn(async move {
        loop {
            let saved = Arc::clone(&pool);
            let size = tokio::task::spawn_blocking(move || save_fake_pool(&saved, warn))
                .await
                .unwrap_or_default();
            let wait = Duration::from_secs((1 + size as u64 / (64 * 1024)).min(30));
            tokio::time::sleep(wait).await;
            if pool.lock().unwrap().end_saving() {
                return;
            }
        }
    });
}

/// mihomo keys its message cache by `Question.String()`: the owner name as written, the
/// class and the type. Header bits and EDNS options of the request are not part of the key.
#[derive(Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    name: String,
    kind: RecordType,
    class: DNSClass,
}

/// Cached answers of one resolver, and the exchanges its callers currently share.
pub(crate) struct QueryCache(Arc<Mutex<Queries>>);

struct Queries {
    answers: LruCache<CacheKey, Cached>,
    flights: HashMap<CacheKey, Flight>,
    /// 清空前的查询仍要应答原来的调用者，但不能再影响新查询和缓存。
    generation: u64,
}

type Outcome = Option<Result<Message, (io::ErrorKind, String)>>;

struct Flight {
    outcome: watch::Receiver<Outcome>,
    shared: bool,
}

impl QueryCache {
    pub(crate) fn new(capacity: NonZeroUsize) -> Self {
        Self(Arc::new(Mutex::new(Queries {
            answers: LruCache::new(capacity),
            flights: HashMap::new(),
            generation: 0,
        })))
    }

    fn clear(&self) {
        let mut queries = self.0.lock().unwrap();
        queries.answers.clear();
        queries.flights.clear();
        queries.generation = queries.generation.wrapping_add(1);
    }

    /// Answers from the cache or exchanges the request. Callers asking the same question share
    /// one exchange, and an expired answer is returned while the exchange runs in the background.
    pub(crate) async fn query<Exchange>(
        &self,
        request: &Message,
        exchange: impl Fn(Arc<Message>) -> Exchange + Send + 'static,
    ) -> io::Result<Message>
    where
        Exchange: Future<Output = io::Result<Message>> + Send + 'static,
    {
        let question = &request.queries[0];
        let key = CacheKey {
            name: question.name.to_ascii(),
            kind: question.query_type,
            class: question.query_class,
        };
        // A concurrent exchange can finish between checking the cache and
        // joining its flight. Do both under one lock, then unlock before
        // dispatching any work, logging or waiting for the response.
        let mut flight = {
            let mut queries = self.0.lock().unwrap();
            if let Some(entry) = queries.answers.get(&key) {
                let elapsed = entry.stored.elapsed();
                let response = entry.response(elapsed);
                let lifetime = entry.lifetime;
                if elapsed >= lifetime {
                    self.join(queries, key, request, exchange);
                } else {
                    drop(queries);
                }
                crate::logging::log(LogLevel::Debug, || {
                    let expire = chrono::Local::now()
                        + chrono::TimeDelta::from_std(lifetime).unwrap_or_default()
                        - chrono::TimeDelta::from_std(elapsed).unwrap_or_default();
                    format!(
                        "[DNS] cache hit {} --> {}, expire at {}",
                        trace::domain(request),
                        trace::summary(&response),
                        expire.format("%Y-%m-%d %H:%M:%S")
                    )
                });
                return Ok(response);
            }
            self.join(queries, key, request, exchange)
        };
        let outcome = flight.wait_for(Option::is_some).await;
        match outcome.ok().and_then(|outcome| outcome.clone()) {
            Some(Ok(response)) => Ok(response),
            Some(Err((kind, message))) => Err(io::Error::new(kind, message)),
            None => Err(ip_not_found()),
        }
    }

    /// Joins the running exchange of a question or starts one, which finishes even without its
    /// caller. Like mihomo's resolver, a failure nobody else waited for is retried once.
    fn join<Exchange>(
        &self,
        mut queries: MutexGuard<'_, Queries>,
        key: CacheKey,
        request: &Message,
        exchange: impl Fn(Arc<Message>) -> Exchange + Send + 'static,
    ) -> watch::Receiver<Outcome>
    where
        Exchange: Future<Output = io::Result<Message>> + Send + 'static,
    {
        // A closed channel is left by an exchange that panicked.
        if let Some(flight) = queries.flights.get_mut(&key)
            && flight.outcome.has_changed().is_ok()
        {
            flight.shared = true;
            return flight.outcome.clone();
        }
        let generation = queries.generation;
        let (mut sender, outcome) = queries.start(&key);
        drop(queries);
        let queries = Arc::clone(&self.0);
        // Keep one request for both attempts. Construct a second exchange only
        // on an unshared failure, instead of holding it through every lookup.
        let request = Arc::new(request.clone());
        let chain = PROXY_LOOKUPS.try_with(Clone::clone).unwrap_or_default();
        tokio::spawn(PROXY_LOOKUPS.scope(chain, async move {
            let mut retried = false;
            loop {
                let result = exchange(Arc::clone(&request)).await;
                let next = {
                    let mut queries = queries.lock().unwrap();
                    if queries.generation != generation {
                        None
                    } else {
                        let shared = queries
                            .flights
                            .remove(&key)
                            .is_some_and(|flight| flight.shared);
                        if let Ok(response) = &result {
                            queries.store(&key, response);
                        }
                        (result.is_err() && !shared && !retried).then(|| queries.start(&key).0)
                    }
                };
                sender.send_replace(Some(
                    result.map_err(|error| (error.kind(), error.to_string())),
                ));
                let Some(next) = next else {
                    return;
                };
                retried = true;
                sender = next;
            }
        }));
        outcome
    }
}

impl Queries {
    fn start(&mut self, key: &CacheKey) -> (watch::Sender<Outcome>, watch::Receiver<Outcome>) {
        let (sender, outcome) = watch::channel(None);
        self.flights.insert(
            key.clone(),
            Flight {
                outcome: outcome.clone(),
                shared: false,
            },
        );
        (sender, outcome)
    }

    fn store(&mut self, key: &CacheKey, response: &Message) {
        if key.kind == RecordType::TXT && key.name.starts_with("_acme-challenge.") {
            crate::logging::log(LogLevel::Debug, || {
                format!(
                    "[DNS] dns cache ignored because of acme challenge for: {}",
                    key.name
                )
            });
        } else if let Some(entry) = Cached::new(response) {
            self.answers.put(key.clone(), entry);
        }
    }
}

struct Cached {
    response: Message,
    stored: Instant,
    lifetime: Duration,
}

impl Cached {
    fn new(response: &Message) -> Option<Self> {
        let ttl = response.all_sections().map(|record| record.ttl).min()?;
        (!response.metadata.truncation && ttl > 0).then(|| {
            // OPT is a per-hop record: fresh answers pass the upstream one through, cached
            // answers drop it.
            let mut response = response.clone();
            response.edns = None;
            Self {
                response,
                stored: Instant::now(),
                lifetime: Duration::from_secs(u64::from(ttl)),
            }
        })
    }

    fn response(&self, elapsed: Duration) -> Message {
        let remaining = self
            .lifetime
            .checked_sub(elapsed)
            .filter(|ttl| !ttl.is_zero());
        let mut response = self.response.clone();
        for record in response
            .answers
            .iter_mut()
            .chain(&mut response.authorities)
            .chain(&mut response.additionals)
        {
            record.ttl = remaining.map_or(1, |ttl| {
                let elapsed = (self.lifetime.as_secs() - ttl.as_secs()) as u32;
                record.ttl.saturating_sub(elapsed).max(1)
            });
        }
        response
    }
}

pub struct Resolver {
    config: Arc<Config>,
    weak: Weak<Self>,
    cache: QueryCache,
    direct_cache: Option<QueryCache>,
    proxy_cache: Option<QueryCache>,
    // Reverse lookups follow the enhancer's 4096-entry LRU, independently of
    // the response TTL. A client can keep using an address after its DNS query
    // has expired. A later answer for that address replaces the old rule key.
    mapping: Option<Mutex<LruCache<IpAddr, String>>>,
    fake_ipv4: Option<Arc<Mutex<FakePool>>>,
    fake_ipv6: Option<Arc<Mutex<FakePool>>>,
}

pub enum MappedHost {
    Real(String),
    Fake(String),
}

#[derive(Clone, Copy)]
pub(crate) enum Lookup {
    Default,
    Direct,
    Proxy,
}

impl Resolver {
    pub fn new(config: &Arc<Config>, warn: bool) -> Option<Arc<Self>> {
        let dns = config.dns.as_ref()?;
        dns.upstreams.log_clients();
        SYSTEM_HOSTS.store(config.hosts.uses_system(), Ordering::Relaxed);
        Some(Arc::new_cyclic(|weak| {
            dns.upstreams.bind_resolver(weak.clone());
            Self {
                config: Arc::clone(config),
                weak: weak.clone(),
                cache: QueryCache::new(dns.cache_max_size),
                direct_cache: dns
                    .upstreams
                    .has_direct_servers()
                    .then(|| QueryCache::new(dns.cache_max_size)),
                proxy_cache: dns
                    .upstreams
                    .has_proxy_servers()
                    .then(|| QueryCache::new(dns.cache_max_size)),
                mapping: dns
                    .map_hosts
                    .then(|| Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap()))),
                fake_ipv4: dns
                    .fake_ip
                    .as_ref()
                    .and_then(|fake| {
                        fake.ipv4
                            .map(|network| FakePool::new(network, fake.store_ipv4.clone(), warn))
                    })
                    .map(|pool| Arc::new(Mutex::new(pool))),
                fake_ipv6: dns
                    .fake_ip
                    .as_ref()
                    .filter(|_| dns.ipv6)
                    .and_then(|fake| {
                        fake.ipv6
                            .map(|network| FakePool::new(network, fake.store_ipv6.clone(), warn))
                    })
                    .map(|pool| Arc::new(Mutex::new(pool))),
            }
        }))
    }

    pub fn inherit(&self, previous: &Resolver, warn: bool) {
        if let (Some(current), Some(previous)) = (&self.mapping, &previous.mapping) {
            *current.lock().unwrap() = previous.lock().unwrap().clone();
        }
        for (current, previous) in [
            (&self.fake_ipv4, &previous.fake_ipv4),
            (&self.fake_ipv6, &previous.fake_ipv6),
        ] {
            if let (Some(current), Some(previous)) = (current, previous) {
                let mut pool = current.lock().unwrap();
                pool.inherit(&mut previous.lock().unwrap());
                if pool.begin_saving() {
                    save_fake_pool_later(current, warn);
                }
            }
        }
    }

    /// Writes the fake-IP changes that still wait for the disk.
    pub fn save_fake_ip(&self, warn: bool) {
        for pool in [&self.fake_ipv4, &self.fake_ipv6].into_iter().flatten() {
            save_fake_pool(pool, warn);
        }
    }

    pub fn flush_fake_ip(&self) -> io::Result<()> {
        let _files = FAKE_FILES.lock().unwrap();
        if let Some(pool) = &self.fake_ipv4 {
            pool.lock().unwrap().flush()?;
        }
        if let Some(pool) = &self.fake_ipv6 {
            pool.lock().unwrap().flush()?;
        }
        Ok(())
    }

    pub fn clear_cache(&self, config: &DnsConfig) {
        self.cache.clear();
        if let Some(cache) = &self.direct_cache {
            cache.clear();
        }
        if let Some(cache) = &self.proxy_cache {
            cache.clear();
        }
        config.upstreams.clear_cache();
    }

    /// ICMP uses the entire fake-IP pool, including unallocated addresses. A ping must
    /// not refresh the reverse-lookup entry or require a prior DNS query.
    pub(crate) fn is_fake_ip(&self, ip: IpAddr) -> bool {
        let pool = if ip.is_ipv4() {
            &self.fake_ipv4
        } else {
            &self.fake_ipv6
        };
        pool.as_ref()
            .is_some_and(|pool| pool.lock().unwrap().contains(ip))
    }

    pub fn recover_host(&self, ip: IpAddr) -> io::Result<Option<MappedHost>> {
        let pool = if ip.is_ipv4() {
            self.fake_ipv4.as_ref()
        } else {
            self.fake_ipv6.as_ref()
        };
        if let Some(pool) = pool {
            let mut pool = pool.lock().unwrap();
            if pool.contains(ip) {
                let name = pool.reverse.get(&ip).cloned().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("fake DNS record {ip} missing"),
                    )
                })?;
                pool.storage.touch(&name);
                return Ok(Some(MappedHost::Fake(name)));
            }
        }
        let Some(mapping) = &self.mapping else {
            return Ok(None);
        };
        let name = mapping.lock().unwrap().get(&ip).cloned();
        Ok(name.map(MappedHost::Real))
    }

    fn remember(&self, name: &str, records: &[Record], static_hosts: bool) {
        let Some(mapping) = &self.mapping else {
            return;
        };
        let mut mapping = mapping.lock().unwrap();
        for record in records {
            let Some(ip) = record_ip(record) else {
                continue;
            };
            if static_hosts || is_unicast(ip) {
                mapping.put(ip, name.to_owned());
            }
        }
    }

    pub async fn lookup(&self, host: &str, ipv6: bool, lookup: Lookup) -> io::Result<Vec<IpAddr>> {
        let ipv6_timeout = self
            .config
            .dns
            .as_ref()
            .map_or(Duration::from_millis(100), |dns| dns.ipv6_timeout);
        if let Some(resolver) = self.weak.upgrade() {
            let chain = matches!(lookup, Lookup::Proxy)
                .then(|| PROXY_LOOKUPS.try_with(Clone::clone).ok())
                .flatten();
            return lookup_addresses_with(host, ipv6, ipv6_timeout, move |request| {
                let resolver = Arc::clone(&resolver);
                let chain = chain.clone();
                async move {
                    if let Some(chain) = chain {
                        PROXY_LOOKUPS
                            .scope(
                                chain,
                                async move { resolver.forward(&request, lookup).await },
                            )
                            .await
                    } else {
                        resolver.forward(&request, lookup).await
                    }
                }
            })
            .await;
        }
        lookup_addresses(host, ipv6, |request| async move {
            self.forward(&request, lookup).await
        })
        .await
    }

    pub(crate) async fn query(&self, name: Name, kind: RecordType) -> io::Result<Message> {
        self.forward(&lookup_query(name, kind), Lookup::Default)
            .await
            .map_err(within_deadline)
    }

    fn forward<'a>(
        &'a self,
        request: &'a Message,
        lookup: Lookup,
    ) -> BoxFuture<'a, io::Result<Message>> {
        async move {
            let response = self.forward_query(request, lookup);
            if matches!(lookup, Lookup::Proxy) {
                let mut chain = PROXY_LOOKUPS.try_with(Clone::clone).unwrap_or_default();
                let query = &request.queries[0];
                if chain.contains(query) {
                    return Err(ip_not_found());
                }
                chain.push(query.clone());
                PROXY_LOOKUPS.scope(chain, response).await
            } else {
                response.await
            }
        }
        .boxed()
    }

    async fn forward_query(&self, request: &Message, lookup: Lookup) -> io::Result<Message> {
        let resolver = self.weak.upgrade().ok_or_else(ip_not_found)?;
        let (cache, lookup) = match (lookup, &self.direct_cache, &self.proxy_cache) {
            (Lookup::Direct, Some(cache), _) => (cache, Lookup::Direct),
            (Lookup::Proxy, _, Some(cache)) => (cache, Lookup::Proxy),
            _ => (&self.cache, Lookup::Default),
        };
        cache
            .query(request, move |request| {
                let resolver = Arc::clone(&resolver);
                async move {
                    let dns = resolver.config.dns.as_ref().ok_or_else(ip_not_found)?;
                    let upstreams = &dns.upstreams;
                    match lookup {
                        Lookup::Direct => upstreams.query_direct(&request, &resolver).await,
                        Lookup::Proxy => upstreams.query_proxy(&request, &resolver).await,
                        Lookup::Default => upstreams.query(&request, &resolver).await,
                    }
                }
            })
            .await
    }

    async fn respond(
        &self,
        packet: &[u8],
        config: &Config,
        udp_limit: Option<u16>,
        listener: bool,
    ) -> Option<Vec<u8>> {
        if listener && let Err(reply) = screen_header(packet) {
            return reply;
        }
        let request = if listener {
            match parse_request(packet) {
                Ok(mut request) => {
                    payload::keep(packet, &mut request);
                    request
                }
                Err(reply) => return Some(reply),
            }
        } else {
            let mut request = parse_relayed(packet)?;
            payload::keep(packet, &mut request);
            request
        };
        // Relayed messages skip the listener's screening: mihomo answers any opcode, and
        // responses, from the first question, and only a missing question fails.
        if listener && request.metadata.message_type != MessageType::Query {
            return None;
        }
        let dns = config.dns.as_ref()?;
        let accepted =
            !listener || matches!(request.metadata.op_code, OpCode::Query | OpCode::Notify);
        let mut response = if !accepted {
            empty_response(&request, ResponseCode::NotImp)
        } else if request.queries.is_empty() && !listener {
            empty_response(&request, ResponseCode::ServFail)
        } else if listener && request.queries.len() != 1 {
            empty_response(&request, ResponseCode::FormErr)
        } else {
            self.answer(
                &request,
                dns,
                &config.hosts,
                config.log_level() >= LogLevel::Warning,
                !listener,
            )
            .await
        };
        prepare_reply(&request, &mut response);
        let Some(maximum) = udp_limit else {
            return payload::encode(&response).ok();
        };
        let limit = request
            .edns
            .as_ref()
            .map_or(512, |edns| edns.max_payload().max(512));
        encode_truncated(response, limit.min(maximum))
    }

    async fn answer(
        &self,
        request: &Message,
        config: &DnsConfig,
        hosts: &Hosts,
        warn: bool,
        relayed: bool,
    ) -> Message {
        let question = &request.queries[0];
        let name = question.name.to_ascii();
        let mut rewritten = None;
        let mut alias = None;
        if config.use_hosts
            && question.query_class == DNSClass::IN
            && matches!(
                question.query_type,
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            let value = hosts.find(name.trim_end_matches('.'));
            let system = if value.is_none()
                && matches!(question.query_type, RecordType::A | RecordType::AAAA)
            {
                hosts.find_system(name.trim_end_matches('.'))
            } else {
                None
            };
            let mut value = value.or(system.as_ref());
            if question.query_type != RecordType::CNAME {
                while let Some(HostValue::Alias(target)) = value {
                    let Some(next) = hosts.find(target) else {
                        break;
                    };
                    value = Some(next);
                }
            }
            match value {
                Some(HostValue::Addresses(addresses))
                    if question.query_type != RecordType::CNAME =>
                {
                    let records = addresses.iter().filter_map(|address| {
                        let data = match (question.query_type, address) {
                            (RecordType::A, IpAddr::V4(ip)) => RData::A(A(*ip)),
                            (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA(AAAA(*ip)),
                            _ => return None,
                        };
                        Some(Record::from_rdata(question.name.clone(), HOSTS_TTL, data))
                    });
                    let response = hosts_response(request, records);
                    self.remember(name.trim_end_matches('.'), &response.answers, true);
                    return response;
                }
                Some(HostValue::Alias(target)) => {
                    let Ok(canonical) = Name::from_ascii(format!("{target}.")) else {
                        return empty_response(request, ResponseCode::ServFail);
                    };
                    let record = Record::from_rdata(
                        question.name.clone(),
                        HOSTS_TTL,
                        RData::CNAME(CNAME(canonical.clone())),
                    );
                    if question.query_type == RecordType::CNAME {
                        return hosts_response(request, [record]);
                    }
                    let mut message = request.clone();
                    message.queries[0].name = canonical;
                    rewritten = Some(message);
                    alias = Some(record);
                }
                _ => {}
            }
        }

        let effective = rewritten.as_ref().unwrap_or(request);
        let effective_question = &effective.queries[0];
        let effective_name = effective_question.name.to_ascii();
        let host = effective_name.trim_end_matches('.');
        let fake = config
            .fake_ip
            .as_ref()
            .filter(|fake| fake.filter.synthesize(host, &self.config.rule_providers));
        let synthetic = if let Some(fake) = fake {
            let pool = match question.query_type {
                RecordType::A => Some(&self.fake_ipv4),
                RecordType::AAAA => Some(&self.fake_ipv6),
                RecordType::SVCB | RecordType::HTTPS => {
                    return empty_response(request, ResponseCode::NoError);
                }
                _ => None,
            };
            pool.map(|pool| {
                let Some(pool) = pool else {
                    return empty_response(request, ResponseCode::NoError);
                };
                let (address, save) = {
                    let mut pool = pool.lock().unwrap();
                    (pool.address(host), pool.begin_saving())
                };
                if save {
                    save_fake_pool_later(pool, warn);
                }
                let data = match address {
                    IpAddr::V4(address) => RData::A(A(address)),
                    IpAddr::V6(address) => RData::AAAA(AAAA(address)),
                };
                hosts_response(
                    request,
                    [Record::from_rdata(
                        effective_question.name.clone(),
                        fake.ttl,
                        data,
                    )],
                )
            })
        } else {
            None
        };

        let mut response = if let Some(response) = synthetic {
            response
        } else if !config.ipv6 && question.query_type == RecordType::AAAA {
            empty_response(request, ResponseCode::NoError)
        } else {
            let response = match self.forward(effective, Lookup::Default).await {
                Ok(response) => response,
                Err(error) => {
                    // The listener waits without a deadline of its own, a relay has one.
                    let error = if relayed {
                        within_deadline(error)
                    } else {
                        error
                    };
                    crate::logging::log(LogLevel::Debug, || {
                        format!(
                            "[DNS Server] Exchange {} failed: {error}",
                            trace::question(effective)
                        )
                    });
                    return empty_response(request, ResponseCode::ServFail);
                }
            };
            if config.map_answers
                && effective_question.query_class == DNSClass::IN
                && matches!(
                    effective_question.query_type,
                    RecordType::A | RecordType::AAAA | RecordType::CNAME
                )
            {
                self.remember(host, &response.answers, false);
            }
            response
        };
        response.metadata.authoritative = true;
        if let Some(record) = alias {
            response.answers.insert(0, record);
        }
        response
    }
}

fn record_ip(record: &Record) -> Option<IpAddr> {
    match record.data {
        RData::A(A(address)) => Some(IpAddr::V4(address)),
        RData::AAAA(AAAA(address)) => Some(IpAddr::V6(address).to_canonical()),
        _ => None,
    }
}

pub(crate) async fn resolve_ech(
    host: &str,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<Vec<u8>> {
    let name = Name::from_ascii(host).map_err(io::Error::other)?;
    let request = lookup_query(name, RecordType::HTTPS);
    let response = match (config.dns.as_ref(), resolver) {
        (Some(_), Some(resolver)) => resolver.forward(&request, Lookup::Proxy).await,
        _ => system_query(request).await,
    }?;
    response
        .answers
        .into_iter()
        .find_map(|record| match record.data {
            RData::HTTPS(binding) => {
                binding
                    .0
                    .svc_params
                    .into_iter()
                    .find_map(|(_, value)| match value {
                        SvcParamValue::EchConfigList(list) => Some(list.0),
                        _ => None,
                    })
            }
            _ => None,
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no ECH config found in DNS records",
            )
        })
}

fn lookup_query(mut name: Name, kind: RecordType) -> Message {
    name.set_fqdn(true);
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name, kind));
    request
}

/// mihomo's `ErrIPNotFound`, which also ends dial retries.
pub(crate) fn ip_not_found() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "couldn't find ip")
}

/// Go 的 `context.DeadlineExceeded`。
pub(crate) fn deadline_exceeded() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "context deadline exceeded")
}

/// A caller whose context expires together with the exchange sees only the context error.
fn within_deadline(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::TimedOut => deadline_exceeded(),
        _ => error,
    }
}

/// Extracts the addresses of one answer.
async fn answer_addresses(
    response: impl Future<Output = io::Result<Message>>,
) -> io::Result<Vec<IpAddr>> {
    let response = response.await.map_err(within_deadline)?;
    let addresses = response
        .answers
        .iter()
        .filter_map(record_ip)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        Err(ip_not_found())
    } else {
        Ok(addresses)
    }
}

/// Resolves both families, waiting at most `ipv6_timeout` for AAAA once A has settled. Like
/// mihomo, a lookup without any address reports `ErrIPNotFound` whatever the cause.
async fn join_families(
    ipv4: impl Future<Output = io::Result<Vec<IpAddr>>>,
    ipv6: impl Future<Output = io::Result<Vec<IpAddr>>>,
    ipv6_timeout: Duration,
) -> io::Result<Vec<IpAddr>> {
    tokio::pin!(ipv4, ipv6);
    let (mut addresses, other) = tokio::select! {
        other = &mut ipv6 => (ipv4.await.unwrap_or_default(), other.unwrap_or_default()),
        addresses = &mut ipv4 => (
            addresses.unwrap_or_default(),
            timeout(ipv6_timeout, ipv6)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default(),
        ),
    };
    addresses.extend(other);
    if addresses.is_empty() {
        Err(ip_not_found())
    } else {
        Ok(addresses)
    }
}

pub(crate) async fn lookup_addresses_with<Fut>(
    host: &str,
    ipv6: bool,
    ipv6_timeout: Duration,
    exchange: impl Fn(Message) -> Fut,
) -> io::Result<Vec<IpAddr>>
where
    Fut: Future<Output = io::Result<Message>> + Send + 'static,
{
    let name = Name::from_ascii(host).map_err(|_| ip_not_found())?;
    let query = |kind| answer_addresses(exchange(lookup_query(name.clone(), kind)));
    if !ipv6 {
        return query(RecordType::A).await;
    }
    let ipv4 = query(RecordType::A);
    // Keep the AAAA lookup running even if ipv6-timeout elapses so its answer
    // still populates the cache for subsequent connections, matching mihomo.
    let ipv6 = tokio::spawn(query(RecordType::AAAA));
    let ipv6 = async { ipv6.await.map_err(io::Error::from)? };
    join_families(ipv4, ipv6, ipv6_timeout).await
}

pub(crate) async fn lookup_addresses<Fut: Future<Output = io::Result<Message>>>(
    host: &str,
    ipv6: bool,
    exchange: impl Fn(Message) -> Fut,
) -> io::Result<Vec<IpAddr>> {
    lookup_addresses_for(host, (true, ipv6), exchange).await
}

pub(crate) async fn lookup_addresses_for<Fut: Future<Output = io::Result<Message>>>(
    host: &str,
    families: (bool, bool),
    exchange: impl Fn(Message) -> Fut,
) -> io::Result<Vec<IpAddr>> {
    let name = Name::from_ascii(host).map_err(|_| ip_not_found())?;
    let query = |kind| answer_addresses(exchange(lookup_query(name.clone(), kind)));
    match families {
        (false, false) => Err(ip_not_found()),
        (false, true) => query(RecordType::AAAA).await,
        (true, false) => query(RecordType::A).await,
        (true, true) => {
            join_families(
                query(RecordType::A),
                query(RecordType::AAAA),
                Duration::from_millis(100),
            )
            .await
        }
    }
}

/// Answers of the resolver mihomo falls back to without a `dns` section, which outlive reloads.
static SYSTEM_ANSWERS: LazyLock<QueryCache> =
    LazyLock::new(|| QueryCache::new(NonZeroUsize::new(4096).unwrap()));

async fn system_query(request: Message) -> io::Result<Message> {
    SYSTEM_ANSWERS
        .query(&request, |request| async move {
            upstream::system_query(&request).await
        })
        .await
}

pub(crate) fn clear_system_cache() {
    SYSTEM_ANSWERS.clear();
}

/// Queries the servers of `/etc/resolv.conf` directly, so neither search domains nor
/// `/etc/hosts` apply.
pub(crate) async fn lookup_system(host: &str, ipv6: bool) -> io::Result<Vec<IpAddr>> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![Ipv4Addr::LOCALHOST.into()]);
    }
    lookup_addresses_with(host, ipv6, Duration::from_millis(100), system_query).await
}

pub(crate) fn is_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

/// Mirrors miekg/dns `SetReply`: RD and CD follow the request only for standard queries.
fn set_request_metadata(request: &Message, response: &mut Message) {
    response.metadata.id = request.metadata.id;
    response.metadata.op_code = request.metadata.op_code;
    if request.metadata.op_code == OpCode::Query {
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
    }
    response.queries = request.queries.iter().take(1).cloned().collect();
}

/// Mirrors miekg/dns's default accept function used by the DNS listener: responses are
/// ignored, opcodes other than QUERY and NOTIFY get NOTIMP, and unexpected section counts
/// get FORMERR. Rejections echo only the request header.
fn screen_header(packet: &[u8]) -> Result<(), Option<Vec<u8>>> {
    let Some(header) = packet.get(..12) else {
        return Err(None);
    };
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & 0x8000 != 0 {
        return Err(None);
    }
    let count = |offset: usize| u16::from_be_bytes([header[offset], header[offset + 1]]);
    let op_code = OpCode::from_u8(((flags >> 11) & 0xf) as u8);
    if !matches!(op_code, OpCode::Query | OpCode::Notify) {
        return Err(Some(header_reply(packet, op_code, ResponseCode::NotImp)));
    }
    if count(4) != 1 || count(6) > 1 || count(8) > 1 || count(10) > 2 {
        return Err(Some(header_reply(
            packet,
            OpCode::Query,
            ResponseCode::FormErr,
        )));
    }
    Ok(())
}

/// Decodes a listener request as leniently as miekg/dns: a question cut short after its
/// name reads the missing type or class as zero, and section counts larger than the
/// records present are lowered. Undecodable requests yield the reply to send instead.
fn parse_request(packet: &[u8]) -> Result<Message, Vec<u8>> {
    if let Ok(message) = Message::from_vec(packet) {
        return Ok(message);
    }
    let form_error = |question: Option<&[u8]>| {
        let mut reply = header_reply(packet, OpCode::Query, ResponseCode::FormErr);
        if let Some(question) = question {
            reply[5] = 1;
            reply.extend_from_slice(question);
        }
        reply
    };
    if packet.len() == 12 {
        // A bare header carries no question; mihomo answers SERVFAIL without one.
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let op_code = (flags >> 11) & 0xf;
        let copied = if op_code == 0 { flags & 0x0110 } else { 0 };
        let flags = 0x8000 | op_code << 11 | copied | u16::from(ResponseCode::ServFail);
        let mut reply = packet[..2].to_vec();
        reply.extend_from_slice(&flags.to_be_bytes());
        reply.extend_from_slice(&[0; 8]);
        return Err(reply);
    }
    let mut decoder = BinDecoder::new(packet).clone(12);
    Name::read(&mut decoder).map_err(|_| form_error(None))?;
    let name_end = decoder.index();
    let mut question = packet[12..name_end].to_vec();
    let fixed = &packet[name_end..];
    match fixed.len() {
        0 => question.extend_from_slice(&[0; 4]),
        1 => return Err(form_error(None)),
        2 | 3 => {
            question.extend_from_slice(&fixed[..2]);
            question.extend_from_slice(&[0; 2]);
        }
        _ => question.extend_from_slice(&fixed[..4]),
    }
    let records_start = (name_end + 4).min(packet.len());
    let mut decoder = BinDecoder::new(packet).clone(records_start as u16);
    let mut counts = [0_u16; 3];
    for (section, count) in counts.iter_mut().enumerate() {
        let declared = u16::from_be_bytes([packet[6 + 2 * section], packet[7 + 2 * section]]);
        while *count < declared && !decoder.is_empty() {
            Record::read(&mut decoder).map_err(|_| form_error(Some(&question)))?;
            *count += 1;
        }
    }
    let mut rebuilt = packet[..4].to_vec();
    rebuilt.extend_from_slice(&1_u16.to_be_bytes());
    for count in counts {
        rebuilt.extend_from_slice(&count.to_be_bytes());
    }
    rebuilt.extend_from_slice(&question);
    rebuilt.extend_from_slice(&packet[records_start..decoder.index()]);
    Message::from_vec(&rebuilt).map_err(|_| form_error(Some(&question)))
}

/// Decodes a relayed request as leniently as miekg/dns `Msg.Unpack`, which mihomo's TUN DNS
/// hijack uses without the listener's screening. A bare header has no question, a question
/// cut short after its name or type reads the missing fields as zero, and section counts
/// larger than the records present are lowered. Other undecodable requests get no reply.
fn parse_relayed(packet: &[u8]) -> Option<Message> {
    if let Ok(message) = Message::from_vec(packet) {
        return Some(message);
    }
    let header = packet.get(..12)?;
    let declared =
        |index: usize| u16::from_be_bytes([header[4 + 2 * index], header[5 + 2 * index]]);
    let mut counts = [0_u16; 4];
    let mut questions = Vec::new();
    let mut offset = 12;
    if packet.len() > 12 {
        while counts[0] < declared(0) {
            let mut decoder = BinDecoder::new(packet).clone(u16::try_from(offset).ok()?);
            Name::read(&mut decoder).ok()?;
            questions.extend_from_slice(&packet[offset..decoder.index()]);
            let fixed = &packet[decoder.index()..];
            match fixed.len() {
                0 => questions.extend_from_slice(&[0; 4]),
                1 => return None,
                2 | 3 => {
                    questions.extend_from_slice(&fixed[..2]);
                    questions.extend_from_slice(&[0; 2]);
                }
                _ => questions.extend_from_slice(&fixed[..4]),
            }
            offset = decoder.index() + fixed.len().min(4);
            counts[0] += 1;
        }
    }
    let mut decoder = BinDecoder::new(packet).clone(u16::try_from(offset).ok()?);
    for (section, kept) in counts.iter_mut().enumerate().skip(1) {
        while *kept < declared(section) && !decoder.is_empty() {
            Record::read(&mut decoder).ok()?;
            *kept += 1;
        }
    }
    let mut rebuilt = header[..4].to_vec();
    for count in counts {
        rebuilt.extend_from_slice(&count.to_be_bytes());
    }
    rebuilt.extend_from_slice(&questions);
    rebuilt.extend_from_slice(&packet[offset..decoder.index()]);
    Message::from_vec(&rebuilt).ok()
}

/// Builds a header-only reply that keeps the request's RD, TC, RA, AD and CD bits.
fn header_reply(packet: &[u8], op_code: OpCode, code: ResponseCode) -> Vec<u8> {
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let kept = flags & 0x03b0;
    let flags = 0x8000 | u16::from(u8::from(op_code)) << 11 | kept | (u16::from(code) & 0xf);
    let mut reply = Vec::with_capacity(12);
    reply.extend_from_slice(&packet[..2]);
    reply.extend_from_slice(&flags.to_be_bytes());
    reply.extend_from_slice(&[0; 8]);
    reply
}

fn prepare_reply(request: &Message, response: &mut Message) {
    set_request_metadata(request, response);
    if let Some(edns) = &request.edns
        && response.edns.is_none()
        && response.metadata.response_code != ResponseCode::ServFail
    {
        let mut reply_edns = Edns::new();
        reply_edns
            .set_max_payload(RESPONSE_EDNS_SIZE)
            .set_dnssec_ok(edns.flags().dnssec_ok);
        response.edns = Some(reply_edns);
    }
}

fn empty_response(request: &Message, code: ResponseCode) -> Message {
    let mut message = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    message.metadata.authoritative = code == ResponseCode::NoError;
    message.metadata.recursion_available = code == ResponseCode::NoError;
    message
}

/// Hosts and fake-IP answers start from a copy of the request in mihomo, so the request's
/// AD and TC bits and its OPT record carry over, as do RD and CD for opcodes other than QUERY.
fn hosts_response(request: &Message, records: impl IntoIterator<Item = Record>) -> Message {
    let mut response = empty_response(request, ResponseCode::NoError);
    response.metadata.authentic_data = request.metadata.authentic_data;
    response.metadata.truncation = request.metadata.truncation;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.edns.clone_from(&request.edns);
    response.answers.extend(records);
    response
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let size = usize::from(stream.read_u16().await?);
    if size > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut packet = vec![0; size];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), packet: &[u8]) -> io::Result<()> {
    let size = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    // One write, like miekg/dns, so the peer never sees the length on its own.
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(packet);
    stream.write_all(&frame).await
}

pub async fn serve_tcp(tcp: TcpListener, runtime: Arc<crate::runtime::Runtime>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT));
    loop {
        let slot = Arc::clone(&slots).acquire_owned().await.unwrap();
        let (stream, _) = tcp.accept().await?;
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            let _slot = slot;
            serve_connection(stream, &runtime, false).await;
        });
    }
}

pub(crate) async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    runtime: &crate::runtime::Runtime,
    hijacked: bool,
) {
    let read_timeout = if hijacked {
        HIJACK_READ_TIMEOUT
    } else {
        DNS_TIMEOUT
    };
    let limit = if hijacked {
        RELAY_QUERY_LIMIT
    } else {
        MAX_DNS_PACKET
    };
    serve_frames(
        stream,
        Some(read_timeout),
        limit,
        move |request| async move {
            let snapshot = runtime.snapshot();
            if hijacked {
                respond_hijacked(&request, &snapshot, false).await
            } else if let Some(resolver) = &snapshot.resolver {
                resolver
                    .respond(&request, &snapshot.config, None, true)
                    .await
            } else {
                None
            }
        },
    )
    .await;
}

pub(crate) async fn relay_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    runtime: Weak<crate::runtime::Runtime>,
) {
    let runtime = &runtime;
    serve_frames(stream, None, RELAY_QUERY_LIMIT, move |request| async move {
        relay_query(&request, runtime, false).await
    })
    .await;
}

/// 长连接保留原有路由，但每条 DNS 消息都使用当前配置。已经开始的查询
/// 仍使用同一份快照，下一条则能看到新上游，或在 DNS 被禁用时返回 SERVFAIL。
pub(crate) async fn relay_query(
    packet: &[u8],
    runtime: &Weak<crate::runtime::Runtime>,
    udp: bool,
) -> Option<Vec<u8>> {
    let snapshot = runtime.upgrade()?.snapshot();
    respond_hijacked(packet, &snapshot, udp).await
}

async fn serve_frames<Reply>(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    read_timeout: Option<Duration>,
    limit: usize,
    respond: impl Fn(Vec<u8>) -> Reply,
) where
    Reply: std::future::Future<Output = Option<Vec<u8>>> + Send,
{
    loop {
        let read = read_frame(&mut stream, limit);
        let request = match read_timeout {
            Some(deadline) => timeout(deadline, read).await.ok().and_then(Result::ok),
            None => read.await.ok(),
        };
        let Some(request) = request else {
            break;
        };
        let Some(response) = respond(request).await else {
            break;
        };
        if !matches!(
            timeout(DNS_TIMEOUT, write_frame(&mut stream, &response)).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
}

pub(crate) async fn respond_hijacked(
    packet: &[u8],
    snapshot: &crate::runtime::Snapshot,
    udp: bool,
) -> Option<Vec<u8>> {
    if let Some(resolver) = &snapshot.resolver
        && let Ok(response) = timeout(
            RELAY_TIMEOUT,
            resolver.respond(
                packet,
                &snapshot.config,
                udp.then_some(HIJACK_UDP_LIMIT),
                false,
            ),
        )
        .await
    {
        return response;
    }
    let request = parse_relayed(packet)?;
    let mut response = empty_response(&request, ResponseCode::ServFail);
    set_request_metadata(&request, &mut response);
    response.to_vec().ok()
}

pub(crate) async fn respond_doh(
    packet: &[u8],
    snapshot: &crate::runtime::Snapshot,
) -> Result<Vec<u8>, &'static str> {
    let mut request = decode_doh_message(packet)?;
    request.queries.truncate(1);
    let dns = snapshot
        .config
        .dns
        .as_ref()
        .ok_or("DNS section is disabled")?;
    let resolver = snapshot
        .resolver
        .as_ref()
        .ok_or("DNS section is disabled")?;
    let mut response = if request.queries.is_empty() {
        empty_response(&request, ResponseCode::ServFail)
    } else {
        let mut lookup = request.clone();
        lookup.metadata.message_type = MessageType::Query;
        lookup.metadata.op_code = OpCode::Query;
        timeout(
            RELAY_TIMEOUT,
            resolver.answer(
                &lookup,
                dns,
                &snapshot.config.hosts,
                snapshot.config.log_level() >= LogLevel::Warning,
                true,
            ),
        )
        .await
        .unwrap_or_else(|_| empty_response(&request, ResponseCode::ServFail))
    };
    response.metadata.message_type = MessageType::Response;
    response.metadata.op_code = request.metadata.op_code;
    response.metadata.authoritative = response.metadata.response_code != ResponseCode::ServFail;
    prepare_reply(&request, &mut response);
    let limit = request
        .edns
        .as_ref()
        .map_or(512, |edns| edns.max_payload().clamp(512, HIJACK_UDP_LIMIT));
    encode_truncated(response, limit).ok_or("dns: packing failed")
}

fn decode_doh_message(packet: &[u8]) -> Result<Message, &'static str> {
    const OVERFLOW: &str = "dns: overflow unpacking uint16";
    if let Ok(message) = Message::from_vec(packet) {
        return Ok(message);
    }
    if packet.len() < 12 {
        return Err(OVERFLOW);
    }
    if packet[4..12] != [0, 1, 0, 0, 0, 0, 0, 0] {
        return Err("dns: bad question name");
    }
    let mut question = BinDecoder::new(packet).clone(12);
    Name::read(&mut question).map_err(|_| "dns: bad question name")?;
    if !matches!(question.len(), 0 | 2) {
        return Err(OVERFLOW);
    }
    // A question ending at the name or type uses zero for the absent fields.
    let mut padded = packet.to_vec();
    padded.resize(padded.len() + 4 - question.len(), 0);
    Message::from_vec(&padded).map_err(|_| OVERFLOW)
}

fn encode_truncated(mut response: Message, limit: u16) -> Option<Vec<u8>> {
    let size = payload::take(&mut response);
    let mut complete = payload::encode_reply(&response).ok()?;
    if complete.len() <= usize::from(limit) {
        payload::restore(&mut complete, size);
        return Some(complete);
    }
    let edns = response.edns.take();
    let opt_size = if let Some(edns) = &edns {
        let mut opt = Vec::new();
        Record::from(edns)
            .emit(&mut BinEncoder::new(&mut opt))
            .ok()?;
        u16::try_from(opt.len()).ok()?
    } else {
        0
    };
    let mut limited = Vec::new();
    let mut encoder = BinEncoder::new(&mut limited);
    encoder.set_max_size(limit.checked_sub(opt_size)?);
    payload::emit_reply(&response, &mut encoder).ok()?;
    let mut message = Message::from_vec(&limited).ok()?;
    message.edns = edns;
    let mut packet = payload::encode_reply(&message).ok()?;
    payload::restore(&mut packet, size);
    Some(packet)
}

pub async fn serve_udp(udp: UdpSocket, runtime: Arc<crate::runtime::Runtime>) -> io::Result<()> {
    let mut queries = FuturesUnordered::new();
    let mut buffer = vec![0; MAX_DNS_PACKET];
    loop {
        tokio::select! {
            packet = udp.recv_from(&mut buffer), if queries.len() < MAX_CONCURRENT => {
                let (size, peer) = packet?;
                let request = buffer[..size].to_vec();
                let snapshot = runtime.snapshot();
                queries.push(async move {
                    let resolver = snapshot.resolver.as_ref()?;
                    let response = resolver.respond(&request, &snapshot.config, Some(u16::MAX), true).await?;
                    Some((peer, response))
                });
            }
            Some(result) = queries.next() => {
                if let Some((peer, response)) = result {
                    let _ = udp.send_to(&response, peer).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_fake_pool_keeps_entries_beyond_memory_limit_and_recovers() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oxidepath-fakeip.json");
        let network: IpNet = "198.18.0.0/16".parse().unwrap();

        let mut pool = FakePool::new(network, Some(path.clone()), false);
        let mut first_ip = None;
        for index in 0..1050 {
            let host = format!("host-{index}.test");
            let address = pool.address(&host);
            if index == 0 {
                first_ip = Some(address);
            }
        }
        assert_eq!(pool.address("host-0.test"), first_ip.unwrap());
        assert_eq!(
            pool.reverse.get(&first_ip.unwrap()).map(String::as_str),
            Some("host-0.test")
        );
        assert!(pool.begin_saving());
        assert!(!pool.begin_saving());
        assert!(!pool.end_saving());
        let pool = Mutex::new(pool);
        assert!(save_fake_pool(&pool, false) > 0);
        assert_eq!(save_fake_pool(&pool, false), 0);
        assert!(pool.lock().unwrap().end_saving());

        let mut restored = FakePool::new(network, Some(path.clone()), false);
        assert_eq!(restored.address("host-0.test"), first_ip.unwrap());
        assert_eq!(restored.reverse.len(), 1050);

        restored.flush().unwrap();
        assert!(!path.exists());
        assert_eq!(restored.address("fresh.test"), first_ip.unwrap());
    }

    #[test]
    fn reloaded_fake_pool_takes_over_unsaved_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oxidepath-fakeip.json");
        let network: IpNet = "198.18.0.0/16".parse().unwrap();
        let open = || FakePool::new(network, Some(path.clone()), false);

        let mut previous = open();
        let address = previous.address("unsaved.test");
        let mut current = open();
        current.inherit(&mut previous);
        assert!(previous.take_changes().is_none());
        assert_eq!(current.address("unsaved.test"), address);
        save_fake_pool(&Mutex::new(current), false);
        assert_eq!(open().address("unsaved.test"), address);
    }

    #[test]
    fn corrupted_fake_pool_file_resets_cleanly() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oxidepath-fakeip.json");
        fs::write(&path, b"{not valid json").unwrap();
        let network: IpNet = "198.18.0.0/29".parse().unwrap();

        let mut pool = FakePool::new(network, Some(path.clone()), false);
        assert!(!path.exists());
        assert_eq!(
            pool.address("reset.test"),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4))
        );
    }

    fn cache_fixture() -> (QueryCache, Message) {
        (
            QueryCache::new(NonZeroUsize::new(8).unwrap()),
            lookup_query(Name::from_ascii("shared.test").unwrap(), RecordType::A),
        )
    }

    fn answer(request: &Message) -> Message {
        hosts_response(
            request,
            [Record::from_rdata(
                request.queries[0].name.clone(),
                60,
                RData::A(Ipv4Addr::LOCALHOST.into()),
            )],
        )
    }

    #[tokio::test]
    async fn concurrent_queries_build_one_exchange_and_share_the_cached_answer() {
        use std::sync::atomic::AtomicUsize;
        let (cache, request) = cache_fixture();
        let built = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&built);
        let exchange = move |request: Arc<Message>| {
            calls.fetch_add(1, Ordering::Relaxed);
            async move { Ok(answer(&request)) }
        };
        let (first, other) = tokio::join!(
            cache.query(&request, exchange.clone()),
            cache.query(&request, exchange.clone())
        );
        assert_eq!(first.unwrap().answers, other.unwrap().answers);
        let cached = cache.query(&request, exchange).await.unwrap();
        assert_eq!(cached.answers.len(), 1);
        assert_eq!(built.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn shared_failure_is_not_retried() {
        use std::sync::atomic::AtomicUsize;
        let (cache, request) = cache_fixture();
        let built = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&built);
        let exchange = move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            async { Err(deadline_exceeded()) }
        };
        let (first, other) = tokio::join!(
            cache.query(&request, exchange.clone()),
            cache.query(&request, exchange)
        );
        assert_eq!(first.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(other.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(built.load(Ordering::Relaxed), 1);
        assert!(cache.0.lock().unwrap().flights.is_empty());
    }

    #[tokio::test]
    async fn single_failure_returns_immediately_and_retries_once_in_background() {
        use std::sync::atomic::AtomicUsize;
        let (cache, request) = cache_fixture();
        let built = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&built);
        let gate = Arc::new(tokio::sync::Notify::new());
        let released = Arc::clone(&gate);
        let exchange = move |request: Arc<Message>| {
            let attempt = calls.fetch_add(1, Ordering::Relaxed);
            let released = Arc::clone(&released);
            async move {
                if attempt == 0 {
                    return Err(deadline_exceeded());
                }
                released.notified().await;
                Ok(answer(&request))
            }
        };
        let first = timeout(
            Duration::from_secs(2),
            cache.query(&request, exchange.clone()),
        )
        .await
        .unwrap();
        assert_eq!(first.unwrap_err().kind(), io::ErrorKind::TimedOut);
        gate.notify_one();
        let next = cache.query(&request, exchange).await.unwrap();
        assert_eq!(next.answers.len(), 1);
        assert_eq!(built.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn expired_query_returns_immediately_while_one_refresh_runs() {
        use std::sync::atomic::AtomicUsize;
        let (cache, request) = cache_fixture();
        let key = CacheKey {
            name: request.queries[0].name.to_ascii(),
            kind: RecordType::A,
            class: DNSClass::IN,
        };
        let mut expired = Cached::new(&answer(&request)).unwrap();
        expired.lifetime = Duration::ZERO;
        cache.0.lock().unwrap().answers.put(key, expired);
        let built = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&built);
        let gate = Arc::new(tokio::sync::Notify::new());
        let released = Arc::clone(&gate);
        let exchange = move |request: Arc<Message>| {
            calls.fetch_add(1, Ordering::Relaxed);
            let released = Arc::clone(&released);
            async move {
                released.notified().await;
                Ok(answer(&request))
            }
        };
        for _ in 0..3 {
            let reply = cache
                .query(&request, exchange.clone())
                .now_or_never()
                .expect("stale answer should not wait for the upstream")
                .unwrap();
            assert_eq!(reply.answers[0].ttl, 1);
        }
        let mut outcome = cache
            .0
            .lock()
            .unwrap()
            .flights
            .values()
            .next()
            .unwrap()
            .outcome
            .clone();
        gate.notify_one();
        drop(
            timeout(Duration::from_secs(2), outcome.wait_for(Option::is_some))
                .await
                .unwrap()
                .unwrap(),
        );
        let fresh = cache.query(&request, exchange).await.unwrap();
        assert!(fresh.answers[0].ttl > 1);
        assert_eq!(built.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn an_exchange_running_while_the_cache_is_cleared_is_not_cached() {
        use std::sync::atomic::AtomicUsize;
        let (cache, request) = cache_fixture();
        let built = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&built);
        let gate = Arc::new(tokio::sync::Notify::new());
        let released = Arc::clone(&gate);
        let exchange = move |request: Arc<Message>| {
            calls.fetch_add(1, Ordering::Relaxed);
            let released = Arc::clone(&released);
            async move {
                released.notified().await;
                Ok(answer(&request))
            }
        };
        let mut first = std::pin::pin!(cache.query(&request, exchange.clone()));
        assert!(first.as_mut().now_or_never().is_none());
        cache.clear();
        gate.notify_one();
        assert_eq!(first.await.unwrap().answers.len(), 1);
        for _ in 0..2 {
            gate.notify_one();
            let reply = cache.query(&request, exchange.clone()).await.unwrap();
            assert_eq!(reply.answers.len(), 1);
        }
        assert_eq!(built.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn clearing_the_cache_separates_overlapping_queries_of_the_same_name() {
        use tokio::sync::Notify;

        let paused = |gate: &Arc<Notify>, fail: bool| {
            let gate = Arc::clone(gate);
            move |request: Arc<Message>| {
                let gate = Arc::clone(&gate);
                async move {
                    gate.notified().await;
                    if fail {
                        return Err(deadline_exceeded());
                    }
                    Ok(answer(&request))
                }
            }
        };
        for fail in [false, true] {
            let (cache, request) = cache_fixture();
            let current = || {
                cache
                    .0
                    .lock()
                    .unwrap()
                    .flights
                    .values()
                    .next()
                    .unwrap()
                    .outcome
                    .clone()
            };
            let old = Arc::new(Notify::new());
            let mut first = std::pin::pin!(cache.query(&request, paused(&old, fail)));
            assert!(first.as_mut().now_or_never().is_none());
            cache.clear();

            let new = Arc::new(Notify::new());
            let mut second = std::pin::pin!(cache.query(&request, paused(&new, false)));
            assert!(second.as_mut().now_or_never().is_none());
            let active = current();
            old.notify_one();
            assert_eq!(first.await.is_err(), fail);
            assert!(second.as_mut().now_or_never().is_none());
            assert!(cache.0.lock().unwrap().answers.is_empty());
            assert!(current().same_channel(&active));
            new.notify_one();
            assert_eq!(second.await.unwrap().answers.len(), 1);
            assert_eq!(cache.0.lock().unwrap().answers.len(), 1);
        }
    }

    #[tokio::test]
    async fn an_immediate_dns_answer_still_dispatches_the_query_to_every_server() {
        let (_, request) = cache_fixture();
        for count in [1, 3] {
            let servers: Vec<_> = (0..count).collect();
            let sent = Mutex::new(Vec::new());
            let response = upstream::first_response(&servers, &request, |server, bytes, query| {
                let sent = &sent;
                async move {
                    assert_eq!(&bytes[..], payload::encode_query(&query).unwrap());
                    sent.lock().unwrap().push((server, query.metadata.id));
                    Ok(answer(&query))
                }
            })
            .await
            .unwrap();
            let mut sent = sent.into_inner().unwrap();
            sent.sort_unstable();
            assert_eq!(
                sent,
                servers
                    .into_iter()
                    .map(|server| (server, response.metadata.id))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[tokio::test]
    async fn ipv6_timeout_bounds_wait_without_cancelling_background_aaaa() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let completed = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&completed);
        let fast =
            lookup_addresses_with("slow6.test", true, Duration::from_millis(30), move |req| {
                let done = Arc::clone(&done);
                async move {
                    let kind = req.queries[0].query_type;
                    let mut reply = Message::response(req.metadata.id, req.metadata.op_code);
                    reply.add_query(req.queries[0].clone());
                    if kind == RecordType::AAAA {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        done.store(true, Ordering::Release);
                        reply.add_answer(Record::from_rdata(
                            req.queries[0].name.clone(),
                            60,
                            RData::AAAA(Ipv6Addr::LOCALHOST.into()),
                        ));
                    } else {
                        reply.add_answer(Record::from_rdata(
                            req.queries[0].name.clone(),
                            60,
                            RData::A(Ipv4Addr::LOCALHOST.into()),
                        ));
                    }
                    Ok(reply)
                }
            })
            .await
            .unwrap();
        assert_eq!(fast, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(completed.load(Ordering::Acquire));

        let waited = lookup_addresses_with(
            "slow6.test",
            true,
            Duration::from_millis(200),
            move |req| async move {
                let kind = req.queries[0].query_type;
                let mut reply = Message::response(req.metadata.id, req.metadata.op_code);
                reply.add_query(req.queries[0].clone());
                if kind == RecordType::AAAA {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    reply.add_answer(Record::from_rdata(
                        req.queries[0].name.clone(),
                        60,
                        RData::AAAA(Ipv6Addr::LOCALHOST.into()),
                    ));
                } else {
                    reply.add_answer(Record::from_rdata(
                        req.queries[0].name.clone(),
                        60,
                        RData::A(Ipv4Addr::LOCALHOST.into()),
                    ));
                }
                Ok(reply)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            waited,
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
    }
}
