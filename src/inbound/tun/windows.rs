use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{self, Write},
    net::IpAddr,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
        process::CommandExt,
    },
    path::Path,
    process::Command,
    sync::OnceLock,
    time::{Duration, Instant, SystemTime},
};

use ipnet::IpNet;
pub(super) use tun_rs::AsyncDevice;
use tun_rs::DeviceBuilder;
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, FARPROC},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
                CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS,
                DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
                DNS_SETTING_REGISTRATION_ENABLED, GetIpForwardEntry2, GetIpInterfaceEntry,
                GetUnicastIpAddressEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW, SetIpForwardEntry2, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET,
        },
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FileDispositionInfo, SetFileInformationByHandle,
        },
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Threading::CREATE_NO_WINDOW,
        },
    },
    core::GUID,
};

use super::{Config, networks};
use crate::{
    config::LogLevel,
    egress::{self, check, wide},
    logging,
};

mod firewall;

const CHECK_INTERVAL: Duration = Duration::from_secs(2);
const LIBRARY: &str = "wintun.dll";
const LIBRARY_DIRECTORY: &str = "oxidepath-wintun-";
const LIBRARY_SUFFIX: usize = 6;

/// The signed driver library from wintun.net, see `wintun/LICENSE.txt`.
#[cfg(target_arch = "x86")]
static WINTUN: &[u8] = include_bytes!("wintun/x86.dll");
#[cfg(target_arch = "x86_64")]
static WINTUN: &[u8] = include_bytes!("wintun/amd64.dll");
#[cfg(target_arch = "aarch64")]
static WINTUN: &[u8] = include_bytes!("wintun/arm64.dll");

pub(super) fn device_name(configured: &str) -> String {
    super::named_or_default(configured)
}

/// The library in a private directory. It stays open without sharing write access, so that no
/// other program can replace it between the check and the load.
struct Library {
    path: String,
    _file: File,
    _directory: tempfile::TempDir,
}

fn is_library(file: &mut File) -> io::Result<bool> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() != WINTUN.len() as u64
    {
        return Ok(false);
    }
    let mut written = Vec::with_capacity(WINTUN.len());
    io::Read::read_to_end(file, &mut written)?;
    Ok(written == WINTUN)
}

/// Delete the object we checked, even if the name has since been reused.
fn delete_on_close(file: File) {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle and its disposition buffer stay valid until the call returns.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}

/// A process cannot delete the library that it has loaded, so the next one does.
fn remove_old_libraries(root: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let named = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(LIBRARY_DIRECTORY))
            .is_some_and(|id| {
                id.len() == LIBRARY_SUFFIX && id.bytes().all(|b| b.is_ascii_alphanumeric())
            });
        if !named {
            continue;
        }
        // Do not follow junctions or let another process replace the directory during cleanup.
        let Ok(directory) = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(entry.path())
        else {
            continue;
        };
        // Another process may be about to load a library that it just wrote.
        let old = directory.metadata().is_ok_and(|metadata| {
            metadata.is_dir()
                && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && metadata
                    .modified()
                    .is_ok_and(|time| now.duration_since(time).is_ok_and(|age| age.as_secs() > 60))
        });
        if !old {
            continue;
        }
        // A running process keeps the file open without sharing write or delete access.
        let Ok(mut file) = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(entry.path().join(LIBRARY))
        else {
            continue;
        };
        if is_library(&mut file).unwrap_or(false) {
            delete_on_close(file);
            delete_on_close(directory);
        }
    }
}

fn library() -> io::Result<&'static Library> {
    static LOADED: OnceLock<Library> = OnceLock::new();
    if let Some(library) = LOADED.get() {
        return Ok(library);
    }
    remove_old_libraries(&std::env::temp_dir(), SystemTime::now());
    let directory = tempfile::Builder::new()
        .prefix(LIBRARY_DIRECTORY)
        .rand_bytes(LIBRARY_SUFFIX)
        .tempdir()?;
    let path = directory.path().join(LIBRARY);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(WINTUN)?;
    drop(file);
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    if !is_library(&mut file)? {
        return Err(io::Error::other("the Wintun library was modified"));
    }
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("the temporary directory has an invalid name"))?;
    Ok(LOADED.get_or_init(|| Library {
        path,
        _file: file,
        _directory: directory,
    }))
}

pub(super) fn name(device: &AsyncDevice) -> io::Result<String> {
    device.name()
}

pub(super) fn open(config: &Config, name: &str, mtu: u16) -> io::Result<AsyncDevice> {
    if config.extra.file_descriptor != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid argument",
        ));
    }
    let library = library()?;
    // Windows keeps its network profile for an adapter with the same identifier.
    let identifier = u128::from_be_bytes(*md5::compute(format!("oxidepath{name}")));
    // tun-rs can open another program's idle adapter by name. WintunCreateAdapter
    // can even rename the existing interface to make room for its requested name.
    // Create under a private name, then rename our own interface before any IP changes.
    let deadline = Instant::now() + Duration::from_secs(2);
    let device = loop {
        let temporary = format!("oxidepath-{}", uuid::Uuid::new_v4().simple());
        let result = DeviceBuilder::new()
            .name(temporary.as_str())
            .description("Oxidepath")
            .device_guid(identifier)
            .wintun_file(library.path.clone())
            .ring_capacity(0x80_0000)
            .build_async();
        match result {
            Err(error)
                if (error.kind() == io::ErrorKind::AlreadyExists
                    || is(&error, ERROR_OBJECT_ALREADY_EXISTS))
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(device) if device.name()? == temporary => break device,
            Ok(_) => return Err(io::Error::other("unexpected Wintun adapter name")),
            Err(error) => return Err(error),
        }
    };
    // A previous instance can take a moment to disappear during reload.
    while egress::interface_index(name).is_ok() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("interface {name} already exists"),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    device.set_name(name)?;
    if egress::interface_index(name)? != device.if_index()? || device.name()? != name {
        return Err(io::Error::other("unexpected Wintun adapter after rename"));
    }
    let luid = device.if_luid()?;
    let networks = config.ipv4.iter().copied().map(IpNet::V4);
    for network in networks.chain(config.ipv6.iter().copied().map(IpNet::V6)) {
        add_released_address(luid, network).map_err(|error| {
            io::Error::new(error.kind(), format!("set address {network}: {error}"))
        })?;
    }
    for (ipv6, used) in [
        (false, !config.ipv4.is_empty()),
        (true, !config.ipv6.is_empty()),
    ] {
        if used {
            configure_interface(luid, ipv6, mtu, config.auto_route)?;
            let servers = if config.system_dns {
                config
                    .dns_servers()
                    .into_iter()
                    .filter(|server| server.is_ipv6() == ipv6)
                    .collect()
            } else {
                Vec::new()
            };
            set_dns(luid, device.if_index()?, ipv6, &servers)
                .map_err(|error| io::Error::new(error.kind(), format!("set DNS: {error}")))?;
        }
    }
    Ok(device)
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    let mut result = SOCKADDR_INET::default();
    match address {
        IpAddr::V4(address) => {
            result.Ipv4.sin_family = AF_INET;
            result.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
        }
        IpAddr::V6(address) => {
            result.Ipv6.sin6_family = AF_INET6;
            result.Ipv6.sin6_addr.u.Byte = address.octets();
        }
    }
    result
}

fn add_address(luid: NET_LUID_LH, network: IpNet) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: the call fills in the row, which stays valid for the second call.
    check(unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Address = sockaddr(network.addr());
        row.OnLinkPrefixLength = network.prefix_len();
        row.DadState = IpDadStatePreferred;
        CreateUnicastIpAddressEntry(&row)
    })
}

/// Waits for an adapter that was just closed to give up the address.
fn add_released_address(luid: NET_LUID_LH, network: IpNet) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match add_address(luid, network) {
            Err(error) if is(&error, ERROR_OBJECT_ALREADY_EXISTS) => {
                if has_address(luid, network.addr())? {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

fn has_address(luid: NET_LUID_LH, address: IpAddr) -> io::Result<bool> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        Address: sockaddr(address),
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: the row selects the address and receives its settings.
    match unsafe { GetUnicastIpAddressEntry(&mut row) } {
        ERROR_NOT_FOUND => Ok(false),
        code => check(code).map(|()| true),
    }
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code as i32)
}

/// The settings of an interface for one address family.
fn interface(luid: NET_LUID_LH, ipv6: bool) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: the row selects the interface and receives its settings.
    check(unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = if ipv6 { AF_INET6 } else { AF_INET };
        row.InterfaceLuid = luid;
        GetIpInterfaceEntry(&mut row)
    })?;
    Ok(row)
}

fn set_interface(mut row: MIB_IPINTERFACE_ROW) -> io::Result<()> {
    // Windows refuses the value it reports itself.
    row.SitePrefixLength = 0;
    // SAFETY: the row is a live copy of the current settings with some changes.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Makes the routes of the TUN win over those of other interfaces.
fn prefer(row: &mut MIB_IPINTERFACE_ROW) {
    row.UseAutomaticMetric = false;
    row.Metric = 0;
    // Another program may have told Windows to ignore default routes on this interface.
    row.DisableDefaultRoutes = false;
}

fn configure_interface(
    luid: NET_LUID_LH,
    ipv6: bool,
    mtu: u16,
    auto_route: bool,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let result = interface(luid, ipv6).and_then(|mut row| {
            row.ForwardingEnabled |= !ipv6;
            row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
            row.DadTransmits = 0;
            row.ManagedAddressConfigurationSupported = false;
            row.OtherStatefulConfigurationSupported = false;
            row.NlMtu = mtu.into();
            if auto_route {
                prefer(&mut row);
            }
            set_interface(row)
        });
        match result {
            // The address family attaches to a new adapter with some delay.
            Err(error) if is(&error, ERROR_NOT_FOUND) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

/// Finds a function that older systems lack, which therefore must not be linked.
fn system_function(library: &str, name: &std::ffi::CStr) -> FARPROC {
    // SAFETY: both names are NUL-terminated, and the library is never unloaded.
    unsafe {
        let library = LoadLibraryExW(
            wide(library).as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if library.is_null() {
            return None;
        }
        GetProcAddress(library, name.as_ptr().cast())
    }
}

type SetInterfaceDnsSettings =
    unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

fn set_dns(luid: NET_LUID_LH, index: u32, ipv6: bool, servers: &[IpAddr]) -> io::Result<()> {
    static SET_DNS: OnceLock<FARPROC> = OnceLock::new();
    let list = servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if let Some(function) =
        *SET_DNS.get_or_init(|| system_function("iphlpapi.dll", c"SetInterfaceDnsSettings"))
    {
        // SAFETY: this is the documented signature.
        let function: SetInterfaceDnsSettings = unsafe { std::mem::transmute(function) };
        let mut identifier = GUID::from_u128(0);
        let mut servers = wide(&list);
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(
                DNS_SETTING_NAMESERVER
                    | DNS_SETTING_REGISTRATION_ENABLED
                    | if ipv6 { DNS_SETTING_IPV6 } else { 0 },
            ),
            NameServer: servers.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: all pointers lead to live values, and the strings are NUL-terminated.
        return unsafe {
            check(ConvertInterfaceLuidToGuid(&luid, &mut identifier))?;
            check(function(identifier, &settings))
        };
    }
    let family = if ipv6 { "ipv6" } else { "ipv4" };
    let interface = format!("name={index}");
    let address = servers.first().map(|server| format!("address={server}"));
    let mut arguments = vec!["interface", family, "set", "dnsservers", &interface];
    match &address {
        Some(address) => arguments.extend(["source=static", address, "validate=no"]),
        None => arguments.push("source=dhcp"),
    }
    let output = Command::new("netsh")
        .args(arguments)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        ))
    }
}

fn flush_dns_cache() {
    static FLUSH: OnceLock<FARPROC> = OnceLock::new();
    if let Some(function) =
        *FLUSH.get_or_init(|| system_function("dnsapi.dll", c"DnsFlushResolverCache"))
    {
        // SAFETY: DnsFlushResolverCache takes no arguments and returns a BOOL.
        let function: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(function) };
        unsafe { function() };
    }
}

/// Tells about a repair or its failure once, until a check finds everything in order again.
#[derive(Default)]
struct Report {
    repaired: bool,
    failed: bool,
}

impl Report {
    /// `result` says whether anything had to be repaired.
    fn update(&mut self, subject: &str, result: io::Result<bool>) {
        match result {
            Ok(false) => *self = Self::default(),
            Ok(true) => {
                if !self.repaired {
                    logging::print(
                        LogLevel::Warning,
                        &format!("[TUN] another program changed the {subject}, restored it"),
                    );
                }
                self.repaired = true;
                self.failed = false;
            }
            Err(error) => {
                if !self.failed {
                    logging::print(
                        LogLevel::Error,
                        &format!("[TUN] restore the {subject}: {error}"),
                    );
                }
                self.failed = true;
            }
        }
    }
}

/// The routes leave with the adapter, the packet filters with their session.
#[derive(Default)]
pub(super) struct Routes {
    device: String,
    luid: NET_LUID_LH,
    index: u32,
    addresses: Vec<IpNet>,
    taken: Vec<(IpNet, IpAddr)>,
    _filters: Option<firewall::Filters>,
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        if !config.auto_route {
            return Ok(Self::default());
        }
        let luid = device.if_luid()?;
        let mut taken = Vec::new();
        let gateways = [
            config.ipv4.first().copied().map(IpNet::V4),
            config.ipv6.first().copied().map(IpNet::V6),
        ];
        for network in gateways.into_iter().flatten() {
            // An address without a neighbour is its own gateway.
            let gateway = super::next_address(network).unwrap_or(network.addr());
            for destination in networks::routed(config, gateway.is_ipv4()) {
                add_route(luid, destination, gateway).map_err(|error| {
                    io::Error::new(error.kind(), format!("add route {destination}: {error}"))
                })?;
                taken.push((destination, gateway));
            }
        }
        flush_dns_cache();
        let filters = config
            .strict_route
            .then(|| firewall::Filters::install(config, device.if_index()?))
            .transpose()?;
        let ipv4 = config.ipv4.iter().copied().map(IpNet::V4);
        let ipv6 = config.ipv6.iter().copied().map(IpNet::V6);
        Ok(Self {
            device: name(device)?,
            luid,
            index: device.if_index()?,
            addresses: ipv4.chain(ipv6).collect(),
            taken,
            _filters: filters,
        })
    }

    /// Other programs may change the interface or the routing table. Without the routes, or if
    /// Windows prefers others, traffic would silently bypass the TUN.
    pub(super) async fn watch(&self) -> io::Result<()> {
        if self.taken.is_empty() {
            return Ok(());
        }
        let mut addresses = Report::default();
        let mut settings = Report::default();
        let mut routes = Report::default();
        let mut told = HashSet::new();
        loop {
            self.check_uplinks(&mut told);
            tokio::time::sleep(CHECK_INTERVAL).await;
            addresses.update("addresses of the interface", self.restore_addresses());
            settings.update("settings of the interface", self.restore_settings());
            // Removing an address also removes routes, so these come last.
            routes.update("routing table", self.restore_routes());
        }
    }

    fn restore_addresses(&self) -> io::Result<bool> {
        let mut changed = false;
        for network in &self.addresses {
            if !has_address(self.luid, network.addr())? {
                add_address(self.luid, *network)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    fn restore_settings(&self) -> io::Result<bool> {
        let mut changed = false;
        for ipv6 in [false, true] {
            if !self.takes(ipv6) {
                continue;
            }
            let mut row = interface(self.luid, ipv6)?;
            if row.UseAutomaticMetric || row.Metric != 0 || row.DisableDefaultRoutes {
                prefer(&mut row);
                set_interface(row)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    fn restore_routes(&self) -> io::Result<bool> {
        let present = egress::networks_through(self.index)?;
        let mut changed = false;
        for (network, gateway) in routes_to_restore(&self.taken, &present) {
            add_route(self.luid, network, gateway)?;
            changed = true;
        }
        Ok(changed)
    }

    fn takes(&self, ipv6: bool) -> bool {
        self.taken
            .iter()
            .any(|(network, _)| network.addr().is_ipv6() == ipv6)
    }

    /// Looks for settings of the other interfaces that lead traffic around the TUN or the
    /// connections of this program back into it. Each problem is told once.
    fn check_uplinks(&self, told: &mut HashSet<String>) {
        let mut tell = |level, message: String| {
            if !told.contains(&message) {
                logging::print(level, &message);
                told.insert(message);
            }
        };
        // Without a default route in the TUN, its routes are more specific than others.
        let default = |ipv6: bool| {
            self.taken
                .iter()
                .any(|(network, _)| network.prefix_len() == 0 && network.addr().is_ipv6() == ipv6)
        };
        for uplink in egress::uplinks(&self.device).unwrap_or_default() {
            let (device, ipv6) = (&uplink.device, uplink.ipv6);
            if !self.takes(ipv6) {
                continue;
            }
            let family = if ipv6 { "IPv6" } else { "IPv4" };
            if uplink.metric == 0 && default(ipv6) {
                tell(
                    LogLevel::Warning,
                    format!(
                        "[TUN] the {family} default route of {device} has metric 0, traffic may \
                         bypass the TUN; use an automatic metric for that interface"
                    ),
                );
            }
            // The interface may disappear at any time.
            let Ok(row) = luid(device).and_then(|luid| interface(luid, ipv6)) else {
                continue;
            };
            if row.ForwardingEnabled {
                tell(
                    LogLevel::Warning,
                    format!(
                        "[TUN] {family} forwarding is enabled on {device}, connections of this \
                         program may not leave through it"
                    ),
                );
            }
            // The uplink may be shared with other programs. Its settings survive a crash.
            if row.WeakHostSend {
                tell(
                    LogLevel::Warning,
                    format!(
                        "[TUN] {family} WeakHostSend is enabled on {device}, connections of this \
                         program may loop back into the TUN"
                    ),
                );
            }
        }
    }
}

fn luid(name: &str) -> io::Result<NET_LUID_LH> {
    let name = wide(name);
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the name is NUL-terminated, and the result is written to a live variable.
    check(unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) })?;
    Ok(luid)
}

impl Drop for Routes {
    fn drop(&mut self) {
        if !self.taken.is_empty() {
            flush_dns_cache();
        }
    }
}

fn routes_to_restore<'a>(
    taken: &'a [(IpNet, IpAddr)],
    present: &'a HashMap<(IpNet, IpAddr), u32>,
) -> impl Iterator<Item = (IpNet, IpAddr)> + 'a {
    taken
        .iter()
        .copied()
        .filter(|key| present.get(key) != Some(&0))
}

fn add_route(luid: NET_LUID_LH, destination: IpNet, gateway: IpAddr) -> io::Result<()> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: the call fills in the row, which stays valid for the second call.
    let code = unsafe {
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix = sockaddr(destination.network());
        row.DestinationPrefix.PrefixLength = destination.prefix_len();
        row.NextHop = sockaddr(gateway);
        row.Metric = 0;
        CreateIpForwardEntry2(&row)
    };
    if code != ERROR_OBJECT_ALREADY_EXISTS {
        return check(code);
    }
    // A VPN may have raised just this route's metric. Read the exact row by LUID, destination
    // and gateway, preserving its other settings and leaving other routes to that prefix alone.
    // SAFETY: the initialized row contains the key and remains valid throughout both calls.
    unsafe {
        check(GetIpForwardEntry2(&mut row))?;
        if row.Metric != 0 {
            row.Metric = 0;
            check(SetIpForwardEntry2(&row))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_only_removes_old_unused_copies_of_the_embedded_library() {
        let root = tempfile::tempdir().unwrap();
        let write = |id: &str, contents: &[u8]| {
            let path = root.path().join(format!("{LIBRARY_DIRECTORY}{id}"));
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join(LIBRARY), contents).unwrap();
            path
        };
        let ours = write("Ab8dE9", WINTUN);
        let active = write("Ef2gH3", WINTUN);
        let other = write("backup", &vec![0; WINTUN.len()]);
        let unrelated = write("user-backup", WINTUN);
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(active.join(LIBRARY))
            .unwrap();
        let now = SystemTime::now();
        remove_old_libraries(root.path(), now);
        assert!(ours.join(LIBRARY).is_file());
        let later = now + Duration::from_secs(120);
        remove_old_libraries(root.path(), later);
        assert!(!ours.exists());
        assert!(active.join(LIBRARY).is_file());
        assert!(other.join(LIBRARY).is_file());
        assert!(unrelated.join(LIBRARY).is_file());
        drop(file);
        remove_old_libraries(root.path(), later);
        assert!(!active.exists());
    }

    #[test]
    fn a_route_needs_its_own_gateway_and_a_zero_metric() {
        let taken = [
            (
                "198.51.100.0/24".parse().unwrap(),
                "198.18.0.2".parse().unwrap(),
            ),
            (
                "2001:db8::/32".parse().unwrap(),
                "fdfe:dcba:9876::2".parse().unwrap(),
            ),
        ];
        let other = (taken[0].0, "198.18.0.3".parse().unwrap());
        let mut present = HashMap::from([(other, 0), (taken[1], 80)]);
        assert_eq!(
            routes_to_restore(&taken, &present).collect::<Vec<_>>(),
            taken
        );
        present.insert(taken[0], 0);
        assert_eq!(
            routes_to_restore(&taken, &present).collect::<Vec<_>>(),
            [taken[1]]
        );
        present.insert(taken[1], 0);
        assert!(routes_to_restore(&taken, &present).next().is_none());
    }
}
