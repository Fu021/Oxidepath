use std::{
    io::{self, Write},
    net::IpAddr,
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    process::Command,
    sync::OnceLock,
    time::{Duration, Instant},
};

use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
                DNS_SETTING_NAMESERVER, DNS_SETTING_REGISTRATION_ENABLED, GetIpInterfaceEntry,
                InitializeIpForwardEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET,
        },
        Storage::FileSystem::FILE_SHARE_READ,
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
    egress::{check, wide},
    logging,
};

mod firewall;

const ATTEMPTS: usize = 3;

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
    _file: std::fs::File,
    _directory: tempfile::TempDir,
}

fn library() -> io::Result<&'static Library> {
    static LIBRARY: OnceLock<Library> = OnceLock::new();
    if let Some(library) = LIBRARY.get() {
        return Ok(library);
    }
    let directory = tempfile::Builder::new().prefix("oxidepath-").tempdir()?;
    let path = directory.path().join("wintun.dll");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(WINTUN)?;
    drop(file);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let mut written = Vec::with_capacity(WINTUN.len());
    io::Read::read_to_end(&mut file, &mut written)?;
    if written != WINTUN {
        return Err(io::Error::other("the Wintun library was modified"));
    }
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("the temporary directory has an invalid name"))?;
    Ok(LIBRARY.get_or_init(|| Library {
        path,
        _file: file,
        _directory: directory,
    }))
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
    let mut attempt = 1;
    let device = loop {
        let started = Instant::now();
        let error = match DeviceBuilder::new()
            .name(name)
            .description("Oxidepath")
            .device_guid(identifier)
            .wintun_file(library.path.clone())
            .ring_capacity(0x80_0000)
            .build_async()
        {
            Ok(device) => break device,
            Err(error) => error,
        };
        // Like mihomo, only retry when the driver timed out, as it does right after a boot.
        if attempt == ATTEMPTS || started.elapsed() < Duration::from_secs(1) {
            return Err(error);
        }
        logging::print(
            LogLevel::Warning,
            &format!("Start Tun interface timeout: {error} [retrying {attempt}/{ATTEMPTS}]"),
        );
        attempt += 1;
    };
    let luid = device.if_luid()?;
    let networks = config.ipv4.iter().copied().map(IpNet::V4);
    for network in networks.chain(config.ipv6.iter().copied().map(IpNet::V6)) {
        add_address(luid, network).map_err(|error| {
            io::Error::new(error.kind(), format!("set address {network}: {error}"))
        })?;
    }
    for (ipv6, used) in [
        (false, !config.ipv4.is_empty()),
        (true, !config.ipv6.is_empty()),
    ] {
        if used {
            configure_interface(luid, ipv6, mtu, config.auto_route)?;
            let servers = match config.dns_mode_or_default() {
                "disabled" => Vec::new(),
                _ => config
                    .dns_servers()
                    .into_iter()
                    .filter(|server| server.is_ipv6() == ipv6)
                    .collect(),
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
    let code = unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Address = sockaddr(network.addr());
        row.OnLinkPrefixLength = network.prefix_len();
        row.DadState = IpDadStatePreferred;
        CreateUnicastIpAddressEntry(&row)
    };
    match code {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}

fn configure_interface(
    luid: NET_LUID_LH,
    ipv6: bool,
    mtu: u16,
    auto_route: bool,
) -> io::Result<()> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: the row selects the interface, and receives and then carries its settings.
        let code = unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.Family = family;
            row.InterfaceLuid = luid;
            match GetIpInterfaceEntry(&mut row) {
                0 => {
                    row.ForwardingEnabled |= !ipv6;
                    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
                    row.DadTransmits = 0;
                    row.ManagedAddressConfigurationSupported = false;
                    row.OtherStatefulConfigurationSupported = false;
                    row.NlMtu = mtu.into();
                    if auto_route {
                        row.UseAutomaticMetric = false;
                        row.Metric = 0;
                    }
                    // Windows refuses the value it reports itself.
                    row.SitePrefixLength = 0;
                    SetIpInterfaceEntry(&mut row)
                }
                code => code,
            }
        };
        // The address family attaches to a new adapter with some delay.
        if code == ERROR_NOT_FOUND && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        return check(code);
    }
}

/// Finds a function that older systems lack, which therefore must not be linked.
fn system_function(
    library: &str,
    name: &std::ffi::CStr,
) -> Option<unsafe extern "system" fn() -> isize> {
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
    let list = servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if let Some(function) = system_function("iphlpapi.dll", c"SetInterfaceDnsSettings") {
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
    if let Some(function) = system_function("dnsapi.dll", c"DnsFlushResolverCache") {
        // SAFETY: the function takes no arguments and returns an integer.
        unsafe { function() };
    }
}

/// The routes leave with the adapter, the packet filters with their session.
pub(super) struct Routes {
    auto_route: bool,
    _filters: Option<firewall::Filters>,
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        if !config.auto_route {
            return Ok(Self {
                auto_route: false,
                _filters: None,
            });
        }
        let luid = device.if_luid()?;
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
            }
        }
        flush_dns_cache();
        let filters = config
            .strict_route
            .then(|| firewall::Filters::install(config, device.if_index()?))
            .transpose()?;
        Ok(Self {
            auto_route: true,
            _filters: filters,
        })
    }

    pub(super) async fn watch(&self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if self.auto_route {
            flush_dns_cache();
        }
    }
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
    match code {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => check(code),
    }
}
