//! Routing, policy rules and addresses through rtnetlink. Routers often ship a reduced `ip`
//! command without JSON output or the rule selectors a TUN needs, so nothing here depends on it.

use std::{
    ffi::{CStr, CString},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::OwnedFd,
    time::Duration,
};

use ipnet::IpNet;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, netlink, recv, sendto,
    socket_with,
    sockopt::{Timeout, set_socket_timeout},
};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_ECHO: u16 = 0x8;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP_INTR: u16 = 0x10;
const HEADER: usize = 16;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const RTPROT_BOOT: u8 = 3;
const RTN_UNICAST: u8 = 1;
const RTM_F_CLONED: u32 = 0x200;
const RTNH_F_DEAD: u32 = 1;
const RTNH_F_LINKDOWN: u32 = 16;
pub(crate) const MAIN_TABLE: u32 = 254;

const FIB_RULE_INVERT: u32 = 2;
const FR_ACT_TO_TBL: u8 = 1;

/// The bits of the marks of Android that name a network, and the one that a VPN app sets on its
/// own sockets to keep them out of its VPN.
const ANDROID_NETWORK_MASK: u32 = 0xffff;
pub(crate) const ANDROID_PROTECTED: u32 = 0x20000;
const ATTEMPTS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

impl Family {
    pub(crate) fn of(address: IpAddr) -> Self {
        if address.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    fn number(self) -> u8 {
        match self {
            Self::V4 => libc::AF_INET as u8,
            Self::V6 => libc::AF_INET6 as u8,
        }
    }

    fn address(self, data: &[u8]) -> Option<IpAddr> {
        match self {
            Self::V4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into()),
            Self::V6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into()),
        }
    }

    fn unspecified(self) -> IpAddr {
        match self {
            Self::V4 => Ipv4Addr::UNSPECIFIED.into(),
            Self::V6 => Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}

pub(crate) struct Route {
    pub network: IpNet,
    pub device: u32,
    pub metric: u32,
    pub table: u32,
    pub usable: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum Action {
    #[default]
    Nop,
    Lookup(u32),
    Goto(u32),
    Unreachable,
}

/// Linux FRA_SPORT_RANGE / FRA_DPORT_RANGE，端点均包含在内。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PortRange {
    Source(u16, u16),
    Destination(u16, u16),
}

/// A policy rule. Selectors left empty match everything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Rule {
    pub priority: u32,
    pub action: Action,
    pub invert: bool,
    pub from: Option<IpNet>,
    pub to: Option<IpNet>,
    pub input: Option<String>,
    pub output: Option<String>,
    pub mark: Option<u32>,
    /// The bits of the mark to compare, all of them if there is only a mark.
    pub mask: Option<u32>,
    pub port: Option<PortRange>,
    pub uids: Option<(u32, u32)>,
    pub suppress_prefix: Option<u32>,
}

/// One request being built: a fixed header followed by attributes.
struct Request {
    kind: u16,
    flags: u16,
    body: Vec<u8>,
}

impl Request {
    fn new(kind: u16, flags: u16, header: &[u8]) -> Self {
        Self {
            kind,
            flags: NLM_F_REQUEST | flags,
            body: header.to_vec(),
        }
    }

    fn attribute(&mut self, kind: u16, data: &[u8]) {
        let length = (4 + data.len()) as u16;
        self.body.extend_from_slice(&length.to_ne_bytes());
        self.body.extend_from_slice(&kind.to_ne_bytes());
        self.body.extend_from_slice(data);
        self.body.resize(self.body.len().next_multiple_of(4), 0);
    }

    fn address(&mut self, kind: u16, address: IpAddr) {
        match address {
            IpAddr::V4(address) => self.attribute(kind, &address.octets()),
            IpAddr::V6(address) => self.attribute(kind, &address.octets()),
        }
    }

    fn number(&mut self, kind: u16, value: u32) {
        self.attribute(kind, &value.to_ne_bytes());
    }

    fn send(&self) -> io::Result<OwnedFd> {
        // NETLINK_ROUTE is protocol zero.
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let kernel = netlink::SocketAddrNetlink::new(0, 0);
        bind(&socket, &kernel)?;
        // The kernel answers right away; a lost answer must not block the caller for good.
        set_socket_timeout(&socket, Timeout::Recv, Some(Duration::from_secs(5)))?;
        let mut message = Vec::with_capacity(HEADER + self.body.len());
        message.extend_from_slice(&((HEADER + self.body.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&self.kind.to_ne_bytes());
        message.extend_from_slice(&self.flags.to_ne_bytes());
        message.extend_from_slice(&1u32.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(&self.body);
        sendto(&socket, &message, SendFlags::empty(), &kernel)?;
        Ok(socket)
    }

    fn apply(&mut self) -> io::Result<()> {
        self.acknowledge(|_| {})
    }

    fn acknowledge(&mut self, mut echo: impl FnMut(&[u8])) -> io::Result<()> {
        self.flags |= NLM_F_ACK;
        let socket = self.send()?;
        let mut buffer = vec![0; 8192];
        loop {
            let (size, _) = recv(&socket, &mut buffer[..], RecvFlags::empty())?;
            for (kind, _, data) in messages(&buffer[..size]) {
                if kind == NLMSG_ERROR {
                    // Some kernels do not echo a change. Never wait past the ACK.
                    return error(data);
                }
                if kind == self.kind {
                    echo(data);
                }
            }
        }
    }

    fn dump<T>(&self, mut parse: impl FnMut(&[u8]) -> Option<T>) -> io::Result<Vec<T>> {
        let mut buffer = vec![0; 64 * 1024];
        for _ in 0..ATTEMPTS {
            let socket = self.send()?;
            let mut items = Vec::new();
            let mut interrupted = false;
            'read: loop {
                let (size, _) = recv(&socket, &mut buffer[..], RecvFlags::empty())?;
                for (kind, flags, data) in messages(&buffer[..size]) {
                    // The table changed during the dump, which may have missed entries.
                    interrupted |= flags & NLM_F_DUMP_INTR != 0;
                    match kind {
                        NLMSG_DONE => break 'read,
                        NLMSG_ERROR => error(data)?,
                        _ => items.extend(parse(data)),
                    }
                }
            }
            if !interrupted {
                return Ok(items);
            }
        }
        Err(io::Error::other("the routing tables keep changing"))
    }
}

fn error(data: &[u8]) -> io::Result<()> {
    let code = data
        .first_chunk()
        .map_or(-libc::EPROTO, |code| i32::from_ne_bytes(*code));
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-code))
    }
}

/// Splits a datagram into `(type, flags, payload)`.
fn messages(mut data: &[u8]) -> impl Iterator<Item = (u16, u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = number(data)? as usize;
        if length < HEADER || length > data.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        let flags = u16::from_ne_bytes([data[6], data[7]]);
        let payload = &data[HEADER..length];
        data = &data[length.next_multiple_of(4).min(data.len())..];
        Some((kind, flags, payload))
    })
}

fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes(*data.first_chunk()?));
        if length < 4 || length > data.len() {
            return None;
        }
        // The upper two bits mark nested and byte-swapped attributes.
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        let value = &data[4..length];
        data = &data[length.next_multiple_of(4).min(data.len())..];
        Some((kind, value))
    })
}

fn number(data: &[u8]) -> Option<u32> {
    data.first_chunk().map(|value| u32::from_ne_bytes(*value))
}

fn describe(action: &str, subject: impl std::fmt::Display, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{action} {subject}: {error}"))
}

pub(crate) fn device_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name).map_err(io::Error::other)?;
    // SAFETY: the name is NUL-terminated and only read during the call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

pub(crate) fn device_name(index: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size the call requires and stays valid.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return None;
    }
    // SAFETY: the kernel wrote a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

/// Whether the device is administratively up.
pub(crate) fn device_up(index: u32) -> bool {
    let Some(name) = device_name(index) else {
        return false;
    };
    std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().strip_prefix("0x")?, 16).ok())
        .is_none_or(|flags| flags & libc::IFF_UP as u32 != 0)
}

fn route_header(family: Family, prefix: u8, table: u32) -> [u8; 12] {
    let mut header = [0; 12];
    header[0] = family.number();
    header[1] = prefix;
    // Larger tables only fit the attribute.
    header[4] = u8::try_from(table).unwrap_or(0);
    header
}

pub(crate) fn routes(family: Family) -> io::Result<Vec<Route>> {
    Request::new(RTM_GETROUTE, NLM_F_DUMP, &route_header(family, 0, 0)).dump(|data| {
        let (header, rest) = data.split_first_chunk::<12>()?;
        let flags = number(&header[8..])?;
        // Without IPv6 the kernel answers with the entries of all families.
        if header[0] != family.number() {
            return None;
        }
        if header[7] != RTN_UNICAST || flags & RTM_F_CLONED != 0 {
            return None;
        }
        let mut table = u32::from(header[4]);
        let mut address = family.unspecified();
        let (mut device, mut metric) = (0, 0);
        for (kind, value) in attributes(rest) {
            match kind {
                1 => address = family.address(value)?,
                4 => device = number(value)?,
                6 => metric = number(value)?,
                15 => table = number(value)?,
                _ => {}
            }
        }
        (device != 0).then_some(Route {
            network: IpNet::new(address, header[1]).ok()?,
            device,
            metric,
            table,
            usable: flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN) == 0,
        })
    })
}

fn route_request(
    kind: u16,
    flags: u16,
    network: IpNet,
    gateway: Option<IpAddr>,
    device: u32,
    table: u32,
) -> Request {
    let family = Family::of(network.addr());
    let mut header = route_header(family, network.prefix_len(), table);
    header[5] = RTPROT_BOOT;
    // Without a gateway the destinations are on the link itself.
    header[6] = if gateway.is_none() && family == Family::V4 {
        253
    } else {
        0
    };
    header[7] = RTN_UNICAST;
    let mut request = Request::new(kind, flags, &header);
    if network.prefix_len() > 0 {
        request.address(1, network.network());
    }
    if let Some(gateway) = gateway {
        request.address(5, gateway);
    }
    request.number(4, device);
    request.number(15, table);
    request
}

pub(crate) fn add_route(
    network: IpNet,
    gateway: Option<IpAddr>,
    device: u32,
    table: u32,
) -> io::Result<()> {
    route_request(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        network,
        gateway,
        device,
        table,
    )
    .apply()
    .map_err(|error| describe("add route", network, &error))
}

pub(crate) fn delete_route(
    network: IpNet,
    gateway: Option<IpAddr>,
    device: u32,
    table: u32,
) -> io::Result<()> {
    route_request(RTM_DELROUTE, 0, network, gateway, device, table)
        .apply()
        .map_err(|error| describe("delete route", network, &error))
}

/// The priorities of all rules of a family, one entry for each rule.
pub(crate) fn rule_priorities(family: Family) -> io::Result<Vec<u32>> {
    let mut header = [0; 12];
    header[0] = family.number();
    Request::new(RTM_GETRULE, NLM_F_DUMP, &header).dump(|data| {
        let (header, rest) = data.split_first_chunk::<12>()?;
        if header[0] != family.number() {
            return None;
        }
        // The kernel leaves out the priority of the first rule, which is zero.
        let priority = attributes(rest).find(|(kind, _)| *kind == 6);
        priority.map_or(Some(0), |(_, value)| number(value))
    })
}

/// Keep unrecognised rules as None. A caller checking ownership must see them too.
pub(crate) fn rules(
    family: Family,
    output: Option<&str>,
    selected: impl Fn(u32) -> bool,
) -> io::Result<Vec<(u32, Option<Rule>)>> {
    let mut header = [0; 12];
    header[0] = family.number();
    Request::new(RTM_GETRULE, NLM_F_DUMP, &header).dump(|data| {
        let (header, rest) = data.split_first_chunk::<12>()?;
        if header[0] != family.number() {
            return None;
        }
        let priority = attributes(rest)
            .find(|(kind, _)| *kind == 6)
            .map_or(Some(0), |(_, value)| number(value))?;
        if !selected(priority) {
            return None;
        }
        if let Some(device) = output {
            // A delete specifying FRA_OIFNAME cannot match a rule for another
            // interface or a rule with no OIF, including the priority-zero local rule.
            let (_, value) = attributes(rest).find(|(kind, _)| *kind == 17)?;
            if CStr::from_bytes_until_nul(value).ok()?.to_bytes() != device.as_bytes() {
                return None;
            }
        }
        Some((priority, Rule::decode(family, header, rest)))
    })
}

/// What a policy rule of Android says about the network it leads to.
struct NetworkRule {
    mask: u32,
    uids: bool,
    table: u32,
}

/// The network that Android currently uses by default.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct AndroidNetwork {
    /// Every network has a table of its own. The main table stays empty.
    pub table: Option<u32>,
    /// Whether an app provides a VPN.
    pub vpn: bool,
}

impl AndroidNetwork {
    /// The rules have to be in the order of their priorities.
    fn select(rules: impl IntoIterator<Item = NetworkRule>, use_vpn: bool) -> Self {
        let mut network = Self::default();
        for rule in rules {
            if rule.mask == ANDROID_PROTECTED && rule.uids {
                network.vpn = true;
                // A rule without a table only blocks apps while their VPN is not connected.
                if use_vpn && rule.table != 0 {
                    network.table = Some(rule.table);
                    break;
                }
            } else if rule.mask == ANDROID_NETWORK_MASK && rule.table != 0 {
                network.table = Some(rule.table);
                break;
            }
        }
        network
    }
}

pub(crate) fn android_network() -> io::Result<AndroidNetwork> {
    let mut rules = network_rules(Family::V4)?;
    rules.extend(network_rules(Family::V6)?);
    Ok(AndroidNetwork::select(rules, uses_android_vpn()))
}

/// Whether to leave through the VPN of another app, which mihomo does unless told otherwise.
pub(crate) fn uses_android_vpn() -> bool {
    !std::env::var("DISABLE_OVERRIDE_ANDROID_VPN")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
}

fn network_rules(family: Family) -> io::Result<Vec<NetworkRule>> {
    let mut header = [0; 12];
    header[0] = family.number();
    Request::new(RTM_GETRULE, NLM_F_DUMP, &header).dump(|data| {
        let (header, rest) = data.split_first_chunk::<12>()?;
        if header[0] != family.number() {
            return None;
        }
        let mut rule = NetworkRule {
            mask: 0,
            uids: false,
            table: u32::from(header[4]),
        };
        for (kind, value) in attributes(rest) {
            match kind {
                15 => rule.table = number(value)?,
                16 => rule.mask = number(value)?,
                20 => rule.uids = true,
                _ => {}
            }
        }
        if header[7] != FR_ACT_TO_TBL {
            rule.table = 0;
        }
        Some(rule)
    })
}

impl Rule {
    /// Inverse of request for the subset we install. The kernel adds a few defaults on dump.
    fn decode(family: Family, header: &[u8; 12], rest: &[u8]) -> Option<Self> {
        const UNRESOLVED: u32 = 4; // A goto target can itself be missing.
        const INPUT_DETACHED: u32 = 8;
        const OUTPUT_DETACHED: u32 = 16;
        let flags = number(&header[8..])?;
        if header[3] != 0
            || flags & !(FIB_RULE_INVERT | UNRESOLVED | INPUT_DETACHED | OUTPUT_DETACHED) != 0
        {
            return None;
        }
        let mut rule = Self {
            invert: flags & FIB_RULE_INVERT != 0,
            ..Self::default()
        };
        let mut table = u32::from(header[4]);
        let mut target = None;
        for (kind, value) in attributes(rest) {
            match kind {
                1 => rule.to = Some(IpNet::new(family.address(value)?, header[1]).ok()?),
                2 => rule.from = Some(IpNet::new(family.address(value)?, header[2]).ok()?),
                3 | 17 => {
                    let name = CStr::from_bytes_until_nul(value)
                        .ok()?
                        .to_str()
                        .ok()?
                        .to_owned();
                    if kind == 3 {
                        rule.input = Some(name);
                    } else {
                        rule.output = Some(name);
                    }
                }
                4 => target = Some(number(value)?),
                6 => rule.priority = number(value)?,
                10 => rule.mark = Some(number(value)?),
                14 => {
                    let prefix = number(value)?;
                    rule.suppress_prefix = (prefix != u32::MAX).then_some(prefix);
                }
                15 => table = number(value)?,
                16 => rule.mask = Some(number(value)?),
                20 => rule.uids = Some((number(value)?, number(value.get(4..)?)?)),
                21 if value == [0] => {} // FRA_PROTOCOL, unspecified by our requests
                23 | 24 if rule.port.is_none() => {
                    let [a, b, c, d] = *value.first_chunk::<4>()?;
                    let start = u16::from_ne_bytes([a, b]);
                    let end = u16::from_ne_bytes([c, d]);
                    rule.port = Some(if kind == 23 {
                        PortRange::Source(start, end)
                    } else {
                        PortRange::Destination(start, end)
                    });
                }
                // Newer kernels add an all-ones mask to an exact port selector.
                28 | 29 if value == [0xff, 0xff] => {}
                _ => return None,
            }
        }
        if rule.mark.is_some() && rule.mask == Some(u32::MAX) {
            rule.mask = None;
        }
        rule.action = match (header[7], table, target) {
            (FR_ACT_TO_TBL, table, None) => Action::Lookup(table),
            (2, 0, Some(target)) => Action::Goto(target),
            (3, 0, None) => Action::Nop,
            (7, 0, None) => Action::Unreachable,
            _ => return None,
        };
        Some(rule)
    }

    fn request(&self, kind: u16, flags: u16, family: Family) -> Request {
        let (action, table) = match self.action {
            Action::Lookup(table) => (FR_ACT_TO_TBL, table),
            Action::Goto(_) => (2, 0),
            Action::Nop => (3, 0),
            Action::Unreachable => (7, 0),
        };
        let prefix = |network: Option<IpNet>| network.map_or(0, |network| network.prefix_len());
        let mut header = [0; 12];
        header[0] = family.number();
        header[1] = prefix(self.to);
        header[2] = prefix(self.from);
        header[4] = u8::try_from(table).unwrap_or(0);
        header[7] = action;
        if self.invert {
            header[8..].copy_from_slice(&FIB_RULE_INVERT.to_ne_bytes());
        }
        let mut request = Request::new(kind, flags, &header);
        request.number(6, self.priority);
        if let Some(network) = self.to {
            request.address(1, network.network());
        }
        if let Some(network) = self.from {
            request.address(2, network.network());
        }
        // FRA_IIFNAME and FRA_OIFNAME include the terminating NUL.
        for (kind, device) in [(3, &self.input), (17, &self.output)] {
            if let Some(device) = device {
                request.attribute(kind, &[device.as_bytes(), &[0]].concat());
            }
        }
        if let Action::Goto(target) = self.action {
            request.number(4, target);
        }
        if let Some(mark) = self.mark {
            request.number(10, mark);
        }
        if let Some(mask) = self.mask {
            request.number(16, mask);
        }
        if table != 0 {
            request.number(15, table);
        }
        if let Some(length) = self.suppress_prefix {
            request.number(14, length);
        }
        if let Some((start, end)) = self.uids {
            request.attribute(20, &[start.to_ne_bytes(), end.to_ne_bytes()].concat());
        }
        if let Some(port) = self.port {
            let (kind, start, end) = match port {
                PortRange::Source(start, end) => (23, start, end),
                PortRange::Destination(start, end) => (24, start, end),
            };
            request.attribute(kind, &[start.to_ne_bytes(), end.to_ne_bytes()].concat());
        }
        request
    }

    pub(crate) fn add(&self, family: Family) -> io::Result<()> {
        self.request(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, family)
            .apply()
            .map_err(|error| describe("add rule", self.priority, &error))
    }

    /// Old kernels may silently omit a selector. Only trust the echo of our own creation,
    /// never relax matching against later dumps of other programs' rules.
    pub(crate) fn add_with_echo(&mut self, family: Family) -> io::Result<()> {
        self.request(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO, family)
            .acknowledge(|message| self.record_echo(family, message))
            .map_err(|error| describe("add rule", self.priority, &error))
    }

    fn record_echo(&mut self, family: Family, message: &[u8]) {
        let Some((header, rest)) = message.split_first_chunk::<12>() else {
            return;
        };
        if header[0] != family.number() {
            return;
        }
        let Some(actual) = Self::decode(family, header, rest) else {
            return;
        };
        if actual == *self {
            return;
        }
        // Linux introduced FRA_PROTOCOL together with FRA_DPORT_RANGE.
        let mut legacy = self.clone();
        if !attributes(rest).any(|(kind, _)| kind == 21) {
            legacy.port = None;
        }
        legacy.uids = None;
        legacy.output = None;
        if actual == legacy {
            *self = actual;
        }
    }

    /// Equal priorities are ordered by insertion. Append a copy before deleting the first
    /// match so packets are still covered throughout the move. The caller checks ownership.
    pub(crate) fn move_to_end(&self, family: Family) -> io::Result<()> {
        self.request(RTM_NEWRULE, NLM_F_CREATE, family)
            .apply()
            .map_err(|error| describe("append rule", self.priority, &error))?;
        self.delete(family)
    }

    pub(crate) fn delete(&self, family: Family) -> io::Result<()> {
        self.request(RTM_DELRULE, 0, family)
            .apply()
            .map_err(|error| describe("delete rule", self.priority, &error))
    }
}

/// Deletes one rule with this priority, whatever its selectors are.
pub(crate) fn delete_priority(family: Family, priority: u32) -> io::Result<()> {
    let mut header = [0; 12];
    header[0] = family.number();
    let mut request = Request::new(RTM_DELRULE, 0, &header);
    request.number(6, priority);
    request
        .apply()
        .map_err(|error| describe("delete rule", priority, &error))
}

/// Adds an address, or refreshes one that is still there. IPv6 duplicate detection is skipped.
pub(crate) fn add_address(device: u32, network: IpNet) -> io::Result<()> {
    const IFA_F_NODAD: u8 = 2;
    let family = Family::of(network.addr());
    let mut header = [0; 8];
    header[0] = family.number();
    header[1] = network.prefix_len();
    header[2] = if family == Family::V6 { IFA_F_NODAD } else { 0 };
    header[4..].copy_from_slice(&device.to_ne_bytes());
    let mut request = Request::new(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, &header);
    request.address(2, network.addr());
    request.address(1, network.addr());
    request
        .apply()
        .map_err(|error| describe("add address", network, &error))
}

/// Sets the MTU of a device and takes it up.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn enable_device(device: u32, mtu: u32) -> io::Result<()> {
    let up = (libc::IFF_UP as u32).to_ne_bytes();
    let mut header = [0; 16];
    header[4..8].copy_from_slice(&device.to_ne_bytes());
    header[8..12].copy_from_slice(&up);
    header[12..].copy_from_slice(&up);
    let mut request = Request::new(RTM_NEWLINK, 0, &header);
    request.number(4, mtu);
    request.apply()
}

/// The addresses of all devices, with the index of the device.
pub(crate) fn addresses(family: Family) -> io::Result<Vec<(u32, IpNet)>> {
    let mut header = [0; 8];
    header[0] = family.number();
    Request::new(RTM_GETADDR, NLM_F_DUMP, &header).dump(|data| {
        let (header, rest) = data.split_first_chunk::<8>()?;
        if header[0] != family.number() {
            return None;
        }
        let device = number(&header[4..])?;
        let (mut local, mut address) = (None, None);
        for (kind, value) in attributes(rest) {
            match kind {
                1 => address = family.address(value),
                2 => local = family.address(value),
                _ => {}
            }
        }
        // For a point-to-point link the plain address is that of the peer.
        let network = IpNet::new(local.or(address)?, header[1]).ok()?;
        Some((device, network))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_routes_and_addresses_of_the_loopback_device() {
        let loopback = addresses(Family::V4)
            .unwrap()
            .into_iter()
            .find(|(_, network)| network.addr().is_loopback())
            .unwrap();
        assert_eq!(loopback.1, "127.0.0.1/8".parse().unwrap());
        let name = device_name(loopback.0).unwrap();
        assert_eq!(device_index(&name).unwrap(), loopback.0);
        // The kernel keeps loopback addresses in its local table, which only holds local routes.
        assert!(
            routes(Family::V4)
                .unwrap()
                .iter()
                .all(|route| route.table != 255)
        );
        assert!(rule_priorities(Family::V4).unwrap().contains(&32766));
    }

    #[test]
    fn selects_the_table_of_the_current_android_network() {
        let select = |rules: &[(u32, bool, u32)], use_vpn| {
            let rules = rules
                .iter()
                .map(|&(mask, uids, table)| NetworkRule { mask, uids, table });
            let network = AndroidNetwork::select(rules, use_vpn);
            (network.table, network.vpn)
        };
        let wifi = (0xffff, false, 1021);
        let vpn = (0x20000, true, 1035);
        assert_eq!(select(&[(0, false, 255), wifi], true), (Some(1021), false));
        assert_eq!(select(&[vpn, wifi], true), (Some(1035), true));
        assert_eq!(select(&[vpn, wifi], false), (Some(1021), true));
        // Our own rule has no UIDs, and one that blocks apps without a VPN has no table.
        let own = (0x20000, false, 0);
        assert_eq!(select(&[own, wifi], true), (Some(1021), false));
        let blocking = (0x20000, true, 0);
        assert_eq!(select(&[blocking, wifi], true), (Some(1021), true));
        assert_eq!(select(&[(0, false, 254)], true), (None, false));
    }

    #[test]
    fn encodes_rule_selectors_as_the_kernel_expects() {
        let rule = Rule {
            priority: 9001,
            action: Action::Lookup(2022),
            invert: true,
            port: Some(PortRange::Destination(53, 53)),
            suppress_prefix: Some(0),
            input: Some("lo".into()),
            output: Some("tun0".into()),
            mask: Some(ANDROID_PROTECTED),
            ..Rule::default()
        };
        let request = rule.request(RTM_NEWRULE, 0, Family::V4);
        let (header, rest) = request.body.split_first_chunk::<12>().unwrap();
        assert_eq!(header[4], 0, "a large table only fits the attribute");
        assert_eq!(header[7], 1);
        assert_eq!(number(&header[8..]), Some(FIB_RULE_INVERT));
        assert_eq!(Rule::decode(Family::V4, header, rest), Some(rule));
        let attributes = attributes(rest).collect::<Vec<_>>();
        assert!(attributes.contains(&(6, &9001u32.to_ne_bytes())));
        assert!(attributes.contains(&(15, &2022u32.to_ne_bytes())));
        assert!(attributes.contains(&(14, &[0; 4])));
        assert!(attributes.contains(&(16, &ANDROID_PROTECTED.to_ne_bytes())));
        assert!(attributes.iter().all(|(kind, _)| *kind != 10));
        assert!(attributes.contains(&(3, b"lo\0")));
        assert!(attributes.contains(&(17, b"tun0\0")));
        assert!(attributes.contains(&(24, &[53u16.to_ne_bytes(), 53u16.to_ne_bytes()].concat())));
    }

    #[test]
    fn port_selectors_keep_their_direction_and_both_endpoints() {
        for family in [Family::V4, Family::V6] {
            for (port, kind) in [
                (PortRange::Source(1024, 2048), 23),
                (PortRange::Destination(8000, 8010), 24),
                (PortRange::Source(443, 443), 23),
            ] {
                let rule = Rule {
                    priority: 9100,
                    port: Some(port),
                    action: Action::Goto(9110),
                    ..Rule::default()
                };
                let mut request = rule.request(RTM_NEWRULE, 0, family);
                let decode = |request: &Request| {
                    let (header, rest) = request.body.split_first_chunk::<12>().unwrap();
                    Rule::decode(family, header, rest)
                };
                assert!(attributes(&request.body[12..]).any(|(k, _)| k == kind));
                assert_eq!(decode(&request), Some(rule));
                request.attribute(kind + 5, &0xff00u16.to_ne_bytes());
                assert!(decode(&request).is_none());
            }
        }
    }

    #[test]
    fn a_dump_includes_kernel_defaults_but_unknown_selectors_are_foreign() {
        let decode = |request: &Request| {
            let (header, rest) = request.body.split_first_chunk::<12>().unwrap();
            Rule::decode(Family::V6, header, rest)
        };
        let rule = Rule {
            priority: 9000,
            action: Action::Goto(9010),
            from: Some("fd00::/64".parse().unwrap()),
            input: Some("tun0".into()),
            mark: Some(0x2023),
            uids: Some((10000, 10010)),
            ..Rule::default()
        };
        let mut dumped = rule.request(RTM_NEWRULE, 0, Family::V6);
        dumped.body[8..12].copy_from_slice(&4u32.to_ne_bytes()); // target removed
        dumped.number(14, u32::MAX);
        dumped.number(16, u32::MAX);
        dumped.attribute(21, &[0]);
        assert_eq!(decode(&dumped), Some(rule));
        dumped.attribute(22, &[6]); // another program restricted its rule to TCP
        assert_eq!(decode(&dumped), None);

        let dns = Rule {
            priority: 9001,
            action: Action::Lookup(MAIN_TABLE),
            port: Some(PortRange::Destination(53, 53)),
            ..Rule::default()
        };
        let mut dumped = dns.request(RTM_NEWRULE, 0, Family::V6);
        dumped.attribute(29, &u16::MAX.to_ne_bytes());
        assert_eq!(decode(&dumped), Some(dns));
        dumped.attribute(99, &[1]);
        assert_eq!(decode(&dumped), None);
    }

    #[test]
    fn only_an_unambiguous_echo_can_record_an_omitted_selector() {
        let family = Family::V4;
        let installed = Rule {
            priority: 9001,
            action: Action::Lookup(MAIN_TABLE),
            invert: true,
            suppress_prefix: Some(0),
            ..Rule::default()
        };
        let legacy = installed.request(RTM_NEWRULE, 0, family);
        let mut request = Rule {
            port: Some(PortRange::Destination(53, 53)),
            ..installed.clone()
        };
        let mut current = installed.request(RTM_NEWRULE, 0, family);
        current.attribute(21, &[0]);
        request.record_echo(family, &current.body);
        assert_eq!(request.port, Some(PortRange::Destination(53, 53)));
        request.record_echo(family, &legacy.body);
        assert_eq!(request, installed);

        let mut uid = Rule {
            uids: Some((10000, 10005)),
            ..installed.clone()
        };
        let mut unknown = installed.request(RTM_NEWRULE, 0, family);
        unknown.attribute(99, &[1]);
        for message in [&[][..], &unknown.body] {
            uid.record_echo(family, message);
            assert!(uid.uids.is_some());
        }
        uid.record_echo(family, &legacy.body);
        assert_eq!(uid, installed);

        let mut output = Rule {
            output: Some("tun0".into()),
            ..installed.clone()
        };
        output.record_echo(family, &unknown.body);
        assert_eq!(output.output.as_deref(), Some("tun0"));
        output.record_echo(family, &legacy.body);
        assert_eq!(output, installed);
    }
}
