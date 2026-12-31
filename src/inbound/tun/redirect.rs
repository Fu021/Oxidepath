use std::{
    collections::HashMap,
    env,
    fmt::Write as _,
    fs,
    io::{self, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    process::{self, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};

use crate::{
    config::LogLevel,
    dns, logging,
    netlink::{self, Family},
    rules::provider::{RuleProvider, Rules},
    runtime::Runtime,
};

use super::{Config, MAX_CLIENTS, ServeContext, hijacks_dns, notifications::Changes};
use crate::inbound::{run, tcp, transparent};

mod fw4;
mod iptables;

const TABLE_PREFIX: &str = "oxidepath_tun_";
static NEXT_TABLE: AtomicU32 = AtomicU32::new(0);

pub(super) struct Redirect {
    rules: InstalledRules,
    listener: TcpListener,
}

enum InstalledRules {
    Nftables {
        table: Table,
        _accepted: Option<fw4::Accepted>,
    },
    Iptables(iptables::Chains),
}

/// The program that manages the rules.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Backend {
    Nftables,
    Iptables,
}

impl Backend {
    /// Prefers nftables like mihomo, which never uses it on Android.
    pub(super) fn detect() -> io::Result<Self> {
        let nftables = if cfg!(target_os = "android") {
            Err(io::ErrorKind::Unsupported.into())
        } else if env::var("DISABLE_NFTABLES").is_ok_and(|value| go_true(&value)) {
            Err(io::Error::other("disabled by DISABLE_NFTABLES"))
        } else {
            tables()
        };
        let Err(nftables) = nftables else {
            return Ok(Self::Nftables);
        };
        match iptables::Chains::supported() {
            Ok(()) => Ok(Self::Iptables),
            Err(error) if cfg!(target_os = "android") => Err(error),
            Err(error) => Err(io::Error::new(
                error.kind(),
                format!("auto-redirect requires nftables ({nftables}) or iptables ({error})"),
            )),
        }
    }
}

/// The values Go's `strconv.ParseBool` takes for true.
fn go_true(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

struct Table {
    config: Config,
    device: String,
    port: u16,
    name: String,
    local: Vec<IpNet>,
    ipv6: bool,
    route_sets: Vec<RouteSet>,
}

struct RouteSet {
    names: Vec<String>,
    sources: Vec<Arc<Rules>>,
    exclude: bool,
}

impl Redirect {
    pub(super) fn install(
        config: &Config,
        device: &str,
        providers: &HashMap<String, RuleProvider>,
        backend: Backend,
    ) -> io::Result<Self> {
        let ipv6 = !config.ipv6.is_empty();
        let address = if cfg!(target_os = "android") {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        } else if ipv6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
        if address.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        let listener = TcpListener::from_std(socket.into())?;

        let index = NEXT_TABLE.fetch_add(1, Ordering::Relaxed);
        let port = listener.local_addr()?.port();
        if backend == Backend::Iptables {
            let chains = iptables::Chains::install(config, device, port, index)?;
            return Ok(Self {
                rules: InstalledRules::Iptables(chains),
                listener,
            });
        }
        let name = format!("{TABLE_PREFIX}{}_{index}", process::id());
        remove_stale_tables(index == 0)?;
        let local = local_networks(ipv6)?;
        let route_sets = [
            (&config.route_address_set, false),
            (&config.route_exclude_address_set, true),
        ]
        .into_iter()
        .filter(|(names, _)| config.mark_mode() && !names.is_empty())
        .map(|(names, exclude)| RouteSet {
            sources: provider_rules(names, providers),
            names: names.clone(),
            exclude,
        })
        .collect::<Vec<_>>();
        nft(&full_ruleset(
            config,
            device,
            port,
            &name,
            &local,
            &route_sets,
        ))?;
        // Removes the table again if the next step fails.
        let table = Table {
            config: config.clone(),
            device: device.to_owned(),
            port,
            name,
            local,
            ipv6,
            route_sets,
        };
        let accepted = fw4::Accepted::install(device)?;
        Ok(Self {
            rules: InstalledRules::Nftables {
                table,
                _accepted: accepted,
            },
            listener,
        })
    }

    pub(super) async fn serve(self, context: ServeContext) -> io::Result<()> {
        let runtime = Arc::clone(&context.runtime);
        let maintain = async {
            match self.rules {
                InstalledRules::Nftables {
                    mut table,
                    _accepted,
                } => table.refresh(&runtime).await,
                InstalledRules::Iptables(chains) => chains.watch().await,
            }
        };
        tokio::select! {
            result = serve_tcp(self.listener, context) => result,
            () = maintain => unreachable!(),
        }
    }
}

async fn serve_tcp(listener: TcpListener, context: ServeContext) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        if transparent::redirected_address(&stream)
            .is_ok_and(|target| hijacks_dns(&context.dns_targets, target))
        {
            let runtime = Arc::clone(&context.runtime);
            tasks.spawn(async move {
                let _permit = permit;
                dns::serve_connection(stream, &runtime, true).await;
            });
            continue;
        }
        let snapshot = context.runtime.snapshot();
        let manager = Arc::clone(&context.manager);
        let resolved = super::resolve_listener(&snapshot, context.listener_name.as_deref());
        tasks.spawn(async move {
            let _permit = permit;
            let _ = run(Box::pin(async move {
                tcp::serve_redirected(stream, resolved, &snapshot, &manager).await
            }))
            .await;
        });
    }
}

impl Table {
    async fn refresh(&mut self, runtime: &Runtime) {
        let mut previous = self.local.clone();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.reset();
        let changes = Changes::nftables().ok();
        let changed = async || match &changes {
            Some(changes) => changes.settled().await.is_ok(),
            None => std::future::pending().await,
        };
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                true = changed() => {
                    if let Some(local) = self.restore().await {
                        previous = local;
                    }
                }
            }
            let ipv6 = self.ipv6;
            let name = self.name.clone();
            let installed = previous.clone();
            let snapshot = runtime.snapshot();
            let mut updates = Vec::new();
            let mut script = String::new();
            for (index, set) in self.route_sets.iter().enumerate() {
                let sources = provider_rules(&set.names, &snapshot.config.rule_providers);
                if sources.len() != set.sources.len()
                    || sources
                        .iter()
                        .zip(&set.sources)
                        .any(|(current, old)| !Arc::ptr_eq(current, old))
                {
                    set.write(&mut script, &name, ipv6, &sources, false);
                    updates.push((index, sources));
                }
            }
            if let Ok(Ok(local)) = tokio::task::spawn_blocking(move || {
                let local = local_networks(ipv6)?;
                if local != installed {
                    for family in ["ip", "ip6"].into_iter().take(if ipv6 { 2 } else { 1 }) {
                        writeln!(script, "flush set inet {name} local_{family}").unwrap();
                        let elements = prefixes(&local, family);
                        if !elements.is_empty() {
                            writeln!(
                                script,
                                "add element inet {name} local_{family} {{ {elements} }}"
                            )
                            .unwrap();
                        }
                    }
                }
                if !script.is_empty() {
                    nft(&script)?;
                }
                Ok::<_, io::Error>(local)
            })
            .await
            {
                previous = local;
                for (index, sources) in updates {
                    self.route_sets[index].sources = sources;
                }
            }
        }
    }
}

impl Table {
    /// Installs the table again after another program flushed the whole ruleset, as restarting
    /// the nftables service does. Returns the local networks it was installed with.
    async fn restore(&self) -> Option<Vec<IpNet>> {
        let name = format!("table inet {}", self.name);
        let missing =
            tokio::task::spawn_blocking(move || Ok::<_, io::Error>(!tables()?.contains(&name)))
                .await;
        if !matches!(missing, Ok(Ok(true))) {
            return None;
        }
        logging::print(
            LogLevel::Warning,
            "[TUN] auto-redirect was removed by another program, restoring it",
        );
        let restored = local_networks(self.ipv6).and_then(|local| {
            nft(&full_ruleset(
                &self.config,
                &self.device,
                self.port,
                &self.name,
                &local,
                &self.route_sets,
            ))?;
            Ok(local)
        });
        restored
            .inspect_err(|error| {
                logging::print(
                    LogLevel::Error,
                    &format!("[TUN] restore auto-redirect: {error}"),
                );
            })
            .ok()
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if let Err(error) = nft(&format!("delete table inet {}\n", self.name)) {
            logging::print(
                LogLevel::Warning,
                &format!("[TUN] clean up auto-redirect: {error}"),
            );
        }
    }
}

fn local_networks(ipv6: bool) -> io::Result<Vec<IpNet>> {
    let mut networks = Vec::new();
    for family in [Family::V4, Family::V6]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
    {
        for (device, network) in netlink::addresses(family)? {
            let link_local =
                matches!(network, IpNet::V6(network) if network.addr().is_unicast_link_local());
            if !link_local && !network.addr().is_unspecified() && netlink::device_up(device) {
                networks.push(network.trunc());
            }
        }
    }
    Ok(IpNet::aggregate(&networks))
}

fn prefixes(networks: &[IpNet], family: &str) -> String {
    let networks = networks
        .iter()
        .filter(|network| network.addr().is_ipv4() == (family == "ip"))
        .map(IpNet::trunc)
        .collect();
    IpNet::aggregate(&networks)
        .into_iter()
        .map(|network| network.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn provider_rules(names: &[String], providers: &HashMap<String, RuleProvider>) -> Vec<Arc<Rules>> {
    names
        .iter()
        .filter_map(|name| providers.get(name).map(RuleProvider::rules))
        .collect()
}

impl RouteSet {
    fn name(&self, ipv4: bool) -> String {
        let version = if ipv4 { 4 } else { 6 };
        let kind = if self.exclude {
            "exclude_address"
        } else {
            "address"
        };
        format!("inet{version}_route_{kind}_set")
    }

    fn write(
        &self,
        script: &mut String,
        table: &str,
        ipv6: bool,
        sources: &[Arc<Rules>],
        create: bool,
    ) {
        for (ipv4, kind, entire_family) in [
            (true, "ipv4_addr", "0.0.0.0/0"),
            (false, "ipv6_addr", "::/0"),
        ]
        .into_iter()
        .take(if ipv6 { 2 } else { 1 })
        {
            let name = self.name(ipv4);
            if create {
                writeln!(
                    script,
                    "add set inet {table} {name} {{ type {kind}; flags interval; auto-merge; }}"
                )
                .unwrap();
            } else {
                writeln!(script, "flush set inet {table} {name}").unwrap();
            }
            let mut elements = Vec::new();
            for source in sources {
                if let Rules::Ipcidr(networks) = &**source {
                    elements.extend(
                        networks
                            .normalized()
                            .iter()
                            .filter(|range| range.start().is_ipv4() == ipv4)
                            .map(|range| {
                                if range.start() == range.end() {
                                    range.start().to_string()
                                } else {
                                    format!("{}-{}", range.start(), range.end())
                                }
                            }),
                    );
                }
            }
            if elements.is_empty() && !self.exclude {
                elements.push(entire_family.to_owned());
            }
            if !elements.is_empty() {
                let elements = elements.join(", ");
                writeln!(script, "add element inet {table} {name} {{ {elements} }}").unwrap();
            }
        }
    }
}

fn full_ruleset(
    config: &Config,
    device: &str,
    port: u16,
    name: &str,
    local: &[IpNet],
    route_sets: &[RouteSet],
) -> String {
    if config.mark_mode() {
        marked_ruleset(config, device, port, name, local, route_sets)
    } else {
        ruleset(config, device, port, name, local)
    }
}

/// Static prefixes limit the scope of TUN routing even when rule providers select a subset.
/// Apply them before DNS redirection and before marking, including TCP which bypasses the
/// policy routing table when redirected to the local listener.
fn route_filters(script: &mut String, config: &Config, table: &str, family: &str, chains: &[&str]) {
    for (networks, comparison) in [
        (&config.route_address, "!="),
        (&config.route_exclude_address, "=="),
    ] {
        let elements = prefixes(networks, family);
        if !elements.is_empty() {
            for chain in chains {
                writeln!(
                    script,
                    "add rule inet {table} {chain} {family} daddr {comparison} {{ {elements} }} return"
                )
                .unwrap();
            }
        }
    }
}

/// Packets for loopback addresses must reach the TUN, even with automatic redirection enabled.
/// In mark mode TCP needs a route mark as well as an exception to the listener redirection.
fn tcp_redirects(script: &mut String, config: &Config, name: &str, port: u16) -> Vec<String> {
    let addresses = &config.extra.selectors.loopback_address;
    let redirect = format!("meta l4proto tcp redirect to :{port}");
    if addresses.is_empty() {
        return vec![redirect];
    }
    let marked = config.mark_mode();
    if marked {
        writeln!(script, "add chain inet {name} output_route {{ type route hook output priority mangle; policy accept; }}").unwrap();
        writeln!(script, "add chain inet {name} prerouting_filter {{ type filter hook prerouting priority dstnat + 1; policy accept; }}").unwrap();
    }
    let mut rules = Vec::new();
    for (family, protocol, enabled) in [
        ("ip", "ipv4", !config.ipv4.is_empty()),
        ("ip6", "ipv6", !config.ipv6.is_empty()),
    ] {
        if !enabled {
            continue;
        }
        let elements = addresses
            .iter()
            .filter(|address| address.is_ipv4() == (family == "ip"))
            .collect::<std::collections::BTreeSet<_>>();
        if elements.is_empty() {
            rules.push(format!("meta nfproto {protocol} {redirect}"));
            continue;
        }
        let elements = elements
            .into_iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let set = format!("loopback_{family}");
        writeln!(script, "add set inet {name} {set} {{ type {protocol}_addr; flags constant; elements = {{ {elements} }}; }}").unwrap();
        rules.push(format!("{family} daddr != @{set} {redirect}"));
        if marked {
            let mark = config.input_mark();
            let selector = format!(
                "meta l4proto tcp meta mark != {mark} {family} daddr @{set} meta mark set {mark}"
            );
            writeln!(
                script,
                "add rule inet {name} output_route {selector} ct mark set meta mark"
            )
            .unwrap();
            writeln!(script, "add rule inet {name} prerouting_filter {selector}").unwrap();
        }
    }
    rules
}

fn marked_ruleset(
    config: &Config,
    device: &str,
    port: u16,
    name: &str,
    local: &[IpNet],
    sets: &[RouteSet],
) -> String {
    let device = serde_json::json!(device);
    let input = config.input_mark();
    let output = config.output_mark();
    let mut script = format!(
        "create table inet {name}\n\
         add chain inet {name} output {{ type nat hook output priority mangle; policy accept; }}\n\
         add chain inet {name} output_udp_icmp {{ type route hook output priority mangle; policy accept; }}\n\
         add chain inet {name} prerouting {{ type nat hook prerouting priority dstnat + 1; policy accept; }}\n\
         add chain inet {name} prerouting_udp_icmp {{ type filter hook prerouting priority dstnat + 2; policy accept; }}\n"
    );
    let ipv6 = !config.ipv6.is_empty();
    let redirects = tcp_redirects(&mut script, config, name, port);
    for set in sets {
        set.write(&mut script, name, ipv6, &set.sources, true);
    }
    let udp_icmp = "{ icmp, udp, ipv6-icmp }";
    // Tailscale marks its own packets to keep them out of tunnels. A connection has room for one
    // mark only, so replacing it would route them into the TUN.
    let foreign = "meta mark & 0xff0000 == 0x80000 return";
    for (chain, selector) in [
        ("output", format!("meta mark {output} return")),
        ("output", foreign.to_owned()),
        (
            "output_udp_icmp",
            format!("meta l4proto != {udp_icmp} return"),
        ),
        ("output_udp_icmp", format!("meta mark {output} return")),
        ("output_udp_icmp", foreign.to_owned()),
        ("output_udp_icmp", format!("ct mark {output} return")),
        ("prerouting", format!("iifname {device} return")),
        (
            "prerouting_udp_icmp",
            format!("meta l4proto != {udp_icmp} return"),
        ),
        ("prerouting_udp_icmp", format!("iifname {device} return")),
        (
            "prerouting_udp_icmp",
            format!("ct mark {input} meta mark set ct mark return"),
        ),
        (
            "prerouting_udp_icmp",
            format!("meta mark set {output} ct mark set meta mark"),
        ),
    ] {
        writeln!(script, "add rule inet {name} {chain} {selector}").unwrap();
    }
    if !ipv6 {
        for chain in [
            "output",
            "output_udp_icmp",
            "prerouting",
            "prerouting_udp_icmp",
        ] {
            writeln!(
                script,
                "insert rule inet {name} {chain} meta nfproto ipv6 return"
            )
            .unwrap();
        }
    }
    interface_filters(&mut script, name, config);
    for (family, address_type, gateway) in
        gateways(config).into_iter().take(if ipv6 { 2 } else { 1 })
    {
        let elements = prefixes(local, family);
        writeln!(script, "add set inet {name} local_{family} {{ type {address_type}; flags interval; elements = {{ {elements} }}; }}").unwrap();
        route_filters(
            &mut script,
            config,
            name,
            family,
            &["output", "output_udp_icmp", "prerouting"],
        );
        if let Some(gateway) = gateway {
            let protocol = if family == "ip" { "ipv4" } else { "ipv6" };
            writeln!(script, "add rule inet {name} output meta nfproto {protocol} oifname != \"lo\" meta l4proto {{ tcp, udp }} th dport 53 dnat {family} to {gateway}").unwrap();
            writeln!(script, "add rule inet {name} prerouting {family} saddr @local_{family} meta l4proto {{ tcp, udp }} th dport 53 dnat {family} to {gateway}").unwrap();
        }
    }
    for chain in ["output", "output_udp_icmp", "prerouting"] {
        let rule = format!("add rule inet {name} {chain}");
        for family in ["ip", "ip6"].into_iter().take(if ipv6 { 2 } else { 1 }) {
            writeln!(script, "{rule} {family} daddr @local_{family} return").unwrap();
            for set in sets {
                let set_name = set.name(family == "ip");
                let comparison = if set.exclude { "==" } else { "!=" };
                writeln!(
                    script,
                    "{rule} {family} daddr {comparison} @{set_name} return"
                )
                .unwrap();
            }
        }
        if chain != "output_udp_icmp" {
            writeln!(script, "{rule} tcp option mptcp exists drop").unwrap();
            for redirect in &redirects {
                writeln!(script, "{rule} {redirect}").unwrap();
            }
        }
        if chain != "output" {
            writeln!(
                script,
                "{rule} meta mark set {input} ct mark set meta mark return"
            )
            .unwrap();
        }
    }
    script
}

fn ruleset(config: &Config, device: &str, port: u16, name: &str, local: &[IpNet]) -> String {
    let device = serde_json::json!(device);
    let ipv6 = !config.ipv6.is_empty();
    let mut script = format!(
        "create table inet {name}\n\
         add chain inet {name} output {{ type nat hook output priority mangle; policy accept; }}\n\
         add chain inet {name} prerouting {{ type nat hook prerouting priority dstnat + 1; policy accept; }}\n\
         add rule inet {name} prerouting iifname {device} return\n"
    );
    let redirects = tcp_redirects(&mut script, config, name, port);
    for redirect in &redirects {
        writeln!(
            script,
            "add rule inet {name} output oifname {device} {redirect}"
        )
        .unwrap();
    }
    interface_filters(&mut script, name, config);
    let prerouting = format!("add rule inet {name} prerouting");
    if !ipv6 {
        writeln!(script, "{prerouting} meta nfproto ipv6 return").unwrap();
    }
    for (family, address_type, gateway) in
        gateways(config).into_iter().take(if ipv6 { 2 } else { 1 })
    {
        let elements = prefixes(local, family);
        writeln!(
            script,
            "add set inet {name} local_{family} {{ type {address_type}; flags interval; elements = {{ {elements} }}; }}"
        ).unwrap();
        route_filters(&mut script, config, name, family, &["prerouting"]);
        if let Some(gateway) = gateway {
            writeln!(
                script,
                "{prerouting} {family} saddr @local_{family} meta l4proto {{ tcp, udp }} th dport 53 dnat {family} to {gateway}"
            ).unwrap();
        }
        writeln!(script, "{prerouting} {family} daddr @local_{family} return").unwrap();
    }
    writeln!(script, "{prerouting} tcp option mptcp exists drop").unwrap();
    for redirect in &redirects {
        writeln!(script, "{prerouting} {redirect}").unwrap();
    }
    script
}

fn interface_filters(script: &mut String, name: &str, config: &Config) {
    for (interfaces, comparison) in [
        (&config.include_interface, "!="),
        (&config.exclude_interface, "=="),
    ] {
        if !interfaces.is_empty() {
            let names = interfaces
                .iter()
                .map(|name| serde_json::json!(name).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                script,
                "add rule inet {name} prerouting iifname {comparison} {{ {names} }} return"
            )
            .unwrap();
        }
    }
}

/// The address families with the address that takes over DNS queries, if they are to be hijacked.
fn gateways(config: &Config) -> [(&'static str, &'static str, Option<String>); 2] {
    let servers = if config.dns_mode_or_default() == "hijack" {
        config.dns_servers()
    } else {
        Vec::new()
    };
    let gateway = |ipv4| {
        servers
            .iter()
            .find(|server| server.is_ipv4() == ipv4)
            .map(ToString::to_string)
    };
    [
        ("ip", "ipv4_addr", gateway(true)),
        ("ip6", "ipv6_addr", gateway(false)),
    ]
}

/// Removes tables left by processes that were killed before they could clean up. They would keep
/// redirecting connections to a closed port. A container may reuse its process ID, so tables
/// carrying this ID are stale too until the first one is installed.
fn remove_stale_tables(first: bool) -> io::Result<()> {
    let mut script = String::new();
    for line in tables()? {
        let Some(name) = line
            .strip_prefix("table inet ")
            .filter(|name| name.starts_with(TABLE_PREFIX))
        else {
            continue;
        };
        let owner = name[TABLE_PREFIX.len()..]
            .split('_')
            .next()
            .unwrap_or_default();
        if is_stale(owner, first) {
            writeln!(script, "delete table inet {name}").unwrap();
        }
    }
    if script.is_empty() {
        Ok(())
    } else {
        nft(&script)
    }
}

/// Whether the rules of the process ID were left behind. `first` tells that this process has not
/// installed any yet.
fn is_stale(owner: &str, first: bool) -> bool {
    let command = |process: &str| fs::read(format!("/proc/{process}/comm")).ok();
    if owner == process::id().to_string() {
        first
    } else {
        command(owner).is_none_or(|owner| Some(owner) != command("self"))
    }
}

fn tables() -> io::Result<Vec<String>> {
    let output = Command::new("nft").args(["list", "tables"]).output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect())
}

fn nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    sent
}
