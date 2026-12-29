use std::{
    collections::HashMap,
    fmt::Write as _,
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::{self, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;
use serde::Deserialize;
use socket2::{Domain, Socket, Type};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};

use crate::{
    config::LogLevel,
    dns,
    egress::ip_json,
    logging,
    rules::provider::{RuleProvider, Rules},
    runtime::Runtime,
};

use super::{Config, MAX_CLIENTS, ServeContext, hijacks_dns, netlink::Changes};
use crate::inbound::{run, tcp, transparent};

const TABLE_PREFIX: &str = "oxidepath_tun_";
static NEXT_TABLE: AtomicU32 = AtomicU32::new(0);

pub(super) struct Redirect {
    table: Table,
    listener: TcpListener,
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

#[derive(Deserialize)]
struct Interface {
    #[serde(default)]
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    local: IpAddr,
    prefixlen: u8,
}

impl Redirect {
    pub(super) fn install(
        config: &Config,
        device: &str,
        providers: &HashMap<String, RuleProvider>,
    ) -> io::Result<Self> {
        let ipv6 = !config.ipv6.is_empty();
        let address = if ipv6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
        if ipv6 {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        let listener = TcpListener::from_std(socket.into())?;

        let index = NEXT_TABLE.fetch_add(1, Ordering::Relaxed);
        let name = format!("{TABLE_PREFIX}{}_{index}", process::id());
        remove_stale_tables(index == 0)?;
        let local = local_networks(ipv6)?;
        let port = listener.local_addr()?.port();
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
        Ok(Self {
            table: Table {
                config: config.clone(),
                device: device.to_owned(),
                port,
                name,
                local,
                ipv6,
                route_sets,
            },
            listener,
        })
    }

    pub(super) async fn serve(mut self, context: ServeContext) -> io::Result<()> {
        let runtime = Arc::clone(&context.runtime);
        tokio::select! {
            result = serve_tcp(self.listener, context) => result,
            () = self.table.refresh(&runtime) => unreachable!(),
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
    for family in ["-4", "-6"].into_iter().take(if ipv6 { 2 } else { 1 }) {
        for interface in ip_json::<Interface>(family, &["address", "show", "up"])? {
            for address in interface.addr_info {
                let link_local =
                    matches!(address.local, IpAddr::V6(address) if address.is_unicast_link_local());
                if !link_local && !address.local.is_unspecified() {
                    networks.push(
                        IpNet::new(address.local, address.prefixlen)
                            .map_err(io::Error::other)?
                            .trunc(),
                    );
                }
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
    for set in sets {
        set.write(&mut script, name, ipv6, &set.sources, true);
    }
    let udp_icmp = "{ icmp, udp, ipv6-icmp }";
    for (chain, selector) in [
        ("output", format!("meta mark {output} return")),
        (
            "output_udp_icmp",
            format!("meta l4proto != {udp_icmp} return"),
        ),
        ("output_udp_icmp", format!("meta mark {output} return")),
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
            writeln!(script, "{rule} meta l4proto tcp redirect to :{port}").unwrap();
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
         add rule inet {name} output oifname {device} meta l4proto tcp redirect to :{port}\n\
         add rule inet {name} prerouting iifname {device} return\n"
    );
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
        for (networks, comparison) in [
            (&config.route_address, "!="),
            (&config.route_exclude_address, "=="),
        ] {
            let elements = prefixes(networks, family);
            if !elements.is_empty() {
                writeln!(
                    script,
                    "{prerouting} {family} daddr {comparison} {{ {elements} }} return"
                )
                .unwrap();
            }
        }
        if let Some(gateway) = gateway {
            writeln!(
                script,
                "{prerouting} {family} saddr @local_{family} meta l4proto {{ tcp, udp }} th dport 53 dnat {family} to {gateway}"
            ).unwrap();
        }
        writeln!(script, "{prerouting} {family} daddr @local_{family} return").unwrap();
    }
    writeln!(script, "{prerouting} tcp option mptcp exists drop").unwrap();
    writeln!(script, "{prerouting} meta l4proto tcp redirect to :{port}").unwrap();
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

fn gateways(config: &Config) -> [(&'static str, &'static str, Option<String>); 2] {
    [
        (
            "ip",
            "ipv4_addr",
            config
                .ipv4
                .first()
                .and_then(|network| network.addr().to_bits().checked_add(1))
                .map(|bits| Ipv4Addr::from_bits(bits).to_string()),
        ),
        (
            "ip6",
            "ipv6_addr",
            config
                .ipv6
                .first()
                .and_then(|network| network.addr().to_bits().checked_add(1))
                .map(|bits| Ipv6Addr::from_bits(bits).to_string()),
        ),
    ]
}

/// Removes tables left by processes that were killed before they could clean up. They would keep
/// redirecting connections to a closed port. A container may reuse its process ID, so tables
/// carrying this ID are stale too until the first one is installed.
fn remove_stale_tables(first: bool) -> io::Result<()> {
    let command = |process: &str| fs::read(format!("/proc/{process}/comm")).ok();
    let own = command("self");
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
        let stale = if owner == process::id().to_string() {
            first
        } else {
            command(owner).is_none_or(|command| Some(command) != own)
        };
        if stale {
            writeln!(script, "delete table inet {name}").unwrap();
        }
    }
    if script.is_empty() {
        Ok(())
    } else {
        nft(&script)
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
