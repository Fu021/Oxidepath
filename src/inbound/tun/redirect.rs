use std::{
    fmt::Write as _,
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

use crate::{egress::ip_json, runtime::Runtime, tunnel::statistics::Manager};

use super::{Config, MAX_CLIENTS};
use crate::inbound::{Listener, Protocol, tcp};

static NEXT_TABLE: AtomicU32 = AtomicU32::new(0);

pub(super) struct Redirect {
    table: Table,
    listener: TcpListener,
}

struct Table {
    name: String,
    local: Vec<IpNet>,
    ipv6: bool,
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
    pub(super) fn install(config: &Config, device: &str) -> io::Result<Self> {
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

        let name = format!(
            "oxidepath_tun_{}_{}",
            process::id(),
            NEXT_TABLE.fetch_add(1, Ordering::Relaxed)
        );
        let local = local_networks(ipv6)?;
        let port = listener.local_addr()?.port();
        nft(&ruleset(config, device, port, &name, &local))?;
        Ok(Self {
            table: Table { name, local, ipv6 },
            listener,
        })
    }

    pub(super) async fn serve(
        self,
        runtime: Arc<Runtime>,
        manager: Arc<Manager>,
    ) -> io::Result<()> {
        tokio::select! {
            result = serve_tcp(self.listener, runtime, manager) => result,
            () = self.table.refresh() => unreachable!(),
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let snapshot = runtime.snapshot();
        let manager = Arc::clone(&manager);
        tasks.spawn(async move {
            let _permit = permit;
            tcp::serve_redirected(
                stream,
                Listener::Default(Protocol::Tun),
                &snapshot,
                &manager,
            )
            .await
        });
    }
}

impl Table {
    async fn refresh(&self) {
        let mut previous = self.local.clone();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.reset();
        loop {
            interval.tick().await;
            let ipv6 = self.ipv6;
            let name = self.name.clone();
            let installed = previous.clone();
            if let Ok(Ok(local)) = tokio::task::spawn_blocking(move || {
                let local = local_networks(ipv6)?;
                if local != installed {
                    let mut script = String::new();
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
                    nft(&script)?;
                }
                Ok::<_, io::Error>(local)
            })
            .await
            {
                previous = local;
            }
        }
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if let Err(error) = nft(&format!("delete table inet {}\n", self.name)) {
            eprintln!("oxidepath: clean up TUN automatic redirect: {error}");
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
    let prerouting = format!("add rule inet {name} prerouting");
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
                "{prerouting} iifname {comparison} {{ {names} }} return"
            )
            .unwrap();
        }
    }
    if !ipv6 {
        writeln!(script, "{prerouting} meta nfproto ipv6 return").unwrap();
    }
    let gateways = [
        (
            "ip",
            "ipv4_addr",
            config
                .ipv4
                .to_bits()
                .checked_add(1)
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
    ];
    for (family, address_type, gateway) in gateways.into_iter().take(if ipv6 { 2 } else { 1 }) {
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
