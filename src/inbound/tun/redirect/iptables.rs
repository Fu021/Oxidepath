//! `auto-redirect` for Android and for routers whose firewall predates nftables.

use std::{io, process::Command, time::Duration};

use ipnet::IpNet;

use super::{Config, gateways, is_stale};
use crate::{config::LogLevel, logging};

/// Chain names are limited to 28 bytes, which leaves room for the process ID and a counter.
const CHAIN_PREFIX: &str = "oxidepath_";
const CHECK_INTERVAL: Duration = Duration::from_secs(10);
const ANDROID: bool = cfg!(target_os = "android");

#[derive(Clone, Copy, PartialEq, Eq)]
struct Hook {
    table: &'static str,
    chain: &'static str,
    suffix: &'static str,
}

const OUTPUT: Hook = Hook {
    table: "nat",
    chain: "OUTPUT",
    suffix: "_out",
};
const PREROUTING: Hook = Hook {
    table: "nat",
    chain: "PREROUTING",
    suffix: "_pre",
};
const INPUT: Hook = Hook {
    table: "filter",
    chain: "INPUT",
    suffix: "_in",
};
const FORWARD: Hook = Hook {
    table: "filter",
    chain: "FORWARD",
    suffix: "_fwd",
};
/// An Android device is no router, so only its own connections matter.
const HOOKS: &[Hook] = if ANDROID {
    &[OUTPUT]
} else {
    &[OUTPUT, INPUT, FORWARD, PREROUTING]
};

#[derive(Clone, Copy)]
struct Tool {
    program: &'static str,
    ipv4: bool,
}

const IPV4: Tool = Tool {
    program: if ANDROID {
        "/system/bin/iptables"
    } else {
        "iptables"
    },
    ipv4: true,
};
const IPV6: Tool = Tool {
    program: "ip6tables",
    ipv4: false,
};

impl Tool {
    /// Whether the program and the kernel support address translation.
    fn works(self) -> io::Result<()> {
        self.run("-t nat -S OUTPUT").map(drop)
    }

    fn run(self, arguments: &str) -> io::Result<String> {
        let output = Command::new(self.program)
            .arg("-w")
            .args(arguments.split_whitespace())
            .output()
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", self.program)))?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{} {arguments}: {}",
                self.program,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn remove(self, hook: Hook, chain: &str) {
        let Hook {
            table,
            chain: parent,
            ..
        } = hook;
        for command in [
            format!("-t {table} -D {parent} -j {chain}"),
            format!("-t {table} -F {chain}"),
            format!("-t {table} -X {chain}"),
        ] {
            let _ = self.run(&command);
        }
    }

    /// Removes chains left by processes that were killed before they could clean up.
    fn remove_stale(self, first: bool) -> io::Result<()> {
        for table in ["nat", "filter"] {
            if !HOOKS.iter().any(|hook| hook.table == table) {
                continue;
            }
            for line in self.run(&format!("-t {table} -S"))?.lines() {
                let Some(chain) = line
                    .strip_prefix("-N ")
                    .filter(|chain| chain.starts_with(CHAIN_PREFIX))
                else {
                    continue;
                };
                let owner = chain[CHAIN_PREFIX.len()..]
                    .split('_')
                    .next()
                    .unwrap_or_default();
                let hook = HOOKS.iter().find(|hook| chain.ends_with(hook.suffix));
                if let Some(hook) = hook
                    && is_stale(owner, first)
                {
                    self.remove(*hook, chain);
                }
            }
        }
        Ok(())
    }
}

pub(super) struct Chains {
    tools: Vec<Tool>,
    config: Config,
    device: String,
    port: u16,
    name: String,
}

impl Chains {
    /// Finds out whether the rules could be installed.
    pub(super) fn supported() -> io::Result<()> {
        IPV4.works().or_else(|error| {
            if ANDROID || IPV6.works().is_err() {
                Err(error)
            } else {
                Ok(())
            }
        })
    }

    pub(super) fn install(
        config: &Config,
        device: &str,
        port: u16,
        index: u32,
    ) -> io::Result<Self> {
        let mut tools = Vec::new();
        if !config.ipv4.is_empty() {
            IPV4.works()?;
            tools.push(IPV4);
        }
        if !config.ipv6.is_empty() && !ANDROID {
            match IPV6.works() {
                Ok(()) => tools.push(IPV6),
                Err(error) if tools.is_empty() => return Err(error),
                Err(error) => logging::print(
                    LogLevel::Error,
                    &format!("[TUN] auto-redirect leaves out IPv6: {error}"),
                ),
            }
        }
        for tool in &tools {
            tool.remove_stale(index == 0)?;
        }
        // The chains are removed on drop, also if only some could be added.
        let chains = Self {
            tools,
            config: config.clone(),
            device: device.to_owned(),
            port,
            name: format!("{CHAIN_PREFIX}{}_{index}", std::process::id()),
        };
        chains.add()?;
        Ok(chains)
    }

    fn add(&self) -> io::Result<()> {
        for tool in &self.tools {
            for hook in HOOKS {
                let Hook {
                    table,
                    chain: parent,
                    suffix,
                } = hook;
                let chain = format!("{}{suffix}", self.name);
                tool.run(&format!("-t {table} -N {chain}"))?;
                for rule in rules(&self.config, &self.device, self.port, tool.ipv4, *hook) {
                    tool.run(&format!("-t {table} -A {chain} {rule}"))?;
                }
                tool.run(&format!("-t {table} -I {parent} -j {chain}"))?;
            }
        }
        Ok(())
    }

    fn remove(&self) {
        for tool in &self.tools {
            for hook in HOOKS {
                tool.remove(*hook, &format!("{}{}", self.name, hook.suffix));
            }
        }
    }

    /// One hook of every table tells whether another program flushed that table.
    fn complete(&self) -> bool {
        self.tools.iter().all(|tool| {
            [OUTPUT, FORWARD]
                .iter()
                .filter(|hook| HOOKS.contains(hook))
                .all(|hook| {
                    tool.run(&format!(
                        "-t {} -C {} -j {}{}",
                        hook.table, hook.chain, self.name, hook.suffix
                    ))
                    .is_ok()
                })
        })
    }

    fn restore(&self) {
        if self.complete() {
            return;
        }
        logging::print(
            LogLevel::Warning,
            "[TUN] auto-redirect was removed by another program, restoring it",
        );
        self.remove();
        if let Err(error) = self.add() {
            logging::print(
                LogLevel::Error,
                &format!("[TUN] restore auto-redirect: {error}"),
            );
        }
    }

    /// The kernel does not report changes to these rules, so look at them now and then.
    pub(super) async fn watch(self) {
        let chains = std::sync::Arc::new(self);
        loop {
            tokio::time::sleep(CHECK_INTERVAL).await;
            let chains = std::sync::Arc::clone(&chains);
            let _ = tokio::task::spawn_blocking(move || chains.restore()).await;
        }
    }
}

impl Drop for Chains {
    fn drop(&mut self) {
        self.remove();
    }
}

fn rules(config: &Config, device: &str, port: u16, ipv4: bool, hook: Hook) -> Vec<String> {
    let redirect = format!("-j REDIRECT --to-ports {port}");
    if hook == OUTPUT {
        return vec![format!("-p tcp -o {device} {redirect}")];
    }
    if hook != PREROUTING {
        return vec![
            format!("-i {device} -j ACCEPT"),
            format!("-o {device} -j ACCEPT"),
        ];
    }
    let family = |networks: &[IpNet]| {
        networks
            .iter()
            .filter(|network| network.addr().is_ipv4() == ipv4)
            .map(|network| format!("-d {} ", network.trunc()))
            .collect::<Vec<_>>()
    };
    let mut rules = vec![format!("-i {device} -j RETURN")];
    for excluded in family(&config.route_exclude_address) {
        rules.push(format!("{excluded}-j RETURN"));
    }
    for interface in &config.exclude_interface {
        rules.push(format!("-i {interface} -j RETURN"));
    }
    let mut interfaces = config
        .include_interface
        .iter()
        .map(|interface| format!("-i {interface} "))
        .collect::<Vec<_>>();
    if interfaces.is_empty() {
        interfaces.push(String::new());
    }
    let mut networks = family(&config.route_address);
    if networks.is_empty() {
        networks.push(String::new());
    }
    let selected = interfaces
        .iter()
        .flat_map(|interface| {
            networks
                .iter()
                .map(move |network| format!("{interface}{network}"))
        })
        .collect::<Vec<_>>();
    let gateway = gateways(config)
        .into_iter()
        .find(|(name, ..)| (*name == "ip") == ipv4)
        .and_then(|(.., gateway)| gateway);
    if let Some(gateway) = gateway {
        for selector in &selected {
            rules.push(format!(
                "{selector}-p udp --dport 53 -j DNAT --to-destination {gateway}"
            ));
        }
    }
    rules.push("-m addrtype --dst-type LOCAL -j RETURN".into());
    for selector in &selected {
        rules.push(format!("{selector}-p tcp {redirect}"));
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prerouting_rules_apply_the_configured_selection() {
        let raw: super::super::super::RawTun = serde_json::from_value(serde_json::json!({
            "enable": true,
            "route-address": ["192.0.2.0/24", "2001:db8::/32"],
            "route-exclude-address": ["192.0.2.1/32"],
            "include-interface": ["br-lan", "wg0"],
            "exclude-interface": ["eth9"],
        }))
        .unwrap();
        let config = raw.parse(&Default::default(), true).unwrap();
        assert_eq!(
            rules(&config, "Meta", 7000, true, PREROUTING),
            [
                "-i Meta -j RETURN",
                "-d 192.0.2.1/32 -j RETURN",
                "-i eth9 -j RETURN",
                "-i br-lan -d 192.0.2.0/24 -p udp --dport 53 -j DNAT --to-destination 198.18.0.2",
                "-i wg0 -d 192.0.2.0/24 -p udp --dport 53 -j DNAT --to-destination 198.18.0.2",
                "-m addrtype --dst-type LOCAL -j RETURN",
                "-i br-lan -d 192.0.2.0/24 -p tcp -j REDIRECT --to-ports 7000",
                "-i wg0 -d 192.0.2.0/24 -p tcp -j REDIRECT --to-ports 7000",
            ]
        );
        assert_eq!(
            rules(&config, "Meta", 7000, false, OUTPUT),
            ["-p tcp -o Meta -j REDIRECT --to-ports 7000"]
        );
    }

    #[test]
    fn chain_names_fit_the_kernel_limit() {
        for hook in HOOKS {
            let name = format!("{CHAIN_PREFIX}4194304_999999{}", hook.suffix);
            assert!(name.len() <= 28, "{name}");
        }
    }
}
