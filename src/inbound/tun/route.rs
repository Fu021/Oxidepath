use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;

use crate::egress::{ip, ip_json};

use super::Config;

pub(super) const DEFAULT_TABLE: u32 = 2022;
pub(super) const DEFAULT_PRIORITY: u32 = 9000;
pub(super) const PRIORITY_SPAN: u32 = 10;

pub(super) struct Routes {
    applied: Vec<Change>,
}

struct Change {
    family: &'static str,
    object: &'static str,
    arguments: Vec<String>,
}

impl Change {
    fn run(&self, action: &str) -> io::Result<()> {
        let mut args = vec![self.object, action];
        args.extend(self.arguments.iter().map(String::as_str));
        ip(self.family, &args)
    }
}

#[derive(Deserialize)]
struct PolicyRule {
    priority: u32,
}

impl Routes {
    pub(super) fn install(config: &Config, device: &str) -> io::Result<Self> {
        let table = config.table_index();
        let priority = config.rule_index();
        let ipv4 = Ipv4Net::new(config.ipv4, 30).unwrap().trunc();
        let ipv6 = config.ipv6.first();
        for (family, used) in [("-4", true), ("-6", ipv6.is_some() || config.strict_route)] {
            if !used {
                continue;
            }
            if ip_json::<PolicyRule>(family, &["rule", "show"])?
                .iter()
                .any(|rule| (priority..=priority + PRIORITY_SPAN).contains(&rule.priority))
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "TUN rule priorities {priority}–{} are in use ({family})",
                        priority + PRIORITY_SPAN
                    ),
                ));
            }
            if (family == "-4" || ipv6.is_some())
                && !ip_json::<serde_json::Value>(
                    family,
                    &["route", "show", "table", &table.to_string()],
                )?
                .is_empty()
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("TUN route table {table} is in use ({family})"),
                ));
            }
        }
        let mut routes = Self {
            applied: Vec::new(),
        };
        let gateway = config.ipv4.to_bits().checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN IPv4 route gateway overflows",
            )
        })?;
        routes.add_networks(
            "-4",
            IpAddr::V4(Ipv4Addr::from_bits(gateway)),
            config,
            device,
        )?;
        if let Some(network) = ipv6 {
            let gateway = network.addr().to_bits().checked_add(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN IPv6 route gateway overflows",
                )
            })?;
            routes.add_networks(
                "-6",
                IpAddr::V6(Ipv6Addr::from_bits(gateway)),
                config,
                device,
            )?;
        }

        let table = table.to_string();
        let base = priority.to_string();
        let next = (priority + 1).to_string();
        let lookup = (priority + 2).to_string();
        let finish = (priority + PRIORITY_SPAN).to_string();
        let main = [
            "not",
            "dport",
            "53",
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
        ];
        let ipv4 = ipv4.to_string();
        for (priority, rule) in [
            (&finish, &["nop"][..]),
            (&base, &["to", &ipv4, "lookup", &table]),
            (&next, &main),
            (&next, &["iif", device, "goto", &finish]),
            (&lookup, &["not", "iif", "lo", "lookup", &table]),
            (
                &lookup,
                &["from", "0.0.0.0/32", "iif", "lo", "lookup", &table],
            ),
            (&lookup, &["from", &ipv4, "iif", "lo", "lookup", &table]),
        ] {
            routes.add_rule("-4", priority, rule)?;
        }
        if ipv6.is_some() {
            routes.add_rule("-6", &finish, &["nop"])?;
            routes.add_rule("-6", &base, &main)?;
            for network in &config.ipv6 {
                routes.add_rule(
                    "-6",
                    &base,
                    &[
                        "from",
                        &network.trunc().to_string(),
                        "iif",
                        "lo",
                        "lookup",
                        &table,
                    ],
                )?;
            }
            for rule in [
                &["iif", device, "goto", &finish][..],
                &["from", "::/1", "iif", "lo", "goto", &finish],
                &["from", "8000::/1", "iif", "lo", "goto", &finish],
            ] {
                routes.add_rule("-6", &next, rule)?;
            }
            routes.add_rule("-6", &lookup, &["lookup", &table])?;
        } else if config.strict_route {
            routes.add_rule("-6", &base, &["unreachable"])?;
        }
        Ok(routes)
    }

    fn add_networks(
        &mut self,
        family: &'static str,
        gateway: IpAddr,
        config: &Config,
        device: &str,
    ) -> io::Result<()> {
        let ipv4 = gateway.is_ipv4();
        let mut networks = config
            .route_address
            .iter()
            .filter(|net| net.addr().is_ipv4() == ipv4)
            .map(IpNet::trunc)
            .collect::<Vec<_>>();
        if networks.is_empty() {
            networks.push(if ipv4 { "0.0.0.0/0" } else { "::/0" }.parse().unwrap());
        }
        for exclusion in &config.route_exclude_address {
            networks = networks
                .into_iter()
                .flat_map(|network| exclude(network, *exclusion))
                .collect();
        }
        for network in IpNet::aggregate(&networks) {
            self.apply(
                family,
                "route",
                &[
                    &network.to_string(),
                    "via",
                    &gateway.to_string(),
                    "dev",
                    device,
                    "table",
                    &config.table_index().to_string(),
                ],
            )?;
        }
        Ok(())
    }

    fn add_rule(
        &mut self,
        family: &'static str,
        priority: &str,
        selectors: &[&str],
    ) -> io::Result<()> {
        let mut arguments = vec!["pref", priority];
        arguments.extend_from_slice(selectors);
        self.apply(family, "rule", &arguments)
    }

    fn apply(
        &mut self,
        family: &'static str,
        object: &'static str,
        arguments: &[&str],
    ) -> io::Result<()> {
        let change = Change {
            family,
            object,
            arguments: arguments.iter().map(|arg| (*arg).to_owned()).collect(),
        };
        change.run("add")?;
        self.applied.push(change);
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for change in self.applied.iter().rev() {
            if let Err(error) = change.run("del") {
                eprintln!("oxidepath: clean up TUN routing: {error}");
            }
        }
    }
}

fn exclude(network: IpNet, excluded: IpNet) -> Vec<IpNet> {
    if excluded.contains(&network) {
        return Vec::new();
    }
    if !network.contains(&excluded) {
        return vec![network];
    }
    let mut remainder = Vec::new();
    let mut containing = network;
    while containing.prefix_len() < excluded.prefix_len() {
        let children = containing.subnets(containing.prefix_len() + 1).unwrap();
        for child in children {
            if child.contains(&excluded) {
                containing = child;
            } else {
                remainder.push(child);
            }
        }
    }
    remainder
}
