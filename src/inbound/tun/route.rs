use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
};

use ipnet::IpNet;
use serde::Deserialize;

use crate::{
    config::LogLevel,
    egress::{ip, ip_json},
    logging,
};

use super::{Config, netlink::Changes};

pub(super) const DEFAULT_TABLE: u32 = 2022;
pub(super) const DEFAULT_PRIORITY: u32 = 9000;
pub(super) const PRIORITY_SPAN: u32 = 10;
const MAX_UID: u32 = u32::MAX - 1;

pub(super) struct Routes {
    applied: Vec<Change>,
    addresses: Vec<Change>,
    takeover: Takeover,
}

/// What has to stay in place for traffic to keep reaching the TUN.
#[derive(Clone)]
struct Takeover {
    device: String,
    table: String,
    priorities: RangeInclusive<u32>,
    families: Vec<Family>,
}

#[derive(Clone)]
struct Family {
    name: &'static str,
    rules: usize,
    routes: usize,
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

    fn priority(&self) -> Option<u32> {
        match (self.object, self.arguments.as_slice()) {
            ("rule", [_, priority, ..]) => priority.parse().ok(),
            _ => None,
        }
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
        let ipv4 = config.ipv4.first().map(|network| network.trunc());
        let ipv6 = config.ipv6.first();
        let mut routes = Self {
            applied: Vec::new(),
            addresses: config
                .ipv6
                .iter()
                .map(|network| Change {
                    family: "-6",
                    object: "address",
                    arguments: [&network.to_string(), "dev", device, "nodad"]
                        .map(str::to_owned)
                        .into(),
                })
                .collect(),
            takeover: Takeover {
                device: device.to_owned(),
                table: table.to_string(),
                priorities: priority..=priority + PRIORITY_SPAN,
                families: Vec::new(),
            },
        };
        if let Some(network) = config.ipv4.first() {
            let gateway = network.addr().to_bits().checked_add(1).ok_or_else(|| {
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
        }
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

        // Like mihomo, take over the whole priority range. Rules left there by a killed process
        // would otherwise keep every later start from routing traffic into the TUN. The routes
        // come first: they fail while another TUN uses the table, whose rules must then stay.
        for (family, used) in [
            ("-4", ipv4.is_some()),
            ("-6", ipv6.is_some() || config.strict_route),
        ] {
            let cleared = clear_rules(family, |rule| {
                (priority..=priority + PRIORITY_SPAN).contains(&rule)
                    || (config.mark_mode() && rule == config.fallback_rule_index())
            });
            // The other family may be unavailable on this host.
            if used {
                cleared?;
            }
        }
        routes.add_rules(config, device)?;
        let span = &routes.takeover.priorities;
        let families = ["-4", "-6"]
            .into_iter()
            .map(|name| {
                let applied = routes.applied.iter().filter(|change| change.family == name);
                Family {
                    name,
                    // The fallback rule of the mark mode lies outside the range.
                    rules: applied
                        .clone()
                        .filter(|change| change.priority().is_some_and(|rule| span.contains(&rule)))
                        .count(),
                    routes: applied.filter(|change| change.object == "route").count(),
                }
            })
            .filter(|family| family.rules + family.routes > 0)
            .collect();
        routes.takeover.families = families;
        Ok(routes)
    }

    fn add_rules(&mut self, config: &Config, device: &str) -> io::Result<()> {
        let priority = config.rule_index();
        let ipv4 = config.ipv4.first().map(|network| network.trunc());
        let ipv6 = config.ipv6.first();
        let table = config.table_index().to_string();
        if config.mark_mode() {
            let skip = (priority + 2).to_string();
            let input = config.input_mark().to_string();
            let output = config.output_mark().to_string();
            for (family, enabled) in [("-4", ipv4.is_some()), ("-6", ipv6.is_some())] {
                if !enabled {
                    continue;
                }
                self.add_rule(family, priority + 2, &["nop"])?;
                self.add_rule(family, priority, &["fwmark", &output, "goto", &skip])?;
                self.add_rule(family, priority + 1, &["fwmark", &input, "lookup", &table])?;
                self.add_rule(family, config.fallback_rule_index(), &["lookup", &table])?;
            }
            if ipv6.is_none() && config.strict_route {
                self.add_rule("-6", priority, &["unreachable"])?;
            }
            return Ok(());
        }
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
        if let Some(ipv4) = ipv4 {
            let ipv4 = ipv4.to_string();
            let base = self.add_filters("-4", priority, &finish, config)?;
            let next = base + 1;
            let lookup = base + 2;
            for (priority, rule) in [
                (base, &["to", &ipv4, "lookup", &table][..]),
                (next, &main),
                (next, &["iif", device, "goto", &finish]),
                (lookup, &["not", "iif", "lo", "lookup", &table]),
                (
                    lookup,
                    &["from", "0.0.0.0/32", "iif", "lo", "lookup", &table],
                ),
                (lookup, &["from", &ipv4, "iif", "lo", "lookup", &table]),
            ] {
                self.add_rule("-4", priority, rule)?;
            }
        }
        if ipv6.is_some() {
            let base = self.add_filters("-6", priority, &finish, config)?;
            let next = base + 1;
            self.add_rule("-6", base, &main)?;
            for network in &config.ipv6 {
                self.add_rule(
                    "-6",
                    base,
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
                self.add_rule("-6", next, rule)?;
            }
            self.add_rule("-6", base + 2, &["lookup", &table])?;
        } else if config.strict_route {
            self.add_rule("-6", priority, &["unreachable"])?;
        }
        Ok(())
    }

    fn add_filters(
        &mut self,
        family: &'static str,
        mut priority: u32,
        finish: &str,
        config: &Config,
    ) -> io::Result<u32> {
        self.add_rule(family, priority + PRIORITY_SPAN, &["nop"])?;
        for (start, end) in &config.uid_exclusions {
            let range = format!("{start}-{end}");
            self.add_rule(family, priority, &["uidrange", &range, "goto", finish])?;
        }
        if !config.uid_exclusions.is_empty() {
            priority += 1;
        }
        if !config.include_interface.is_empty() {
            let matched = priority + 2;
            self.add_rule(family, matched, &["nop"])?;
            self.add_rule(family, priority + 1, &["goto", finish])?;
            let matched = matched.to_string();
            for interface in &config.include_interface {
                self.add_rule(family, priority, &["iif", interface, "goto", &matched])?;
            }
            priority += 3;
        } else if !config.exclude_interface.is_empty() {
            for interface in &config.exclude_interface {
                self.add_rule(family, priority, &["iif", interface, "goto", finish])?;
            }
            priority += 1;
        }
        Ok(priority)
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
        priority: u32,
        selectors: &[&str],
    ) -> io::Result<()> {
        let priority = priority.to_string();
        let mut arguments = vec!["pref", &priority];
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

    /// Puts the routing back when another program removes it, which would otherwise silently send
    /// traffic past the TUN. A restarted systemd-networkd drops foreign rules by default, and
    /// taking the device down drops its routes.
    pub(super) async fn watch(&self) -> io::Result<()> {
        let changes = Changes::routing()?;
        let mut reported = false;
        loop {
            changes.settled().await?;
            let takeover = self.takeover.clone();
            let lost = tokio::task::spawn_blocking(move || takeover.lost()).await;
            if !matches!(lost, Ok(Ok(true))) {
                reported = false;
                continue;
            }
            if !reported {
                logging::print(
                    LogLevel::Warning,
                    "[TUN] routing was removed by another program, restoring it",
                );
            }
            if let Err(error) = self.restore()
                && !reported
            {
                logging::print(LogLevel::Error, &format!("[TUN] restore routing: {error}"));
            }
            reported = true;
        }
    }

    /// Adds whatever is missing and leaves everything still in place alone.
    fn restore(&self) -> io::Result<()> {
        // Linux drops the IPv6 addresses of a device that is taken down.
        for address in &self.addresses {
            address.run("replace")?;
        }
        let mut result = Ok(());
        for change in &self.applied {
            if let Err(error) = change.run("add")
                && !error.to_string().contains("File exists")
                && result.is_ok()
            {
                result = Err(error);
            }
        }
        result
    }
}

impl Takeover {
    /// Rules of another program in the priority range mean that it took over, as a second TUN
    /// does, so rules only count as lost once the whole range is empty.
    fn lost(&self) -> io::Result<bool> {
        let mut rules_left = 0;
        let mut rules_intact = true;
        let mut routes_intact = true;
        for family in &self.families {
            let rules = ip_json::<PolicyRule>(family.name, &["rule", "show"])?
                .iter()
                .filter(|rule| self.priorities.contains(&rule.priority))
                .count();
            rules_left += rules;
            rules_intact &= rules >= family.rules;
            if family.routes > 0 {
                let routes = ip_json::<serde_json::Value>(
                    family.name,
                    &["route", "show", "table", &self.table, "dev", &self.device],
                )?;
                routes_intact &= routes.len() >= family.routes;
            }
        }
        Ok(rules_left == 0 || rules_intact && !routes_intact)
    }
}

fn clear_rules(family: &str, selected: impl Fn(u32) -> bool) -> io::Result<()> {
    for rule in ip_json::<PolicyRule>(family, &["rule", "show"])? {
        if selected(rule.priority) {
            ip(family, &["rule", "del", "pref", &rule.priority.to_string()])?;
        }
    }
    Ok(())
}

impl Drop for Routes {
    fn drop(&mut self) {
        for change in self.applied.iter().rev() {
            if let Err(error) = change.run("del") {
                logging::print(
                    LogLevel::Warning,
                    &format!("[TUN] clean up routing: {error}"),
                );
            }
        }
    }
}

pub(super) fn uid_exclusions(
    include: &[u32],
    include_ranges: &[String],
    exclude: &[u32],
    exclude_ranges: &[String],
) -> Result<Vec<(u32, u32)>, String> {
    let included = uid_ranges(include, include_ranges)?;
    let mut excluded = uid_ranges(exclude, exclude_ranges)?;
    if !included.is_empty() {
        let mut next = 0;
        for (start, end) in merge_uids(included) {
            if start > next {
                excluded.push((next, start - 1));
            }
            next = end + 1;
        }
        if next <= MAX_UID {
            excluded.push((next, MAX_UID));
        }
    }
    Ok(merge_uids(excluded))
}

fn uid_ranges(ids: &[u32], ranges: &[String]) -> Result<Vec<(u32, u32)>, String> {
    let mut result = Vec::with_capacity(ids.len() + ranges.len());
    for &id in ids {
        if id > MAX_UID {
            return Err(format!("invalid TUN UID {id}"));
        }
        result.push((id, id));
    }
    for range in ranges {
        let parsed = range
            .split_once(':')
            .and_then(|(start, end)| Some((parse_uid(start)?, parse_uid(end)?)))
            .filter(|(start, end)| start <= end && *end <= MAX_UID);
        result.push(parsed.ok_or_else(|| format!("invalid TUN UID range {range:?}"))?);
    }
    Ok(result)
}

fn parse_uid(value: &str) -> Option<u32> {
    let bytes = value.as_bytes();
    let (base, digits) = match bytes {
        [b'0', b'x' | b'X', ..] => (16, &value[2..]),
        [b'0', b'o' | b'O', ..] => (8, &value[2..]),
        [b'0', b'b' | b'B', ..] => (2, &value[2..]),
        [b'0', _, ..] => (8, value),
        _ => (10, value),
    };
    u32::from_str_radix(digits, base).ok()
}

fn merge_uids(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut().filter(|last| start <= last.1 + 1) {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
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

#[cfg(test)]
mod tests {
    use super::{MAX_UID, uid_exclusions};

    #[test]
    fn includes_uid_values_and_overlapping_ranges_then_applies_exclusions() {
        let exclusions = uid_exclusions(
            &[0, 16],
            &[
                "0x10:20".into(),
                "20:22".into(),
                format!("{MAX_UID}:{MAX_UID}"),
            ],
            &[18],
            &["22:25".into()],
        )
        .unwrap();

        assert_eq!(exclusions, vec![(1, 15), (18, 18), (22, MAX_UID - 1)]);
    }
}
