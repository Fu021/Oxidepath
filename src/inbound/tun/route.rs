use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::IpNet;
use serde::Deserialize;

use crate::egress::{ip, ip_json};

use super::Config;

pub(super) const DEFAULT_TABLE: u32 = 2022;
pub(super) const DEFAULT_PRIORITY: u32 = 9000;
pub(super) const PRIORITY_SPAN: u32 = 10;
const MAX_UID: u32 = u32::MAX - 1;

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
        let ipv4 = config.ipv4.first().map(|network| network.trunc());
        let ipv6 = config.ipv6.first();
        for (family, used) in [
            ("-4", ipv4.is_some()),
            ("-6", ipv6.is_some() || config.strict_route),
        ] {
            if !used {
                continue;
            }
            if ip_json::<PolicyRule>(family, &["rule", "show"])?
                .iter()
                .any(|rule| {
                    (priority..=priority + PRIORITY_SPAN).contains(&rule.priority)
                        || (config.mark_mode() && rule.priority == config.fallback_rule_index())
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "TUN rule priorities {priority}–{} are in use ({family})",
                        priority + PRIORITY_SPAN
                    ),
                ));
            }
            if (family == "-4" && ipv4.is_some() || family == "-6" && ipv6.is_some())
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

        let table = table.to_string();
        if config.mark_mode() {
            let skip = (priority + 2).to_string();
            let input = config.input_mark().to_string();
            let output = config.output_mark().to_string();
            for (family, enabled) in [("-4", ipv4.is_some()), ("-6", ipv6.is_some())] {
                if !enabled {
                    continue;
                }
                routes.add_rule(family, priority + 2, &["nop"])?;
                routes.add_rule(family, priority, &["fwmark", &output, "goto", &skip])?;
                routes.add_rule(family, priority + 1, &["fwmark", &input, "lookup", &table])?;
                routes.add_rule(family, config.fallback_rule_index(), &["lookup", &table])?;
            }
            if ipv6.is_none() && config.strict_route {
                routes.add_rule("-6", priority, &["unreachable"])?;
            }
            return Ok(routes);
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
            let base = routes.add_filters("-4", priority, &finish, config)?;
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
                routes.add_rule("-4", priority, rule)?;
            }
        }
        if ipv6.is_some() {
            let base = routes.add_filters("-6", priority, &finish, config)?;
            let next = base + 1;
            routes.add_rule("-6", base, &main)?;
            for network in &config.ipv6 {
                routes.add_rule(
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
                routes.add_rule("-6", next, rule)?;
            }
            routes.add_rule("-6", base + 2, &["lookup", &table])?;
        } else if config.strict_route {
            routes.add_rule("-6", priority, &["unreachable"])?;
        }
        Ok(routes)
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
}

impl Drop for Routes {
    fn drop(&mut self) {
        for change in self.applied.iter().rev() {
            if let Err(error) = change.run("del") {
                crate::logging::print(
                    crate::config::LogLevel::Warning,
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
