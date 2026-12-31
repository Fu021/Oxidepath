use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    ops::RangeInclusive,
    sync::Arc,
};

use ipnet::IpNet;
use tun_rs::AsyncDevice;

use crate::{
    config::LogLevel,
    logging,
    netlink::{self, ANDROID_PROTECTED, Action, Family, MAIN_TABLE, PortRange, Rule},
};

use super::{
    Config,
    networks::{PRIORITY_SPAN, routed},
    notifications::Changes,
};

fn parse_port_range(text: &str) -> io::Result<(u16, u16)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TUN port range {text:?}"),
        )
    };
    let (first, last) = text.split_once(':').ok_or_else(invalid)?;
    // 固定版用 32 位无符号整数解析范围文本，随后才转换为端口宽度。
    let first = super::networks::parse_endpoint(first).ok_or_else(invalid)?;
    let last = super::networks::parse_endpoint(last).ok_or_else(invalid)?;
    Ok((first as u16, last as u16))
}

pub(super) fn validate_port_ranges(config: &Config) -> io::Result<()> {
    let ports = &config.extra.selectors;
    for range in ports
        .exclude_src_port_range
        .iter()
        .chain(&ports.exclude_dst_port_range)
    {
        parse_port_range(range)?;
    }
    Ok(())
}

fn port_filters(config: &Config) -> io::Result<Vec<PortRange>> {
    let ports = &config.extra.selectors;
    let mut filters = Vec::new();
    for (singles, ranges, source) in [
        (&ports.exclude_src_port, &ports.exclude_src_port_range, true),
        (
            &ports.exclude_dst_port,
            &ports.exclude_dst_port_range,
            false,
        ),
    ] {
        let single = singles.iter().map(|&port| Ok((port, port)));
        let ranges = ranges.iter().map(|text| parse_port_range(text));
        for pair in single.chain(ranges) {
            let (start, end) = pair?;
            // 与内核的 fib_rule_port_range_valid 一致。不能让空选择器变成无条件跳转。
            if start == 0 || end == u16::MAX || start > end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TUN policy port range {start}:{end}"),
                ));
            }
            filters.push(if source {
                PortRange::Source(start, end)
            } else {
                PortRange::Destination(start, end)
            });
        }
    }
    Ok(filters)
}

pub(super) struct Routes {
    automatic: bool,
    addresses: Vec<IpNet>,
    takeover: Arc<Takeover>,
}

/// Shared with the blocking routing-table reader. Keep only one copy of the installed selectors.
struct Takeover {
    applied: Vec<Change>,
    device: u32,
    table: u32,
    priorities: RangeInclusive<u32>,
    /// Android adds these rules only while another VPN is active.
    protected: Vec<(Family, Rule)>,
}

enum Change {
    Route {
        network: IpNet,
        gateway: Option<IpAddr>,
        device: u32,
        table: u32,
    },
    Rule(Family, Rule),
}

impl Change {
    fn add(&self) -> io::Result<()> {
        match self {
            Self::Route {
                network,
                gateway,
                device,
                table,
            } => netlink::add_route(*network, *gateway, *device, *table),
            Self::Rule(family, rule) => rule.add(*family),
        }
    }

    fn delete(&self) -> io::Result<()> {
        match self {
            Self::Route {
                network,
                gateway,
                device,
                table,
            } => netlink::delete_route(*network, *gateway, *device, *table),
            Self::Rule(family, rule) => rule.delete(*family),
        }
    }
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        // 校验完成后再写入路由表，避免错误配置清掉已有规则。
        let ports = if !config.auto_route || config.mark_mode() {
            Vec::new()
        } else {
            port_filters(config)?
        };
        let device = &super::platform::name(device)?;
        let index = netlink::device_index(device)?;
        let table = config.table_index();
        let priorities = if config.auto_route {
            let first = config.rule_index();
            first..=first + PRIORITY_SPAN
        } else {
            // sing-tun places the IPv6 OIF rule before the first positive priority.
            let first = netlink::rule_priorities(Family::V6)?
                .into_iter()
                .filter(|&p| p != 0)
                .min()
                .unwrap_or(32766)
                .saturating_sub(1);
            first..=first
        };
        let priority = *priorities.start();
        let ipv4 = config.ipv4.first().filter(|_| config.auto_route);
        let ipv6 = config.ipv6.first();
        // Keep the drop guard in place even if only part of the setup succeeds.
        let mut installed = Self {
            automatic: config.auto_route,
            addresses: config.ipv6.iter().copied().map(IpNet::V6).collect(),
            takeover: Arc::new(Takeover {
                applied: Vec::new(),
                device: index,
                table,
                priorities,
                protected: Vec::new(),
            }),
        };
        let routes = Arc::get_mut(&mut installed.takeover).unwrap();
        if let Some(network) = ipv4 {
            routes.add_networks(IpNet::V4(*network), config)?;
        }
        if let Some(network) = ipv6 {
            routes.add_networks(IpNet::V6(*network), config)?;
        }

        if !config.auto_route {
            // Manual mode must never take over the automatic priority range.
            // Only sockets explicitly bound to this interface can use this table.
            routes.add_rule(
                Family::V6,
                Rule {
                    priority,
                    action: Action::Lookup(table),
                    output: Some(device.clone()),
                    ..Rule::default()
                },
            )?;
            return Ok(installed);
        }

        // Like mihomo, take over the whole priority range. Rules left there by a killed process
        // would otherwise keep every later start from routing traffic into the TUN. The routes
        // come first: they fail while another TUN uses the table, whose rules must then stay.
        for (family, used) in [
            (Family::V4, ipv4.is_some()),
            (Family::V6, ipv6.is_some() || config.strict_route),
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
        routes.add_rules(config, device, &ports)?;
        routes.follow_vpn()?;
        Ok(installed)
    }
}

impl Takeover {
    fn add_rules(&mut self, config: &Config, device: &str, ports: &[PortRange]) -> io::Result<()> {
        let priority = config.rule_index();
        let ipv4 = config
            .ipv4
            .first()
            .map(|network| IpNet::V4(network.trunc()));
        let ipv6 = config.ipv6.first();
        let lookup = Action::Lookup(config.table_index());
        let unreachable = |priority| Rule {
            priority,
            action: Action::Unreachable,
            ..Rule::default()
        };
        if config.mark_mode() {
            for (family, enabled) in [(Family::V4, ipv4.is_some()), (Family::V6, ipv6.is_some())] {
                if !enabled {
                    continue;
                }
                for rule in [
                    Rule {
                        priority: priority + 2,
                        ..Rule::default()
                    },
                    Rule {
                        priority,
                        action: Action::Goto(priority + 2),
                        mark: Some(config.output_mark()),
                        ..Rule::default()
                    },
                    Rule {
                        priority: priority + 1,
                        action: lookup,
                        mark: Some(config.input_mark()),
                        ..Rule::default()
                    },
                    Rule {
                        priority: config.fallback_rule_index(),
                        action: lookup,
                        ..Rule::default()
                    },
                ] {
                    self.add_rule(family, rule)?;
                }
            }
            if ipv6.is_none() && config.strict_route {
                self.add_rule(Family::V6, unreachable(priority))?;
            }
            return Ok(());
        }
        let finish = Action::Goto(priority + PRIORITY_SPAN);
        let loopback = || Some("lo".to_owned());
        let main = |priority| Rule {
            priority,
            action: Action::Lookup(MAIN_TABLE),
            invert: true,
            port: Some(PortRange::Destination(53, 53)),
            suppress_prefix: Some(0),
            ..Rule::default()
        };
        let returning = |priority| Rule {
            priority,
            action: finish,
            input: Some(device.to_owned()),
            ..Rule::default()
        };
        if let Some(ipv4) = ipv4 {
            let mut base = self.add_filters(Family::V4, priority, finish, config, ports)?;
            // The main table of Android holds nothing that should stay out of the TUN.
            if !cfg!(target_os = "android") {
                self.add_rule(
                    Family::V4,
                    Rule {
                        priority: base,
                        action: lookup,
                        to: Some(ipv4),
                        ..Rule::default()
                    },
                )?;
                base += 1;
                self.add_rule(Family::V4, main(base))?;
            }
            let local = |from| Rule {
                priority: base + 1,
                action: lookup,
                from: Some(from),
                input: loopback(),
                ..Rule::default()
            };
            for rule in [
                returning(base),
                Rule {
                    priority: base + 1,
                    action: lookup,
                    invert: true,
                    input: loopback(),
                    ..Rule::default()
                },
                local("0.0.0.0/32".parse().unwrap()),
                local(ipv4),
            ] {
                self.add_rule(Family::V4, rule)?;
            }
        }
        if ipv6.is_some() {
            let base = self.add_filters(Family::V6, priority, finish, config, ports)?;
            let local = |priority, action, from| Rule {
                priority,
                action,
                from: Some(from),
                input: loopback(),
                ..Rule::default()
            };
            if !cfg!(target_os = "android") {
                self.add_rule(Family::V6, main(base))?;
            }
            for network in &config.ipv6 {
                self.add_rule(Family::V6, local(base, lookup, IpNet::V6(network.trunc())))?;
            }
            for rule in [
                returning(base + 1),
                local(base + 1, finish, "::/1".parse().unwrap()),
                local(base + 1, finish, "8000::/1".parse().unwrap()),
                Rule {
                    priority: base + 2,
                    action: lookup,
                    ..Rule::default()
                },
            ] {
                self.add_rule(Family::V6, rule)?;
            }
        } else if config.strict_route {
            self.add_rule(Family::V6, unreachable(priority))?;
        }
        Ok(())
    }

    fn add_filters(
        &mut self,
        family: Family,
        mut priority: u32,
        finish: Action,
        config: &Config,
        ports: &[PortRange],
    ) -> io::Result<u32> {
        let nop = |priority| Rule {
            priority,
            ..Rule::default()
        };
        self.add_rule(family, nop(priority + PRIORITY_SPAN))?;
        // 源端口、目标端口和 UID 是同优先级的独立排除项，先于接口筛选。
        for &port in ports {
            self.add_rule(
                family,
                Rule {
                    priority,
                    action: finish,
                    port: Some(port),
                    ..Rule::default()
                },
            )?;
        }
        for &uids in &config.uid_exclusions {
            self.add_rule(
                family,
                Rule {
                    priority,
                    action: finish,
                    uids: Some(uids),
                    ..Rule::default()
                },
            )?;
        }
        if !ports.is_empty() || !config.uid_exclusions.is_empty() {
            priority += 1;
        }
        let input = |priority, action, interface: &String| Rule {
            priority,
            action,
            input: Some(interface.clone()),
            ..Rule::default()
        };
        if !config.include_interface.is_empty() {
            let matched = priority + 2;
            self.add_rule(family, nop(matched))?;
            self.add_rule(
                family,
                Rule {
                    priority: priority + 1,
                    action: finish,
                    ..Rule::default()
                },
            )?;
            for interface in &config.include_interface {
                self.add_rule(family, input(priority, Action::Goto(matched), interface))?;
            }
            priority += 3;
        } else if !config.exclude_interface.is_empty() {
            for interface in &config.exclude_interface {
                self.add_rule(family, input(priority, finish, interface))?;
            }
            priority += 1;
        }
        if cfg!(target_os = "android") {
            self.protected.push((
                family,
                Rule {
                    priority,
                    action: finish,
                    // Without the mark the rule covers all sockets but the protected ones.
                    mark: netlink::uses_android_vpn().then_some(ANDROID_PROTECTED),
                    mask: Some(ANDROID_PROTECTED),
                    ..Rule::default()
                },
            ));
            priority += 1;
        }
        Ok(priority)
    }

    fn add_networks(&mut self, interface: IpNet, config: &Config) -> io::Result<()> {
        let gateway = route_gateway(interface, cfg!(target_os = "android"));
        for network in routed(config, interface.addr().is_ipv4()) {
            self.apply(Change::Route {
                network,
                gateway,
                device: self.device,
                table: self.table,
            })?;
        }
        Ok(())
    }

    fn add_rule(&mut self, family: Family, rule: Rule) -> io::Result<()> {
        self.apply(Change::Rule(family, rule))
    }

    fn apply(&mut self, mut change: Change) -> io::Result<()> {
        if let Change::Rule(family, rule) = &mut change
            && (rule.port.is_some() || rule.uids.is_some() || rule.output.is_some())
        {
            let required = rule.uids;
            let port = rule.port;
            let bound = rule.output.is_some();
            rule.add_with_echo(*family)?;
            let missing_port = matches!(rule.action, Action::Goto(_)) && rule.port != port;
            let missing_output = bound && rule.output.is_none();
            if required != rule.uids || missing_port || missing_output {
                // Record the actual entry so the setup guard can remove it on failure.
                self.applied.push(change);
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    if missing_output {
                        "kernel ignored the TUN output interface selector"
                    } else if missing_port {
                        "kernel ignored the TUN port selector"
                    } else {
                        "kernel ignored the TUN UID selector"
                    },
                ));
            }
        } else {
            change.add()?;
        }
        self.applied.push(change);
        Ok(())
    }
}

impl Routes {
    /// Puts the routing back when another program removes it, which would otherwise silently send
    /// traffic past the TUN. A restarted systemd-networkd drops foreign rules by default, and
    /// taking the device down drops its routes.
    pub(super) async fn watch(&self) -> io::Result<()> {
        if !self.automatic {
            return Ok(());
        }
        let changes = Changes::routing()?;
        let mut reported = false;
        loop {
            changes.settled().await?;
            let takeover = Arc::clone(&self.takeover);
            let result = tokio::task::spawn_blocking(move || takeover.missing()).await;
            let Ok(Ok(Some(missing))) = result else {
                reported = false;
                continue;
            };
            // A concurrent change made the snapshot stale. Let the next burst settle first.
            if changes.pending()? {
                continue;
            }
            if let Err(error) = self.takeover.follow_vpn() {
                logging::print(LogLevel::Error, &format!("[TUN] follow the VPN: {error}"));
            }
            if missing.is_empty() {
                reported = false;
                continue;
            }
            if !reported {
                logging::print(
                    LogLevel::Warning,
                    "[TUN] routing was removed by another program, restoring it",
                );
            }
            if let Err(error) = self.restore(&missing)
                && !reported
            {
                logging::print(LogLevel::Error, &format!("[TUN] restore routing: {error}"));
            }
            reported = true;
        }
    }

    /// Adds whatever is missing and leaves everything still in place alone.
    fn restore(&self, missing: &[usize]) -> io::Result<()> {
        let changes = &self.takeover.applied;
        // Linux drops the IPv6 addresses of a device that is taken down.
        if missing
            .iter()
            .any(|&i| matches!(changes[i], Change::Route { .. }))
        {
            for address in &self.addresses {
                netlink::add_address(self.takeover.device, *address)?;
            }
        }
        let mut result = Ok(());
        for &i in missing {
            if let Err(error) = self.takeover.restore_change(i)
                && error.kind() != io::ErrorKind::AlreadyExists
                && result.is_ok()
            {
                result = Err(error);
            }
        }
        result
    }
}

/// Android always routes directly to the device. Linux does so when the TUN address is
/// the last in its prefix, including single-address prefixes.
fn route_gateway(interface: IpNet, android: bool) -> Option<IpAddr> {
    if android {
        None
    } else {
        super::next_address(interface)
    }
}

impl Takeover {
    fn restore_change(&self, index: usize) -> io::Result<()> {
        let change = &self.applied[index];
        change.add()?;
        // Only the main-table lookup must precede other actions at its priority. Returning
        // traffic on IPv4 and the local IPv6 addresses would otherwise bypass LAN routes.
        if let Change::Rule(family, main) = change
            && main.suppress_prefix == Some(0)
        {
            let state = self.inspect(*family)?;
            if !state.foreign
                && let Some(position) = state.present.iter().position(|&i| i == index)
            {
                for &other in &state.present[..position] {
                    if let Change::Rule(_, rule) = &self.applied[other]
                        && rule.priority == main.priority
                    {
                        rule.move_to_end(*family)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Android announces a VPN only through its policy rules.
    fn follow_vpn(&self) -> io::Result<()> {
        if self.protected.is_empty() {
            return Ok(());
        }
        self.protect(netlink::android_network()?.vpn)
    }

    fn protect(&self, vpn: bool) -> io::Result<()> {
        for (family, rule) in &self.protected {
            let present = netlink::rules(*family, None, |priority| priority == rule.priority)?;
            match (vpn, present.as_slice()) {
                (true, []) => rule.add(*family)?,
                // RTM_DELRULE removes the first match. Never skip past a foreign selector.
                (false, [(_, Some(existing)), ..]) if existing == rule => rule.delete(*family)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn inspect(&self, family: Family) -> io::Result<RuleState> {
        let expected = self
            .applied
            .iter()
            .enumerate()
            .filter_map(|(i, change)| match change {
                Change::Rule(f, rule) if *f == family => Some((rule, i)),
                _ => None,
            })
            .collect::<HashMap<_, _>>();
        if expected.is_empty() {
            return Ok(RuleState::default());
        }
        // Only the fallback of the mark mode lies outside the reserved range.
        let fallback = expected
            .keys()
            .map(|r| r.priority)
            .find(|p| !self.priorities.contains(p));
        let selected = |p| self.priorities.contains(&p) || Some(p) == fallback;
        let protected = self
            .protected
            .iter()
            .find(|(f, _)| *f == family)
            .map(|(_, rule)| rule);
        // Manual mode installs just one OIF rule. At priority zero it can
        // share the kernel's local rule priority without owning other rules.
        let output = expected.keys().find_map(|rule| rule.output.as_deref());
        let current = netlink::rules(family, output, selected)?;
        Ok(RuleState::compare(expected, protected, current))
    }

    /// None means that another program has taken over the range. Even a single extra rule
    /// is enough, including one with a priority also used by this TUN.
    fn missing(&self) -> io::Result<Option<Vec<usize>>> {
        let mut missing = Vec::new();
        for family in [Family::V4, Family::V6] {
            let state = self.inspect(family)?;
            if state.foreign {
                return Ok(None);
            }
            if state.present.is_empty() && state.missing.is_empty() {
                continue;
            }
            missing.extend(state.missing);
            let present = netlink::routes(family)?
                .into_iter()
                .filter(|route| route.table == self.table && route.device == self.device)
                .map(|route| route.network)
                .collect::<HashSet<_>>();
            for (index, change) in self.applied.iter().enumerate() {
                if let Change::Route { network, .. } = change
                    && Family::of(network.addr()) == family
                    && !present.contains(network)
                {
                    missing.push(index);
                }
            }
        }
        // Keep insertion order, in particular the goto target before rules jumping to it.
        missing.sort_unstable();
        Ok(Some(missing))
    }
}

#[derive(Default)]
struct RuleState {
    present: Vec<usize>,
    missing: Vec<usize>,
    foreign: bool,
}

impl RuleState {
    fn compare(
        mut expected: HashMap<&Rule, usize>,
        mut protected: Option<&Rule>,
        current: Vec<(u32, Option<Rule>)>,
    ) -> Self {
        let mut present = Vec::new();
        let mut blocked = None;
        for (priority, rule) in current {
            // The kernel deletes the first rule matching the supplied selectors. A rule with
            // extra selectors can also match. Never delete past a stranger at the same priority.
            if blocked == Some(priority) {
                continue;
            }
            if let Some(rule) = rule {
                if protected == Some(&rule) {
                    protected = None;
                    continue;
                }
                if let Some(index) = expected.remove(&rule) {
                    present.push(index);
                    continue;
                }
            }
            blocked = Some(priority);
        }
        Self {
            present,
            missing: expected.into_values().collect(),
            foreign: blocked.is_some(),
        }
    }
}

fn clear_rules(family: Family, selected: impl Fn(u32) -> bool) -> io::Result<()> {
    for priority in netlink::rule_priorities(family)? {
        if selected(priority) {
            netlink::delete_priority(family, priority)?;
        }
    }
    Ok(())
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Err(error) = self.takeover.protect(false) {
            logging::print(
                LogLevel::Warning,
                &format!("[TUN] clean up routing: {error}"),
            );
        }
        let remove = |change: &Change| {
            if let Err(error) = change.delete() {
                logging::print(
                    LogLevel::Warning,
                    &format!("[TUN] clean up routing: {error}"),
                );
            }
        };
        for family in [Family::V4, Family::V6] {
            match self.takeover.inspect(family) {
                Ok(state) => {
                    for index in state.present {
                        remove(&self.takeover.applied[index]);
                    }
                }
                Err(error) => logging::print(
                    LogLevel::Warning,
                    &format!("[TUN] read rules for cleanup: {error}"),
                ),
            }
        }
        for change in self.takeover.applied.iter().rev() {
            if matches!(change, Change::Route { .. }) {
                remove(change);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_port_endpoints_before_applying_the_kernel_policy() {
        assert_eq!(parse_port_range("020:030").unwrap(), (16, 24));
        assert_eq!(parse_port_range("0x1f90:8_082").unwrap(), (8080, 8082));
        assert_eq!(parse_port_range("70000:80000").unwrap(), (4464, 14464));
        for bad in [
            "",
            ":43",
            "12:",
            "1:2:3",
            "-1:2",
            "+1:2",
            "1:2_",
            "1:4294967296",
        ] {
            assert!(parse_port_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_each_rule_at_the_same_priority_and_leaves_foreign_rules_alone() {
        let first = Rule {
            priority: 9002,
            action: Action::Lookup(2022),
            invert: true,
            input: Some("lo".into()),
            ..Rule::default()
        };
        let second = Rule {
            invert: false,
            from: Some("0.0.0.0/32".parse().unwrap()),
            ..first.clone()
        };
        let last = Rule {
            priority: 9010,
            ..Rule::default()
        };
        let compare = |rules| {
            RuleState::compare(
                HashMap::from([(&first, 0), (&second, 1), (&last, 2)]),
                None,
                rules,
            )
        };
        let partial = compare(vec![
            (9002, Some(first.clone())),
            (9010, Some(last.clone())),
        ]);
        assert!(!partial.foreign);
        assert_eq!(partial.missing, [1]);
        for foreign in [
            None,
            Some(Rule {
                action: Action::Lookup(3333),
                ..first.clone()
            }),
            Some(first.clone()),
        ] {
            let occupied = compare(vec![
                (9002, Some(first.clone())),
                (9002, foreign),
                (9002, Some(second.clone())),
                (9010, Some(last.clone())),
            ]);
            assert!(occupied.foreign);
            // Clean up in kernel order, but never delete past the foreign selector at 9002.
            assert_eq!(occupied.present, [0, 2]);
        }
    }

    #[test]
    fn android_vpn_protection_is_optional_but_its_mark_mask_must_match() {
        let vpn = Rule {
            priority: 9000,
            action: Action::Goto(9010),
            mask: Some(ANDROID_PROTECTED),
            ..Rule::default()
        };
        let compare = |rules| RuleState::compare(HashMap::new(), Some(&vpn), rules);
        assert!(!compare(Vec::new()).foreign);
        assert!(!compare(vec![(9000, Some(vpn.clone()))]).foreign);
        let other = Rule {
            mask: Some(0xffff),
            ..vpn.clone()
        };
        assert!(compare(vec![(9000, Some(other))]).foreign);
    }

    #[test]
    fn gateways_stay_in_the_interface_prefix_and_are_omitted_on_android() {
        for (network, next) in [
            ("198.19.0.1/30", "198.19.0.2"),
            ("fdfe:dcba:9877::1/126", "fdfe:dcba:9877::2"),
        ] {
            let network = network.parse().unwrap();
            assert_eq!(route_gateway(network, false), Some(next.parse().unwrap()));
            assert_eq!(route_gateway(network, true), None);
        }
        for network in [
            "198.19.0.1/32",
            "198.19.0.3/30",
            "fdfe:dcba:9877::1/128",
            "fdfe:dcba:9877::3/126",
        ] {
            assert_eq!(route_gateway(network.parse().unwrap(), false), None);
        }
    }
}
