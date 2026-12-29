use std::{io, net::IpAddr, ops::RangeInclusive};

use ipnet::IpNet;
use tun_rs::AsyncDevice;

use crate::{
    config::LogLevel,
    logging,
    netlink::{self, ANDROID_PROTECTED, Action, Family, MAIN_TABLE, Rule},
};

use super::{
    Config,
    networks::{PRIORITY_SPAN, routed},
    notifications::Changes,
};

pub(super) struct Routes {
    applied: Vec<Change>,
    addresses: Vec<IpNet>,
    takeover: Takeover,
}

/// What has to stay in place for traffic to keep reaching the TUN.
#[derive(Clone)]
struct Takeover {
    device: u32,
    table: u32,
    priorities: RangeInclusive<u32>,
    families: Vec<Expected>,
    /// Only on Android: rules that keep the sockets of a VPN app itself out of the TUN. They come
    /// and go with the VPN, so nothing else uses their priorities, and `families` leaves them out.
    protected: Vec<(Family, Rule)>,
}

#[derive(Clone)]
struct Expected {
    family: Family,
    rules: usize,
    routes: usize,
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

    fn family(&self) -> Family {
        match self {
            Self::Route { network, .. } => Family::of(network.addr()),
            Self::Rule(family, _) => *family,
        }
    }
}

impl Routes {
    pub(super) fn install(config: &Config, device: &AsyncDevice) -> io::Result<Self> {
        let device = &super::platform::name(device)?;
        let index = netlink::device_index(device)?;
        let table = config.table_index();
        let priority = config.rule_index();
        let ipv4 = config.ipv4.first();
        let ipv6 = config.ipv6.first();
        let mut routes = Self {
            applied: Vec::new(),
            addresses: config.ipv6.iter().copied().map(IpNet::V6).collect(),
            takeover: Takeover {
                device: index,
                table,
                priorities: priority..=priority + PRIORITY_SPAN,
                families: Vec::new(),
                protected: Vec::new(),
            },
        };
        if let Some(network) = ipv4 {
            routes.add_networks(IpNet::V4(*network), config)?;
        }
        if let Some(network) = ipv6 {
            routes.add_networks(IpNet::V6(*network), config)?;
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
        routes.add_rules(config, device)?;
        let span = &routes.takeover.priorities;
        let families = [Family::V4, Family::V6]
            .into_iter()
            .map(|family| {
                let applied = || {
                    routes
                        .applied
                        .iter()
                        .filter(move |change| change.family() == family)
                };
                Expected {
                    family,
                    // The fallback rule of the mark mode lies outside the range.
                    rules: applied()
                        .filter(|change| {
                            matches!(change, Change::Rule(_, rule) if span.contains(&rule.priority))
                        })
                        .count(),
                    routes: applied()
                        .filter(|change| matches!(change, Change::Route { .. }))
                        .count(),
                }
            })
            .filter(|expected| expected.rules + expected.routes > 0)
            .collect();
        routes.takeover.families = families;
        routes.takeover.follow_vpn()?;
        Ok(routes)
    }

    fn add_rules(&mut self, config: &Config, device: &str) -> io::Result<()> {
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
            port: Some(53),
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
            let mut base = self.add_filters(Family::V4, priority, finish, config)?;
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
            let base = self.add_filters(Family::V6, priority, finish, config)?;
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
    ) -> io::Result<u32> {
        let nop = |priority| Rule {
            priority,
            ..Rule::default()
        };
        self.add_rule(family, nop(priority + PRIORITY_SPAN))?;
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
        if !config.uid_exclusions.is_empty() {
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
            self.takeover.protected.push((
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
                device: self.takeover.device,
                table: self.takeover.table,
            })?;
        }
        Ok(())
    }

    fn add_rule(&mut self, family: Family, rule: Rule) -> io::Result<()> {
        self.apply(Change::Rule(family, rule))
    }

    fn apply(&mut self, change: Change) -> io::Result<()> {
        change.add()?;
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
            if let Err(error) = self.takeover.follow_vpn() {
                logging::print(LogLevel::Error, &format!("[TUN] follow the VPN: {error}"));
            }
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
            netlink::add_address(self.takeover.device, *address)?;
        }
        let mut result = Ok(());
        for change in &self.applied {
            if let Err(error) = change.add()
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
    /// Android announces a VPN only through its policy rules.
    fn follow_vpn(&self) -> io::Result<()> {
        if self.protected.is_empty() {
            return Ok(());
        }
        self.protect(netlink::android_network()?.vpn)
    }

    fn protect(&self, vpn: bool) -> io::Result<()> {
        for (family, rule) in &self.protected {
            let present = netlink::rule_priorities(*family)?.contains(&rule.priority);
            match (vpn, present) {
                (true, false) => rule.add(*family)?,
                (false, true) => rule.delete(*family)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Rules of another program in the priority range mean that it took over, as a second TUN
    /// does, so rules only count as lost once the whole range is empty.
    fn lost(&self) -> io::Result<bool> {
        let mut rules_left = 0;
        let mut rules_intact = true;
        let mut routes_intact = true;
        for expected in &self.families {
            let rules = netlink::rule_priorities(expected.family)?
                .iter()
                .filter(|priority| self.priorities.contains(priority))
                .filter(|priority| {
                    !self.protected.iter().any(|(family, rule)| {
                        *family == expected.family && rule.priority == **priority
                    })
                })
                .count();
            rules_left += rules;
            rules_intact &= rules >= expected.rules;
            if expected.routes > 0 {
                let routes = netlink::routes(expected.family)?
                    .iter()
                    .filter(|route| route.table == self.table && route.device == self.device)
                    .count();
                routes_intact &= routes >= expected.routes;
            }
        }
        Ok(rules_left == 0 || rules_intact && !routes_intact)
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
        for change in self.applied.iter().rev() {
            if let Err(error) = change.delete() {
                logging::print(
                    LogLevel::Warning,
                    &format!("[TUN] clean up routing: {error}"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
