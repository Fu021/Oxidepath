//! What every system shares about routing traffic into the TUN.

use ipnet::IpNet;

use super::Config;

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(super) const DEFAULT_TABLE: u32 = 2022;
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(super) const DEFAULT_PRIORITY: u32 = 9000;
pub(super) const PRIORITY_SPAN: u32 = 10;
const MAX_UID: u32 = u32::MAX - 1;

/// The networks of one address family that are routed into the TUN.
pub(super) fn routed(config: &Config, ipv4: bool) -> Vec<IpNet> {
    let mut networks = config
        .route_address
        .iter()
        .filter(|net| net.addr().is_ipv4() == ipv4)
        .map(IpNet::trunc)
        .collect::<Vec<_>>();
    if networks.is_empty() {
        networks.push(if ipv4 { "0.0.0.0/0" } else { "::/0" }.parse().unwrap());
    } else if cfg!(target_os = "macos") {
        // Darwin needs explicit routes for the TUN's own networks. Exclusions also apply to them.
        networks.extend(own_networks(config).filter(|net| net.addr().is_ipv4() == ipv4));
    }
    for exclusion in &config.route_exclude_address {
        networks = networks
            .into_iter()
            .flat_map(|network| exclude(network, *exclusion))
            .collect();
    }
    IpNet::aggregate(&networks)
}

pub(super) fn own_networks(config: &Config) -> impl Iterator<Item = IpNet> {
    let ipv4 = config.ipv4.iter().copied().map(IpNet::V4);
    let ipv6 = config.ipv6.iter().copied().map(IpNet::V6);
    ipv4.chain(ipv6)
        .filter(|network| network.prefix_len() < network.max_prefix_len())
        .map(|network| network.trunc())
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
