//! `exit-node: auto:*` 的出口选择（`suggestExitNode`）。
use std::{collections::BTreeMap, time::Duration};

use rand::seq::IndexedRandom as _;

use super::tailcfg::{DerpRegion, Location, Node};

const SUGGESTED: &str = "suggest-exit-node";
const TRAFFIC_STEERING: &str = "traffic-steering";
/// 控制面不再标注在线状态，由客户端自行判断。
const CLIENT_REACHABILITY: &str = "client-side-reachability";
const CLIENT_ROUTE_CHECK: &str = "client-side-reachability-routecheck";
/// 距离相差不超过 100 公里的节点视为同样近。
const ALLOWANCE: f64 = 100_000.0;

/// 尚无归属区域时返回空，表示保留原来的选择。没有可用节点时返回 `Some(None)`。
pub(super) fn suggest(
    own: &Node,
    peers: &[&Node],
    regions: &BTreeMap<i32, DerpRegion>,
    home: i32,
    latencies: &BTreeMap<i32, Duration>,
    previous: Option<&str>,
) -> Option<Option<String>> {
    let trusts_control = !own.has_cap(CLIENT_REACHABILITY) || own.has_cap(CLIENT_ROUTE_CHECK);
    let candidates: Vec<&Node> = peers
        .iter()
        .copied()
        .filter(|node| {
            (!trusts_control || node.online == Some(true))
                && node.has_cap(SUGGESTED)
                && super::node::offers_exit(node)
        })
        .collect();
    let chosen = if own.has_cap(TRAFFIC_STEERING) {
        candidates.iter().copied().max_by_key(|node| {
            let priority = location(node).map_or(0, |location| location.priority);
            (priority, rendezvous(own.id, node.id), node.id)
        })
    } else {
        let center = regions.get(&home)?;
        by_region(&candidates, center, latencies, previous)
    };
    Some(chosen.map(|node| node.stable_id.clone()))
}

fn location(node: &Node) -> Option<&Location> {
    node.hostinfo.location.as_ref()
}

fn by_region<'a>(
    candidates: &[&'a Node],
    center: &DerpRegion,
    latencies: &BTreeMap<i32, Duration>,
    previous: Option<&str>,
) -> Option<&'a Node> {
    if let [only] = candidates {
        return Some(only);
    }
    let pick = |nodes: &[&'a Node]| {
        nodes
            .iter()
            .find(|node| previous == Some(node.stable_id.as_str()))
            .or_else(|| nodes.choose(&mut rand::rng()))
            .copied()
    };
    let mut homes: Vec<i32> = candidates.iter().map(|node| node.derp_region()).collect();
    homes.retain(|region| *region != 0);
    homes.sort_unstable();
    homes.dedup();
    if !homes.is_empty() {
        let nearest = homes
            .iter()
            .filter_map(|region| Some((*latencies.get(region)?, *region)))
            .min()
            .map(|(_, region)| region)
            .or_else(|| homes.choose(&mut rand::rng()).copied())?;
        let near: Vec<&Node> = candidates
            .iter()
            .copied()
            .filter(|node| node.derp_region() == nearest)
            .collect();
        return pick(&near);
    }
    // 都没有归属区域（例如 Mullvad 节点）时按地理位置选择。
    let located: Vec<(&Node, &Location, f64)> = candidates
        .iter()
        .filter_map(|node| {
            let location = location(node)?;
            Some((*node, location, distance(center, location)))
        })
        .collect();
    let nearest = located.iter().map(|(_, _, far)| *far).reduce(f64::min);
    let near: Vec<_> = located
        .iter()
        .filter(|(_, _, far)| nearest.is_some_and(|nearest| *far <= nearest + ALLOWANCE))
        .collect();
    let priority = near.iter().map(|(_, location, _)| location.priority).max();
    let best: Vec<&Node> = near
        .iter()
        .filter(|(_, location, _)| Some(location.priority) == priority)
        .map(|(node, _, _)| *node)
        .collect();
    pick(if best.is_empty() { candidates } else { &best })
}

/// 两点间的大圆距离，单位为米。
fn distance(from: &DerpRegion, to: &Location) -> f64 {
    let (from_latitude, to_latitude) = (from.latitude.to_radians(), to.latitude.to_radians());
    let latitude = from_latitude - to_latitude;
    let longitude = (from.longitude - to.longitude).to_radians();
    let a = (latitude / 2.0).sin().powi(2)
        + from_latitude.cos() * to_latitude.cos() * (longitude / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * a.sqrt().atan2((1.0 - a).max(0.0).sqrt())
}

/// 优先级相同时按两个节点编号的 FNV-1a 散列排序，使各客户端分散到不同出口。
fn rendezvous(own: i64, peer: i64) -> u64 {
    own.to_be_bytes()
        .into_iter()
        .chain(peer.to_be_bytes())
        .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: i64, region: i32, location: Option<(f64, f64, i64)>) -> Node {
        Node {
            id,
            stable_id: format!("n{id}"),
            online: Some(true),
            home_derp: region,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            capabilities: vec![SUGGESTED.into()],
            hostinfo: super::super::tailcfg::NodeHostinfo {
                location: location.map(|(latitude, longitude, priority)| Location {
                    latitude,
                    longitude,
                    priority,
                }),
                ..Default::default()
            },
            ..Node::default()
        }
    }

    fn choose(own: &Node, peers: &[Node], previous: Option<&str>) -> Option<Option<String>> {
        // 归属区域位于东京。
        let regions = BTreeMap::from([(
            7,
            DerpRegion {
                region_id: 7,
                latitude: 35.68,
                longitude: 139.69,
                ..DerpRegion::default()
            },
        )]);
        let latencies = BTreeMap::from([(1, 90), (2, 40), (7, 5)])
            .into_iter()
            .map(|(id, value)| (id, Duration::from_millis(value)))
            .collect();
        suggest(
            own,
            &peers.iter().collect::<Vec<_>>(),
            &regions,
            7,
            &latencies,
            previous,
        )
    }

    #[test]
    fn nearest_relay_region_wins() {
        let own = node(1, 7, None);
        let peers = [node(2, 1, None), node(3, 2, None), node(4, 0, None)];
        assert_eq!(choose(&own, &peers, None), Some(Some("n3".into())));
        // 同一区域内保留原来的选择。
        let peers = [node(2, 2, None), node(3, 2, None), node(4, 2, None)];
        for wanted in ["n2", "n3", "n4"] {
            assert_eq!(
                choose(&own, &peers, Some(wanted)),
                Some(Some(wanted.into()))
            );
        }
        let mut peers = [node(2, 2, None), node(3, 1, None), node(4, 7, None)];
        peers[0].online = Some(false);
        peers[2].capabilities.clear();
        assert_eq!(choose(&own, &peers, None), Some(Some("n3".into())));
        assert_eq!(choose(&own, &[], None), Some(None));
        assert_eq!(
            suggest(&own, &[], &BTreeMap::new(), 0, &BTreeMap::new(), None),
            None
        );
    }

    #[test]
    fn nodes_without_a_region_are_chosen_by_distance_and_priority() {
        let own = node(1, 7, None);
        let peers = [
            node(2, 0, Some((35.6, 139.7, 10))),
            node(3, 0, Some((35.4, 139.6, 20))),
            node(4, 0, Some((34.7, 135.5, 90))),
            node(5, 0, None),
        ];
        assert_eq!(choose(&own, &peers, Some("n2")), Some(Some("n3".into())));
    }

    #[test]
    fn traffic_steering_uses_priority_then_the_reference_hash() {
        let mut own = node(1, 7, None);
        own.capabilities.push(TRAFFIC_STEERING.into());
        let peers = [
            node(2, 0, Some((0.0, 0.0, 1))),
            node(3, 0, Some((0.0, 0.0, 5))),
            node(4, 0, Some((0.0, 0.0, 5))),
        ];
        let wanted = if rendezvous(1, 3) > rendezvous(1, 4) {
            "n3"
        } else {
            "n4"
        };
        assert_eq!(choose(&own, &peers, None), Some(Some(wanted.into())));
        // Go hash/fnv 对同样 16 字节的结果。
        assert_eq!(rendezvous(0, 0), 0x8820_1fb9_60ff_6465);
    }
}
