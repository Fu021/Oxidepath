//! MagicDNS answers as `net/dns/resolver` gives them to `LocalClient.QueryDNS`.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, PTR, SOA},
    },
};

use super::{
    doh::{Endpoint, Plan},
    tailcfg::{DnsConfig, Node},
};

const TTL: u32 = 5;
const NEGATIVE_TTL: u32 = 10;
const SYMBOLIC: &str = "magicdns.localhost-tailscale-daemon.";
const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
const MAGIC_DNS_AAAA: &str = "magicdns-aaaa";

/// The MagicDNS view of one netmap.
#[derive(Default)]
pub(super) struct Snapshot {
    hosts: HashMap<String, Vec<IpAddr>>,
    nodes: HashMap<String, Vec<IpAddr>>,
    pointers: HashMap<IpAddr, String>,
    local: Vec<String>,
    routes: Vec<(String, Arc<[Endpoint]>)>,
    defaults: Arc<[Endpoint]>,
}

pub(super) enum Outcome {
    Reply(Message),
    /// Not a MagicDNS name: forward the query to these resolvers (empty: SERVFAIL).
    Forward(Arc<[Endpoint]>),
}

fn fqdn(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with('.') {
        lower
    } else {
        format!("{lower}.")
    }
}

/// `dnsname.FQDN.Contains`.
fn contains(suffix: &str, name: &str) -> bool {
    suffix == "." || name == suffix || name.ends_with(&format!(".{suffix}"))
}

/// `magicDNSAddrs`.
fn magic_addresses(node: &Node, self_v6_only: bool, want_aaaa: bool) -> Vec<IpAddr> {
    let have4 = node.addresses.iter().any(|a| a.addr().is_ipv4());
    node.addresses
        .iter()
        .map(|a| a.addr())
        .filter(|ip| {
            if self_v6_only {
                ip.is_ipv6()
            } else {
                !(ip.is_ipv6() && have4 && !want_aaaa)
            }
        })
        .collect()
}

/// `netmap.MagicDNSSuffixOfNodeName`.
pub(super) fn magic_suffix(self_name: &str) -> String {
    let name = self_name.trim_end_matches('.');
    match name.split_once('.') {
        Some((_, rest)) => rest.to_owned(),
        None => String::new(),
    }
}

impl Snapshot {
    pub(super) fn build(
        self_node: &Node,
        peers: &[&Node],
        dns: &DnsConfig,
        exit_node: bool,
    ) -> Self {
        let self_v6_only = self_node.addresses.iter().any(|a| a.addr().is_ipv6())
            && !self_node.addresses.iter().any(|a| a.addr().is_ipv4());
        let want_aaaa = self_node.has_cap(MAGIC_DNS_AAAA);
        let suffix = magic_suffix(&self_node.name).to_ascii_lowercase();
        let mut snapshot = Snapshot::default();
        for node in std::iter::once(self_node).chain(peers.iter().copied()) {
            if node.name.is_empty() || node.addresses.is_empty() {
                continue;
            }
            let canon = node.name.trim_end_matches('.').to_ascii_lowercase();
            let addresses = magic_addresses(node, self_v6_only, want_aaaa);
            if !suffix.is_empty()
                && let Some(short) = canon.strip_suffix(&format!(".{suffix}"))
            {
                snapshot.nodes.insert(short.to_owned(), addresses.clone());
            }
            snapshot.nodes.insert(canon.clone(), addresses);
            for address in &node.addresses {
                snapshot
                    .pointers
                    .insert(address.addr(), format!("{canon}."));
            }
        }
        if !dns.proxied {
            snapshot.nodes.retain(|name, _| name.contains('.'));
        }
        for record in &dns.extra_records {
            if !matches!(record.r#type.as_str(), "" | "A" | "AAAA") {
                continue;
            }
            if let Ok(ip) = record.value.parse::<IpAddr>() {
                snapshot
                    .hosts
                    .entry(fqdn(&record.name))
                    .or_default()
                    .push(ip);
            }
        }
        if dns.proxied && !suffix.is_empty() {
            snapshot.local.push(format!("{suffix}."));
            snapshot
                .local
                .push("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.".into());
            for octet in 64..=127 {
                snapshot.local.push(format!("{octet}.100.in-addr.arpa."));
            }
        }
        let mut plan = Plan::default();
        let defaults = if dns.resolvers.is_empty() && exit_node {
            &dns.fallback_resolvers
        } else {
            &dns.resolvers
        };
        snapshot.defaults = plan.endpoints(defaults);
        for (route, resolvers) in &dns.routes {
            let route = fqdn(route);
            match resolvers {
                Some(list) if !list.is_empty() => {
                    snapshot.routes.push((route, plan.endpoints(list)))
                }
                _ => snapshot.local.push(route),
            }
        }
        snapshot
    }

    pub(super) fn reuse_resolvers(&mut self, previous: &Self) {
        if self.local == previous.local
            && self.defaults == previous.defaults
            && self.routes == previous.routes
        {
            self.defaults.clone_from(&previous.defaults);
            for ((_, route), (_, old)) in self.routes.iter_mut().zip(&previous.routes) {
                route.clone_from(old);
            }
        }
    }

    fn lookup(&self, name: &str) -> Option<&Vec<IpAddr>> {
        if let Some(found) = self.hosts.get(name) {
            return Some(found);
        }
        self.nodes.get(name.trim_end_matches('.'))
    }

    fn zone_for(&self, name: &str) -> Option<&str> {
        self.local
            .iter()
            .find(|suffix| contains(suffix, name))
            .map(String::as_str)
    }

    fn resolvers_for(&self, name: &str) -> Arc<[Endpoint]> {
        self.routes
            .iter()
            .filter(|(suffix, _)| contains(suffix, name))
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, resolvers)| resolvers.clone())
            .unwrap_or_else(|| self.defaults.clone())
    }

    /// `resolveLocal` result: `None` for REFUSED (not ours).
    fn resolve_local(
        &self,
        name: &str,
        kind: RecordType,
    ) -> Option<(Option<IpAddr>, ResponseCode)> {
        if name.trim_end_matches('.').ends_with(".onion") || name == "onion." {
            return Some((None, ResponseCode::NXDomain));
        }
        if name == SYMBOLIC {
            match kind {
                RecordType::A => return Some((Some(SERVICE_V4.into()), ResponseCode::NoError)),
                RecordType::AAAA => return Some((Some(SERVICE_V6.into()), ResponseCode::NoError)),
                _ => {}
            }
        }
        let Some(addresses) = self.lookup(name) else {
            if self.zone_for(name).is_some() {
                return Some((None, ResponseCode::NXDomain));
            }
            return None;
        };
        Some(match kind {
            RecordType::A => (
                addresses.iter().copied().find(IpAddr::is_ipv4),
                ResponseCode::NoError,
            ),
            RecordType::AAAA => (
                addresses.iter().copied().find(IpAddr::is_ipv6),
                ResponseCode::NoError,
            ),
            RecordType::ANY => (addresses.first().copied(), ResponseCode::NoError),
            RecordType::NS | RecordType::SOA | RecordType::AXFR | RecordType::HINFO => {
                (None, ResponseCode::NotImp)
            }
            _ => (None, ResponseCode::NoError),
        })
    }

    fn reverse(&self, name: &str) -> Option<(Option<String>, ResponseCode)> {
        let ip = reverse_address(name)?;
        let mapped = match ip {
            IpAddr::V6(v6)
                if v6.segments()[..6] == [0xfd7a, 0x115c, 0xa1e0, 0xab12, 0x4843, 0xcd96] =>
            {
                let o = v6.octets();
                Some(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])))
            }
            _ => None,
        };
        for candidate in mapped.into_iter().chain(std::iter::once(ip)) {
            if candidate == IpAddr::V4(SERVICE_V4) || candidate == IpAddr::V6(SERVICE_V6) {
                return Some((Some(SYMBOLIC.into()), ResponseCode::NoError));
            }
            if let Some(found) = self.pointers.get(&candidate) {
                return Some((Some(found.clone()), ResponseCode::NoError));
            }
        }
        self.zone_for(name).map(|_| (None, ResponseCode::NXDomain))
    }

    pub(super) fn respond(&self, query: &Message) -> Outcome {
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata.recursion_desired = query.metadata.recursion_desired;
        reply.metadata.checking_disabled = query.metadata.checking_disabled;
        reply.metadata.authoritative = true;
        reply.metadata.recursion_available = query.metadata.recursion_desired;
        let Some(question) = query.queries.first() else {
            reply.metadata.response_code = ResponseCode::FormErr;
            return Outcome::Reply(reply);
        };
        let name = fqdn(&question.name().to_ascii());
        let kind = question.query_type();
        if kind == RecordType::PTR {
            let Some((target, code)) = self.reverse(&name) else {
                return Outcome::Forward(self.resolvers_for(&name));
            };
            reply.metadata.response_code = code;
            if code == ResponseCode::NoError {
                reply.add_query(question.clone());
                if let Some(target) = target.and_then(|t| Name::from_ascii(&t).ok()) {
                    reply.add_answer(Record::from_rdata(
                        question.name().clone(),
                        TTL,
                        RData::PTR(PTR(target)),
                    ));
                }
            } else {
                reply.add_query(question.clone());
                self.add_soa(&mut reply, &name);
            }
            return Outcome::Reply(reply);
        }
        let Some((address, code)) = self.resolve_local(&name, kind) else {
            return Outcome::Forward(self.resolvers_for(&name));
        };
        reply.metadata.response_code = code;
        reply.add_query(question.clone());
        match (code, address) {
            (ResponseCode::NoError, Some(IpAddr::V4(ip))) => {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    TTL,
                    RData::A(A(ip)),
                ));
            }
            (ResponseCode::NoError, Some(IpAddr::V6(ip))) => {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    TTL,
                    RData::AAAA(AAAA(ip)),
                ));
            }
            (ResponseCode::NoError, None)
                if matches!(kind, RecordType::A | RecordType::AAAA | RecordType::ANY) =>
            {
                self.add_soa(&mut reply, &name);
            }
            (ResponseCode::NXDomain, _) => self.add_soa(&mut reply, &name),
            _ => {}
        }
        Outcome::Reply(reply)
    }

    fn add_soa(&self, reply: &mut Message, name: &str) {
        let Some(zone) = self.zone_for(name).and_then(|z| Name::from_ascii(z).ok()) else {
            return;
        };
        let serial = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32);
        let soa = SOA::new(
            zone.clone(),
            zone.clone(),
            serial,
            NEGATIVE_TTL as i32,
            NEGATIVE_TTL as i32,
            NEGATIVE_TTL as i32,
            NEGATIVE_TTL,
        );
        reply.add_authority(Record::from_rdata(zone, NEGATIVE_TTL, RData::SOA(soa)));
    }
}

/// `servfailResponse`: the forwarder's reply when no upstream resolver applies.
pub(super) fn servfail(query: &Message) -> Message {
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.checking_disabled = query.metadata.checking_disabled;
    reply.metadata.authoritative = true;
    reply.metadata.response_code = ResponseCode::ServFail;
    reply.queries.extend(query.queries.first().cloned());
    reply
}

fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa.") {
        let parts: Vec<u8> = rest
            .split('.')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        if parts.len() != 4 {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::new(
            parts[3], parts[2], parts[1], parts[0],
        )));
    }
    let rest = name.strip_suffix(".ip6.arpa.")?;
    let nibbles: Vec<u8> = rest
        .split('.')
        .map(|n| {
            u8::from_str_radix(n, 16)
                .ok()
                .filter(|v| n.len() == 1 && *v < 16)
        })
        .collect::<Option<_>>()?;
    if nibbles.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (index, pair) in nibbles.rchunks(2).enumerate() {
        octets[index] = (pair[1] << 4) | pair[0];
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;

    fn node(id: i64, name: &str, addresses: &[&str]) -> Node {
        Node {
            id,
            name: name.into(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            ..Node::default()
        }
    }

    fn ask(snapshot: &Snapshot, name: &str, kind: RecordType) -> Outcome {
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        snapshot.respond(&query)
    }

    #[test]
    fn rename_reuses_resolvers_but_new_url_or_split_route_drops_sessions() {
        use super::super::tailcfg::Resolver;
        let me = node(2, "edge.ts.example.", &["100.64.0.2/32"]);
        let mut peer = node(1, "peer.ts.example.", &["100.64.0.1/32"]);
        let web = Resolver {
            addr: "http://100.64.0.1/dns-query".into(),
        };
        let mut dns = DnsConfig {
            proxied: true,
            resolvers: vec![web.clone()],
            routes: [("split.test".into(), Some(vec![web]))].into(),
            ..DnsConfig::default()
        };
        let before = Snapshot::build(&me, &[&peer], &dns, false);
        peer.name = "renamed.ts.example.".into();
        let mut after = Snapshot::build(&me, &[&peer], &dns, false);
        after.reuse_resolvers(&before);
        assert!(Arc::ptr_eq(&before.defaults, &after.defaults));
        assert!(Arc::ptr_eq(&before.routes[0].1, &after.routes[0].1));
        assert!(after.lookup("peer.ts.example.").is_none());
        assert_eq!(
            before.lookup("peer.ts.example."),
            after.lookup("renamed.ts.example.")
        );
        dns.resolvers[0].addr.push_str("?new");
        let mut changed = Snapshot::build(&me, &[&peer], &dns, false);
        changed.reuse_resolvers(&after);
        assert!(!Arc::ptr_eq(&after.defaults, &changed.defaults));
        assert!(!Arc::ptr_eq(&after.routes[0].1, &changed.routes[0].1));
        dns.routes.clear();
        let mut removed = Snapshot::build(&me, &[&peer], &dns, false);
        removed.reuse_resolvers(&changed);
        assert!(!Arc::ptr_eq(&changed.defaults, &removed.defaults));
        assert!(removed.routes.is_empty());
    }

    #[test]
    fn magic_names_follow_the_resolver() {
        let me = node(
            2,
            "edge.ts.example.",
            &["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
        );
        let peer = node(
            1,
            "peer.ts.example.",
            &["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
        );
        let dns = DnsConfig {
            proxied: true,
            domains: vec!["ts.example".into()],
            ..DnsConfig::default()
        };
        let snapshot = Snapshot::build(&me, &[&peer], &dns, false);
        let Outcome::Reply(reply) = ask(&snapshot, "peer.ts.example.", RecordType::A) else {
            panic!("forwarded")
        };
        assert!(reply.metadata.authoritative && reply.metadata.recursion_available);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].ttl, TTL);
        let Outcome::Reply(reply) = ask(&snapshot, "peer.ts.example.", RecordType::AAAA) else {
            panic!("forwarded")
        };
        assert!(reply.answers.is_empty());
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        let Outcome::Reply(reply) = ask(&snapshot, "peer.", RecordType::A) else {
            panic!("forwarded")
        };
        assert_eq!(reply.answers.len(), 1);
        let Outcome::Reply(reply) = ask(&snapshot, "missing.ts.example.", RecordType::A) else {
            panic!("forwarded")
        };
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(reply.authorities.len(), 1);
        assert!(
            matches!(ask(&snapshot, "example.com.", RecordType::A), Outcome::Forward(r) if r.is_empty())
        );
        let Outcome::Reply(reply) = ask(&snapshot, "1.0.64.100.in-addr.arpa.", RecordType::PTR)
        else {
            panic!("forwarded")
        };
        assert_eq!(reply.answers.len(), 1);
    }
}
