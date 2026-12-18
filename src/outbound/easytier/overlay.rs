//! mihomo `component/easytier/overlay.go`: overlay hostnames and the
//! `easytier://` nameserver answers built from them.

use std::net::Ipv4Addr;

use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, PTR},
    },
};

const DEFAULT_ZONE: &str = "et.net.";
const TTL: u32 = 60;

pub(super) struct Node {
    pub hostname: String,
    pub ipv4: Option<Ipv4Addr>,
}

fn normalize(name: &str) -> String {
    let name = name.trim();
    name.strip_suffix('.').unwrap_or(name).to_lowercase()
}

pub(super) fn normalize_zone(zone: &str) -> String {
    let zone = normalize(zone);
    if zone.is_empty() {
        normalize(DEFAULT_ZONE)
    } else {
        zone
    }
}

fn names(hostname: &str, zone: &str) -> Vec<String> {
    let hostname = normalize(hostname);
    if hostname.is_empty() {
        return Vec::new();
    }
    let mut names = vec![hostname.clone()];
    if hostname != zone && !hostname.ends_with(&format!(".{zone}")) {
        names.push(format!("{hostname}.{zone}"));
    }
    names
}

pub(super) fn is_magic(host: &str, zone: &str) -> bool {
    let host = normalize(host);
    !host.is_empty() && (host == zone || host.ends_with(&format!(".{zone}")))
}

pub(super) fn lookup(host: &str, zone: &str, nodes: &[Node]) -> Option<Ipv4Addr> {
    let host = normalize(host);
    if host.is_empty() {
        return None;
    }
    nodes.iter().find_map(|node| {
        let ip = node.ipv4?;
        names(&node.hostname, zone).contains(&host).then_some(ip)
    })
}

fn lookup_ptr(ip: Ipv4Addr, zone: &str, nodes: &[Node]) -> Option<String> {
    nodes
        .iter()
        .filter(|node| node.ipv4 == Some(ip))
        .find_map(|node| names(&node.hostname, zone).pop())
        .map(|name| format!("{name}."))
}

fn parse_ptr(name: &str) -> Option<Ipv4Addr> {
    let name = normalize(name);
    let labels = name
        .strip_suffix(".in-addr.arpa")?
        .split('.')
        .collect::<Vec<_>>();
    let [a, b, c, d] = labels.as_slice() else {
        return None;
    };
    // Go strconv.Atoi: optional sign, decimal digits.
    let octet = |label: &str| {
        let digits = label.strip_prefix(['+', '-']).unwrap_or(label);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let value = label.parse::<i64>().ok()?;
        u8::try_from(value).ok()
    };
    Some(Ipv4Addr::new(octet(d)?, octet(c)?, octet(b)?, octet(a)?))
}

/// mihomo `easyTierDNSTransport.ExchangeContext` after the instance is up.
pub(super) fn answer(request: &Message, zone: &str, nodes: &[Node]) -> Message {
    // miekg `SetReply` keeps only the first question and no EDNS.
    let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.metadata.checking_disabled = request.metadata.checking_disabled;
    reply.queries.extend(request.queries.first().cloned());
    reply.metadata.authoritative = true;
    reply.metadata.recursion_available = true;
    let Some(query) = request.queries.first() else {
        return reply;
    };
    let qname = query.name().to_ascii();
    match query.query_type() {
        RecordType::A => match lookup(&qname, zone, nodes) {
            Some(ip) => {
                reply.add_answer(Record::from_rdata(
                    query.name().clone(),
                    TTL,
                    RData::A(A(ip)),
                ));
            }
            None => reply.metadata.response_code = ResponseCode::NXDomain,
        },
        RecordType::PTR => match parse_ptr(&qname).and_then(|ip| lookup_ptr(ip, zone, nodes)) {
            Some(target) => match Name::from_ascii(&target) {
                Ok(target) => {
                    reply.add_answer(Record::from_rdata(
                        query.name().clone(),
                        TTL,
                        RData::PTR(PTR(target)),
                    ));
                }
                Err(_) => reply.metadata.response_code = ResponseCode::ServFail,
            },
            None => reply.metadata.response_code = ResponseCode::NXDomain,
        },
        _ => {}
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes() -> Vec<Node> {
        vec![
            Node {
                hostname: "Peer-A".into(),
                ipv4: Some(Ipv4Addr::new(10, 144, 0, 1)),
            },
            Node {
                hostname: "b.et.net".into(),
                ipv4: Some(Ipv4Addr::new(10, 144, 0, 3)),
            },
            Node {
                hostname: "none".into(),
                ipv4: None,
            },
        ]
    }

    #[test]
    fn hostnames_match_with_and_without_zone() {
        let zone = normalize_zone("");
        assert_eq!(zone, "et.net");
        assert_eq!(normalize_zone("Corp.Lan."), "corp.lan");
        let nodes = nodes();
        assert_eq!(
            lookup("peer-a.", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 1))
        );
        assert_eq!(
            lookup("PEER-A.et.net", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 1))
        );
        assert_eq!(lookup("b", &zone, &nodes), None);
        assert_eq!(
            lookup("b.et.net", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 3))
        );
        assert_eq!(lookup("none", &zone, &nodes), None);
        assert!(is_magic("x.ET.net.", &zone));
        assert!(!is_magic("example.com", &zone));
    }

    #[test]
    fn ptr_uses_the_zone_name() {
        let zone = normalize_zone("");
        let nodes = nodes();
        assert_eq!(
            parse_ptr("1.0.144.10.in-addr.arpa."),
            Some(Ipv4Addr::new(10, 144, 0, 1))
        );
        assert_eq!(parse_ptr("256.0.144.10.in-addr.arpa."), None);
        assert_eq!(parse_ptr("0.144.10.in-addr.arpa."), None);
        assert_eq!(
            lookup_ptr(Ipv4Addr::new(10, 144, 0, 1), &zone, &nodes).as_deref(),
            Some("peer-a.et.net.")
        );
        assert_eq!(
            lookup_ptr(Ipv4Addr::new(10, 144, 0, 3), &zone, &nodes).as_deref(),
            Some("b.et.net.")
        );
    }
}
