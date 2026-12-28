//! Network configuration dictionaries and certificates of membership.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

use ipnet::IpNet;

use super::{
    identity::{ADDRESS_SIZE, Address, Identity, SIGNATURE_SIZE},
    rules::{self, Credential, Kind, Rule},
    world::parse_inet,
};

pub(super) const DEFAULT_MTU: u32 = 2800;
pub(super) const MIN_MTU: u32 = 1280;
pub(super) const MAX_MTU: u32 = 10000;
pub(super) const VERSION: u64 = 7;
pub(super) const MAX_SIZE: usize = 1 << 20;
pub(super) const FLAG_ENABLE_BROADCAST: u64 = 0x02;
const MAX_ASSIGNED: usize = 32;
const MAX_ROUTES: usize = 128;
const MAX_QUALIFIERS: usize = 8;
pub(super) const TYPE_PRIVATE: u64 = 0;
pub(super) const TYPE_PUBLIC: u64 = 1;

pub(super) fn parse_dictionary(data: &[u8]) -> Option<HashMap<String, Vec<u8>>> {
    let data = data.split(|b| *b == 0).next().unwrap_or_default();
    let mut dictionary = HashMap::new();
    for line in data.split(|b| *b == b'\r' || *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let equals = line.iter().position(|b| *b == b'=').filter(|p| *p > 0)?;
        let key = String::from_utf8_lossy(&line[..equals]).into_owned();
        if dictionary.contains_key(&key) {
            continue;
        }
        let mut value = Vec::with_capacity(line.len() - equals);
        let mut bytes = line[equals + 1..].iter();
        while let Some(byte) = bytes.next() {
            if *byte != b'\\' {
                value.push(*byte);
                continue;
            }
            value.push(match bytes.next()? {
                b'0' => 0,
                b'r' => b'\r',
                b'n' => b'\n',
                b'e' => b'=',
                other => *other,
            });
        }
        dictionary.insert(key, value);
    }
    Some(dictionary)
}

pub(super) fn append_entry(out: &mut Vec<u8>, key: &str, value: &[u8]) {
    if !out.is_empty() {
        out.push(b'\n');
    }
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    for byte in value {
        match byte {
            0 => out.extend_from_slice(b"\\0"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'=' => out.extend_from_slice(b"\\e"),
            other => out.push(*other),
        }
    }
}

pub(super) fn append_uint(out: &mut Vec<u8>, key: &str, value: u64) {
    append_entry(out, key, format!("{value:016x}").as_bytes());
}

fn uint(dictionary: &HashMap<String, Vec<u8>>, key: &str, fallback: u64) -> u64 {
    dictionary
        .get(key)
        .filter(|v| !v.is_empty())
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| u64::from_str_radix(v, 16).ok())
        .unwrap_or(fallback)
}

fn text(dictionary: &HashMap<String, Vec<u8>>, key: &str, maximum: usize) -> String {
    let value = dictionary.get(key).map(Vec::as_slice).unwrap_or_default();
    let value = value.split(|b| *b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(&value[..value.len().min(maximum)]).into_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Qualifier {
    pub(super) id: u64,
    pub(super) value: u64,
    pub(super) max_delta: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Membership {
    pub(super) qualifiers: Vec<Qualifier>,
    pub(super) signed_by: Address,
    pub(super) signature: Vec<u8>,
    pub(super) raw: Vec<u8>,
}

impl Membership {
    pub(super) fn parse(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < 3 || data[0] != 1 {
            return None;
        }
        let count = u16::from_be_bytes([data[1], data[2]]) as usize;
        if count == 0 || count > MAX_QUALIFIERS || data.len() < 3 + count * 24 + ADDRESS_SIZE {
            return None;
        }
        let mut qualifiers = Vec::with_capacity(count);
        let mut position = 3;
        for _ in 0..count {
            let field = |o: usize| {
                u64::from_be_bytes(data[position + o..position + o + 8].try_into().unwrap())
            };
            let qualifier = Qualifier {
                id: field(0),
                value: field(8),
                max_delta: field(16),
            };
            if qualifiers
                .last()
                .is_some_and(|q: &Qualifier| qualifier.id < q.id)
            {
                return None;
            }
            qualifiers.push(qualifier);
            position += 24;
        }
        let signed_by = Address::from_bytes(&data[position..position + ADDRESS_SIZE]);
        position += ADDRESS_SIZE;
        let mut signature = Vec::new();
        if signed_by.0 != 0 {
            signature = data.get(position..position + SIGNATURE_SIZE)?.to_vec();
            position += SIGNATURE_SIZE;
        }
        Some((
            Self {
                qualifiers,
                signed_by,
                signature,
                raw: data[..position].to_vec(),
            },
            position,
        ))
    }

    fn value(&self, id: u64) -> u64 {
        self.qualifiers
            .iter()
            .find(|q| q.id == id)
            .map_or(0, |q| q.value)
    }

    pub(super) fn timestamp(&self) -> u64 {
        self.value(0)
    }

    pub(super) fn network(&self) -> u64 {
        self.value(1)
    }

    pub(super) fn issued_to(&self) -> Address {
        Address::new(self.value(2))
    }

    fn signed_data(&self) -> Vec<u8> {
        self.qualifiers
            .iter()
            .flat_map(|q| [q.id, q.value, q.max_delta])
            .flat_map(u64::to_be_bytes)
            .collect()
    }

    pub(super) fn verify(&self, controller: &Identity) -> bool {
        self.signed_by.0 != 0
            && self.signed_by == controller.address
            && self.signed_by == controller_of(self.network())
            && controller.verify(&self.signed_data(), &self.signature)
    }

    /// Whether `other` (held by `holder`) is within every max delta of this certificate.
    pub(super) fn agrees_with(&self, other: &Membership, holder: &Identity) -> bool {
        if self.qualifiers.is_empty() || other.qualifiers.is_empty() {
            return false;
        }
        let lookup = |id: u64| {
            other
                .qualifiers
                .iter()
                .rev()
                .find(|q| q.id == id)
                .map(|q| q.value)
        };
        let mut check_hash = false;
        for qualifier in &self.qualifiers {
            let Some(value) = lookup(qualifier.id) else {
                return false;
            };
            if qualifier.value.abs_diff(value) > qualifier.max_delta {
                return false;
            }
            check_hash |= (3..=6).contains(&qualifier.id);
        }
        if check_hash {
            let hash = holder.public_key_hash();
            return (0..4).all(|i| {
                lookup(i as u64 + 3)
                    == Some(u64::from_be_bytes(
                        hash[i * 8..i * 8 + 8].try_into().unwrap(),
                    ))
            });
        }
        true
    }
}

pub(super) fn controller_of(network: u64) -> Address {
    Address::new(network >> 24)
}

pub(super) fn is_adhoc(network: u64) -> bool {
    network >> 56 == 0xff
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Route {
    pub(super) target: IpNet,
    pub(super) via: Option<IpAddr>,
    pub(super) flags: u16,
    pub(super) metric: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NetworkConfig {
    pub(super) network: u64,
    pub(super) timestamp: u64,
    pub(super) revision: u64,
    pub(super) issued_to: Address,
    pub(super) flags: u64,
    pub(super) kind: u64,
    pub(super) name: String,
    pub(super) mtu: u32,
    pub(super) multicast_limit: u32,
    pub(super) assigned: Vec<IpNet>,
    pub(super) routes: Vec<Route>,
    pub(super) dns_domain: String,
    pub(super) dns_servers: Vec<SocketAddr>,
    pub(super) membership: Option<Membership>,
    pub(super) specialists: Vec<u64>,
    pub(super) rules: Vec<Rule>,
    pub(super) capabilities: Vec<Credential>,
    pub(super) tags: Vec<Credential>,
    pub(super) ownership: Vec<Credential>,
    /// 其他成员的凭据与 `timestamp` 允许相差的毫秒数。
    pub(super) max_delta: u64,
    /// 控制器指定的远程跟踪目标和级别，没有时目标为 0。
    pub(super) remote_trace: (Address, u64),
    pub(super) raw: Vec<u8>,
}

impl NetworkConfig {
    /// 其他成员的凭据是否仍在允许的时间范围内。
    pub(super) fn fresh(&self, timestamp: u64) -> bool {
        timestamp.abs_diff(self.timestamp) <= self.max_delta
    }

    /// Semantic equality ignoring the serialized form.
    pub(super) fn same(&self, other: &Self) -> bool {
        let strip = |c: &Self| Self {
            raw: Vec::new(),
            ..c.clone()
        };
        strip(self) == strip(other)
    }

    pub(super) fn parse(data: &[u8]) -> Option<Self> {
        if data.is_empty() || data.len() > MAX_SIZE {
            return None;
        }
        let d = parse_dictionary(data)?;
        let mut config = Self {
            network: uint(&d, "nwid", 0),
            timestamp: uint(&d, "ts", 0),
            revision: uint(&d, "r", 0),
            issued_to: Address::new(uint(&d, "id", 0)),
            flags: uint(&d, "f", 0),
            kind: uint(&d, "t", 0),
            name: text(&d, "n", 127),
            mtu: (uint(&d, "mtu", DEFAULT_MTU as u64) as u32).clamp(MIN_MTU, MAX_MTU),
            multicast_limit: uint(&d, "ml", 0) as u32,
            max_delta: uint(&d, "ctmd", 0),
            remote_trace: (Address::new(uint(&d, "tt", 0)), uint(&d, "tl", 0)),
            raw: data.to_vec(),
            ..Self::default()
        };
        if config.network == 0 || config.issued_to.0 == 0 {
            return None;
        }
        if uint(&d, "v", 0) < 6 {
            return config.legacy(&d).then_some(config);
        }
        if let Some(value) = d.get("I") {
            let mut position = 0;
            while position < value.len() && config.assigned.len() < MAX_ASSIGNED {
                let (address, used) = parse_inet(&value[position..])?;
                let address = address?;
                config
                    .assigned
                    .push(IpNet::new(address.ip(), u8::try_from(address.port()).ok()?).ok()?);
                position += used;
            }
        }
        if let Some(value) = d.get("RT") {
            let mut position = 0;
            while position < value.len() && config.routes.len() < MAX_ROUTES {
                let (target, used) = parse_inet(&value[position..])?;
                position += used;
                let (via, used) = parse_inet(&value[position..])?;
                position += used;
                let tail = value.get(position..position + 4)?;
                position += 4;
                let target = match (target, via) {
                    (Some(target), _) => target,
                    (None, Some(via)) if via.is_ipv4() => "0.0.0.0:0".parse().unwrap(),
                    (None, Some(_)) => "[::]:0".parse().unwrap(),
                    (None, None) => continue,
                };
                config.routes.push(Route {
                    target: IpNet::new(target.ip(), u8::try_from(target.port()).ok()?).ok()?,
                    via: via.map(|v| v.ip()),
                    flags: u16::from_be_bytes([tail[0], tail[1]]),
                    metric: u16::from_be_bytes([tail[2], tail[3]]),
                });
            }
        }
        if let Some(value) = d.get("DNS").filter(|v| !v.is_empty()) {
            if value.len() < 128 {
                return None;
            }
            config.dns_domain = String::from_utf8_lossy(&value[..128])
                .trim_end_matches('\0')
                .to_string();
            let mut position = 128;
            for _ in 0..4 {
                let (server, used) = parse_inet(value.get(position..)?)?;
                config.dns_servers.extend(server);
                position += used;
            }
        }
        if let Some(value) = d.get("C").filter(|v| !v.is_empty()) {
            let (membership, used) = Membership::parse(value)?;
            if used != value.len() {
                return None;
            }
            config.membership = Some(membership);
        }
        if let Some(value) = d.get("S") {
            config.specialists = value
                .chunks_exact(8)
                .take(512)
                .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
                .collect();
        }
        if let Some(value) = d.get("COO") {
            let mut position = 0;
            while position < value.len() {
                let (certificate, used) = Credential::parse(Kind::Ownership, &value[position..])?;
                if config.ownership.len() < rules::MAX_OWNERSHIP {
                    config.ownership.push(certificate);
                }
                position += used;
            }
        }
        for (key, kind, list) in [
            ("TAG", Kind::Tag, &mut config.tags),
            ("CAP", Kind::Capability, &mut config.capabilities),
        ] {
            let mut value = d.get(key).map(Vec::as_slice).unwrap_or_default();
            while list.len() < rules::MAX_CREDENTIALS
                && let Some((credential, used)) = Credential::parse(kind, value)
            {
                list.push(credential);
                value = &value[used..];
            }
            list.sort_by_key(|credential| credential.id);
        }
        if let Some(value) = d.get("R") {
            config.rules = rules::parse_rules(value)?;
        }
        Some(config)
    }

    /// Dictionary formats before version 6 used text fields.
    fn legacy(&mut self, d: &HashMap<String, Vec<u8>>) -> bool {
        self.flags = 0x04;
        if d.get("eb")
            .and_then(|v| v.first())
            .is_some_and(|b| b"1tT".contains(b))
        {
            self.flags |= FLAG_ENABLE_BROADCAST;
        }
        let ether_types = text(d, "et", 1023);
        if ether_types.trim().is_empty() {
            self.rules.push(Rule::accept());
        } else {
            for value in ether_types.split(',').take(rules::MAX_RULES / 2) {
                let Ok(value) = u16::from_str_radix(value.trim(), 16) else {
                    return false;
                };
                if value != 0 {
                    self.rules.push(Rule::ether_type(value));
                }
                self.rules.push(Rule::accept());
            }
        }
        let private = d
            .get("p")
            .and_then(|v| v.first())
            .is_none_or(|b| b"1tT".contains(b));
        self.kind = if private { TYPE_PRIVATE } else { TYPE_PUBLIC };
        for key in ["v4s", "v6s"] {
            for value in text(d, key, 1023)
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                if self.assigned.len() >= MAX_ASSIGNED {
                    break;
                }
                let Ok(net) = value.parse::<IpNet>() else {
                    return false;
                };
                if net.addr().is_unspecified() || net.addr().is_multicast() {
                    return false;
                }
                if net.prefix_len() > 0
                    && net.prefix_len() < net.max_prefix_len()
                    && net == net.trunc()
                {
                    continue;
                }
                self.assigned.push(net);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_escapes_round_trip() {
        let mut data = Vec::new();
        append_entry(&mut data, "k", b"a=b\n\\\0c");
        append_uint(&mut data, "n", 0x2a);
        let parsed = parse_dictionary(&data).unwrap();
        assert_eq!(parsed["k"], b"a=b\n\\\0c");
        assert_eq!(parsed["n"], b"000000000000002a");
    }
}
