//! Planet and moon root definitions.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::identity::{Address, Identity, PUBLIC_KEY_SIZE, SIGNATURE_SIZE};

pub(super) const PLANET: u8 = 1;
pub(super) const MOON: u8 = 127;
pub(super) const INVALID: &str = "invalid ZeroTier world";
const MAX_ROOTS: usize = 4;
const MAX_ENDPOINTS: usize = 32;

#[derive(Clone)]
pub(super) struct Root {
    pub(super) identity: Identity,
    pub(super) endpoints: Vec<SocketAddr>,
}

#[derive(Clone)]
pub(super) struct World {
    pub(super) kind: u8,
    pub(super) id: u64,
    pub(super) timestamp: u64,
    pub(super) signer: [u8; PUBLIC_KEY_SIZE],
    pub(super) signature: [u8; SIGNATURE_SIZE],
    pub(super) roots: Vec<Root>,
}

/// The official Earth planet used when no planet file is configured.
pub(super) fn default_planet() -> World {
    parse_planet(EARTH).expect("embedded planet")
}

pub(super) fn parse_planet(data: &[u8]) -> Result<World, &'static str> {
    match parse(data) {
        Ok((world, used)) if used == data.len() && world.kind == PLANET && world.roots_valid() => {
            Ok(world)
        }
        _ => Err(INVALID),
    }
}

/// A world from `data`, which may continue past it; returns bytes consumed.
pub(super) fn parse(data: &[u8]) -> Result<(World, usize), &'static str> {
    const FIXED: usize = 1 + 8 + 8 + PUBLIC_KEY_SIZE + SIGNATURE_SIZE + 1;
    if data.len() < FIXED || ![0, PLANET, MOON].contains(&data[0]) {
        return Err(INVALID);
    }
    let mut world = World {
        kind: data[0],
        id: u64::from_be_bytes(data[1..9].try_into().unwrap()),
        timestamp: u64::from_be_bytes(data[9..17].try_into().unwrap()),
        signer: data[17..81].try_into().unwrap(),
        signature: data[81..177].try_into().unwrap(),
        roots: Vec::new(),
    };
    let count = data[177] as usize;
    if count > MAX_ROOTS {
        return Err(INVALID);
    }
    let mut position = FIXED;
    for _ in 0..count {
        let (identity, used) = Identity::parse_binary(&data[position..]).map_err(|_| INVALID)?;
        position += used;
        let endpoints = *data.get(position).ok_or(INVALID)? as usize;
        position += 1;
        if endpoints > MAX_ENDPOINTS {
            return Err(INVALID);
        }
        let mut root = Root {
            identity,
            endpoints: Vec::with_capacity(endpoints),
        };
        for _ in 0..endpoints {
            let (endpoint, used) = parse_inet(&data[position..]).ok_or(INVALID)?;
            position += used;
            root.endpoints.push(endpoint.ok_or(INVALID)?);
        }
        world.roots.push(root);
    }
    if world.kind == MOON {
        let length = data.get(position..position + 2).ok_or(INVALID)?;
        position += 2 + u16::from_be_bytes([length[0], length[1]]) as usize;
        if position > data.len() {
            return Err(INVALID);
        }
    }
    Ok((world, position))
}

impl World {
    pub(super) fn roots_valid(&self) -> bool {
        if self.id == 0 || self.roots.is_empty() || self.roots.len() > MAX_ROOTS {
            return false;
        }
        let mut seen = Vec::new();
        self.roots.iter().all(|root| {
            let address = root.identity.address;
            let fresh = !seen.contains(&address);
            seen.push(address);
            fresh
                && root.identity.validate().is_ok()
                && root.endpoints.iter().all(|e| e.port() != 0)
        })
    }

    pub(super) fn serialize(&self, for_signing: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if for_signing {
            out.extend_from_slice(&0x7f7f_7f7f_7f7f_7f7fu64.to_be_bytes());
        }
        out.push(self.kind);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.signer);
        if !for_signing {
            out.extend_from_slice(&self.signature);
        }
        out.push(self.roots.len() as u8);
        for root in &self.roots {
            root.identity.append_binary(&mut out);
            out.push(root.endpoints.len() as u8);
            for endpoint in &root.endpoints {
                append_inet(&mut out, Some(*endpoint));
            }
        }
        if self.kind == MOON {
            out.extend_from_slice(&[0, 0]);
        }
        if for_signing {
            out.extend_from_slice(&0xf7f7_f7f7_f7f7_f7f7u64.to_be_bytes());
        }
        out
    }

    /// A newer, correctly signed revision of the same world.
    pub(super) fn replaced_by(&self, update: &World) -> bool {
        self.kind != 0
            && self.id != 0
            && self.id == update.id
            && self.kind == update.kind
            && update.timestamp > self.timestamp
            && super::identity::verify_with(
                &self.signer,
                &update.serialize(true),
                &update.signature,
            )
    }
}

/// 是否采用收到的定义。已有同一世界时须由原签名者签发且更新。
/// 首次取得 moon 时没有可比对的签名者，要求配置的种子节点就是它的根。
pub(super) fn acceptable(current: Option<&World>, seed: Option<Address>, update: &World) -> bool {
    let wanted = match current {
        Some(current) => current.replaced_by(update),
        None => update
            .roots
            .iter()
            .any(|root| Some(root.identity.address) == seed),
    };
    wanted && update.roots_valid()
}

/// `orbit` entries: a 16-digit world ID and the 10-digit seed node.
pub(super) fn parse_orbit(world: &str, seed: &str) -> Result<(u64, Address), &'static str> {
    if world.len() != 16 {
        return Err("ZeroTier orbit world must be a 16-digit hexadecimal ID");
    }
    let id = u64::from_str_radix(world, 16)
        .ok()
        .filter(|id| *id != 0 && !world.starts_with('+'))
        .ok_or("invalid ZeroTier orbit world ID")?;
    let seed = Address::parse(seed).ok_or("ZeroTier orbit seed must be a 10-digit node ID")?;
    Ok((id, seed))
}

/// ZeroTier's InetAddress encoding: `0` (none), `4` + 4 bytes + port, `6` + 16 bytes + port.
pub(super) fn parse_inet(data: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    match *data.first()? {
        0 => Some((None, 1)),
        4 if data.len() >= 7 => {
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Some((Some(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        6 if data.len() >= 19 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[1..17]).unwrap());
            let port = u16::from_be_bytes([data[17], data[18]]);
            Some((Some(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        _ => None,
    }
}

pub(super) fn append_inet(out: &mut Vec<u8>, address: Option<SocketAddr>) {
    match address {
        None => out.push(0),
        Some(SocketAddr::V4(v4)) => {
            out.push(4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            out.push(6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

/// Serialized Earth planet from ZeroTier One 1.16.2 (`ZT_DEFAULT_WORLD`).
const EARTH: &[u8] = include_bytes!("earth.planet");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moons_are_learned_only_from_their_own_root() {
        let mut moon = default_planet();
        moon.kind = MOON;
        moon.id = 0x1234;
        let root = moon.roots[0].identity.address;
        assert!(acceptable(None, Some(root), &moon));
        assert!(!acceptable(None, None, &moon));
        assert!(!acceptable(None, Some(Address::new(0x11_2233_4455)), &moon));
        // 写入缓存的内容能原样读回。
        let data = moon.serialize(false);
        let (stored, used) = parse(&data).unwrap();
        assert_eq!((used, stored.id), (data.len(), moon.id));
        // 已知的 moon 只接受原签名者签发的新版本。
        let mut forged = stored;
        forged.timestamp += 1;
        assert!(!acceptable(Some(&moon), Some(root), &forged));
    }
}
