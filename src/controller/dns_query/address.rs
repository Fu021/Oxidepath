//! 控制器中地点、地址前缀列表与网关记录的文本表示。
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    rr::Name,
    serialize::binary::{BinDecodable, BinDecoder},
};

use super::name::display;

pub(super) fn text(kind: u16, data: &[u8]) -> Option<String> {
    match kind {
        29 => location(data),
        42 => prefixes(data),
        45 => {
            let [priority, ty, algorithm, rest @ ..] = data else {
                return None;
            };
            let (host, key) = gateway(*ty, rest)?;
            Some(format!(
                "{priority} {ty} {algorithm} {host} {}",
                STANDARD.encode(key)
            ))
        }
        55 => {
            let [hit_len, algorithm, a, b, rest @ ..] = data else {
                return None;
            };
            let (hit, rest) = rest.split_at_checked(usize::from(*hit_len))?;
            let (key, names) = rest.split_at_checked(usize::from(u16::from_be_bytes([*a, *b])))?;
            let mut out = format!("{algorithm} {} {}", hex::encode(hit), STANDARD.encode(key));
            let mut decoder = BinDecoder::new(names);
            while !decoder.is_empty() {
                let name = Name::read(&mut decoder).ok()?;
                write!(out, " {}", display(&name)).unwrap();
            }
            Some(out)
        }
        260 => {
            let [priority, flags, data @ ..] = data else {
                return None;
            };
            let discovery = flags >> 7;
            let ty = flags & 0x7f;
            let (host, rest) = gateway(ty, data)?;
            rest.is_empty()
                .then(|| format!("{priority} {discovery} {ty} {host}"))
        }
        _ => None,
    }
}

fn gateway(ty: u8, data: &[u8]) -> Option<(String, &[u8])> {
    match ty {
        0 => Some((".".into(), data)),
        1 => {
            let (raw, rest) = data.split_first_chunk::<4>()?;
            Some((Ipv4Addr::from(*raw).to_string(), rest))
        }
        2 => {
            let (raw, rest) = data.split_first_chunk::<16>()?;
            Some((Ipv6Addr::from(*raw).to_string(), rest))
        }
        3 => {
            let mut input = BinDecoder::new(data);
            let name = Name::read(&mut input).ok()?;
            Some((display(&name), &data[input.index()..]))
        }
        _ => None,
    }
}

fn prefixes(mut data: &[u8]) -> Option<String> {
    let mut out = String::new();
    while !data.is_empty() {
        let [hi, lo, bits, flags, rest @ ..] = data else {
            return None;
        };
        let family = u16::from_be_bytes([*hi, *lo]);
        let width = match family {
            1 => 4,
            2 => 16,
            _ => return None,
        };
        let (prefix, rest) = rest.split_at_checked(usize::from(flags & 0x7f))?;
        if usize::from(*bits) > 8 * width || prefix.len() > width {
            return None;
        }
        let mut addr = [0; 16];
        addr[..prefix.len()].copy_from_slice(prefix);
        let ip = if family == 1 {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&addr[..4]).ok()?))
        } else {
            IpAddr::V6(Ipv6Addr::from(addr))
        };
        if !out.is_empty() {
            out.push(' ');
        }
        if flags & 0x80 != 0 {
            out.push('!');
        }
        write!(out, "{family}:{ip}/{bits}").unwrap();
        data = rest;
    }
    Some(out)
}

fn location(data: &[u8]) -> Option<String> {
    let [0, size, horizontal, vertical, fields @ ..] = data else {
        return None;
    };
    let ([lat, lon, alt], []) = fields.as_chunks::<4>() else {
        return None;
    };
    let mut out = String::new();
    for (angle, positive, negative) in [(lat, 'N', 'S'), (lon, 'E', 'W')] {
        // 经纬度以 2^31 为零点，单位为千分之一角秒。
        let angle = u32::from_be_bytes(*angle);
        let dir = if angle > 1 << 31 { positive } else { negative };
        let ms = angle.abs_diff(1 << 31);
        write!(
            out,
            "{:02} {:02} {}.{:03} {dir} ",
            ms / 3_600_000,
            ms / 60_000 % 60,
            ms / 1000 % 60,
            ms % 1000
        )
        .unwrap();
    }
    let cm = i64::from(u32::from_be_bytes(*alt)) - 10_000_000;
    if cm % 100 == 0 {
        write!(out, "{}m", cm / 100).unwrap();
    } else {
        write!(out, "{:.2}m", cm as f64 / 100.0).unwrap();
    }
    for &byte in [size, horizontal, vertical] {
        let (value, exponent) = (u64::from(byte >> 4), u32::from(byte & 0xf));
        if exponent >= 2 {
            write!(out, " {}m", value * 10_u64.pow(exponent - 2)).unwrap();
        } else {
            write!(out, " 0.{:02}m", value * 10_u64.pow(exponent)).unwrap();
        }
    }
    Some(out)
}
