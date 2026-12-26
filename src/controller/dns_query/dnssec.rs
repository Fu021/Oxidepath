//! 仅将上游已返回的资源记录转换成 DNS 文本，不验证签名。

use std::fmt::Write;

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    rr::Name,
    serialize::binary::{BinDecodable, BinDecoder},
};

use super::name::display;
use crate::dns::qtype;

/// CERT 记录与 EDNS DAU 选项使用同一组算法名称，未知编号原样显示。
pub(super) fn algorithm(code: u8) -> Option<&'static str> {
    Some(match code {
        1 => "RSAMD5",
        2 => "DH",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        252 => "INDIRECT",
        253 => "PRIVATEDNS",
        254 => "PRIVATEOID",
        _ => return None,
    })
}

pub(super) fn text(code: u16, bytes: &[u8]) -> Option<String> {
    let mut input = BinDecoder::new(bytes);
    match code {
        46 => {
            let covered = qtype::name(input.read_u16().ok()?.unverified());
            let algorithm = input.read_u8().ok()?.unverified();
            let labels = input.read_u8().ok()?.unverified();
            let ttl = input.read_u32().ok()?.unverified();
            let expires = timestamp(input.read_u32().ok()?.unverified());
            let issued = timestamp(input.read_u32().ok()?.unverified());
            let tag = input.read_u16().ok()?.unverified();
            let signer = display(&Name::read(&mut input).ok()?);
            let signature = STANDARD.encode(&bytes[input.index()..]);
            Some(format!(
                "{covered} {algorithm} {labels} {ttl} {expires} {issued} {tag} {signer} {signature}"
            ))
        }
        47 => {
            let mut out = display(&Name::read(&mut input).ok()?);
            bitmap(&mut out, &bytes[input.index()..])?;
            Some(out)
        }
        50 | 51 => {
            let algorithm = input.read_u8().ok()?.unverified();
            let flags = input.read_u8().ok()?.unverified();
            let iterations = input.read_u16().ok()?.unverified();
            let salt = input.read_character_data().ok()?.unverified();
            let salt = if salt.is_empty() {
                "-".to_owned()
            } else {
                hex::encode_upper(salt)
            };
            let mut out = format!("{algorithm} {flags} {iterations} {salt}");
            if code == 50 {
                let next = input.read_character_data().ok()?.unverified();
                out.push(' ');
                base32hex(&mut out, next);
                bitmap(&mut out, &bytes[input.index()..])?;
            } else if !input.is_empty() {
                return None;
            }
            Some(out)
        }
        63 => {
            let serial = input.read_u32().ok()?.unverified();
            let scheme = input.read_u8().ok()?.unverified();
            let algorithm = input.read_u8().ok()?.unverified();
            let digest = hex::encode(&bytes[input.index()..]);
            Some(format!("{serial} {scheme} {algorithm} {digest}"))
        }
        _ => None,
    }
}

fn timestamp(seconds: u32) -> String {
    chrono::DateTime::from_timestamp(seconds.into(), 0)
        .expect("u32 seconds fit in UTC")
        .format("%Y%m%d%H%M%S")
        .to_string()
}

/// NSEC 与 NSEC3 的每个窗口最多包含 256 种类型，高位在前。
fn bitmap(out: &mut String, mut input: &[u8]) -> Option<()> {
    while !input.is_empty() {
        let [window, len @ 1..=32, rest @ ..] = input else {
            return None;
        };
        let (map, tail) = rest.split_at_checked(usize::from(*len))?;
        for (index, &byte) in map.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    let code = u16::from_be_bytes([*window, index as u8 * 8 + bit]);
                    write!(out, " {}", qtype::name(code)).unwrap();
                }
            }
        }
        input = tail;
    }
    Some(())
}

fn base32hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut bits = 0u16;
    let mut width = 0;
    for &byte in bytes {
        bits = (bits << 8) | u16::from(byte);
        width += 8;
        while width >= 5 {
            width -= 5;
            out.push(char::from(DIGITS[usize::from((bits >> width) & 31)]));
        }
    }
    if width > 0 {
        out.push(char::from(DIGITS[usize::from((bits << (5 - width)) & 31)]));
    }
}
