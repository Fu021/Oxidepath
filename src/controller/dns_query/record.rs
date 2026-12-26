use std::{fmt::Write, net::Ipv4Addr};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    rr::{
        Name, RData,
        rdata::{
            SVCB,
            svcb::{SvcParamKey, SvcParamValue},
        },
    },
    serialize::binary::{BinDecodable, BinDecoder},
};

use super::name::display;

pub(super) fn data(record: &RData) -> String {
    match record {
        RData::CAA(caa) => {
            let mut out = format!("{} {}", caa.flags(), caa.tag);
            append_escaped(&mut out, &caa.value);
            out
        }
        RData::NAPTR(naptr) => {
            let mut out = format!("{} {}", naptr.order, naptr.preference);
            for part in [&naptr.flags, &naptr.services, &naptr.regexp] {
                append_text(&mut out, part);
            }
            write!(out, " {}", display(&naptr.replacement)).unwrap();
            out
        }
        RData::CERT(cert) => {
            let kind = u16::from(cert.cert_type);
            let algorithm = u8::from(cert.algorithm);
            let mut out = match kind {
                1 => "PKIX",
                2 => "SPKI",
                3 => "PGP",
                4 => "IPIX",
                5 => "ISPKI",
                6 => "IPGP",
                7 => "ACPKIX",
                8 => "IACPKIX",
                253 => "URI",
                254 => "OID",
                _ => "",
            }
            .to_owned();
            if out.is_empty() {
                write!(out, "{kind}").unwrap();
            }
            write!(out, " {} ", cert.key_tag).unwrap();
            if let Some(name) = super::dnssec::algorithm(algorithm) {
                out.push_str(name);
            } else {
                write!(out, "{algorithm}").unwrap();
            }
            write!(out, " {}", cert.cert_base64()).unwrap();
            out
        }
        RData::TXT(txt) => {
            let mut out = String::new();
            for part in &txt.txt_data {
                append_text(&mut out, part);
            }
            out
        }
        RData::HINFO(info) => {
            let mut out = String::new();
            append_text(&mut out, &info.cpu);
            append_text(&mut out, &info.os);
            out
        }
        // 固定版给 NULL 文本加了注释前缀，去掉普通头长度后保留一个制表符。
        RData::NULL(raw) => format!("\t{}", String::from_utf8_lossy(&raw.anything)),
        RData::SSHFP(fp) => fp.to_string().to_ascii_uppercase(),
        RData::HTTPS(https) => service(&https.0),
        RData::SVCB(svc) => service(svc),
        RData::CNAME(cname) => display(&cname.0),
        RData::NS(ns) => display(&ns.0),
        RData::PTR(ptr) => display(&ptr.0),
        RData::MX(mx) => format!("{} {}", mx.preference, display(&mx.exchange)),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            display(&srv.target)
        ),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            display(&soa.mname),
            display(&soa.rname),
            soa.serial,
            soa.refresh as u32,
            soa.retry as u32,
            soa.expire as u32,
            soa.minimum
        ),
        RData::Unknown { code, rdata } => {
            opaque((*code).into(), &rdata.anything).unwrap_or_else(|| record.to_string())
        }
        _ => record.to_string(),
    }
}

/// hickory 将未解码的资源记录保留为原始字节。长度异常时沿用其默认表示。
fn opaque(code: u16, bytes: &[u8]) -> Option<String> {
    match (code, bytes) {
        (29 | 42 | 45 | 55 | 260, _) => super::address::text(code, bytes),
        (128, []) => Some(String::new()),
        (19 | 27, _) => {
            let mut input = BinDecoder::new(bytes);
            let mut out = String::new();
            let count = if code == 19 { 1 } else { 3 };
            for i in 0..count {
                let field = input.read_character_data().ok()?.unverified();
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(&String::from_utf8_lossy(field));
            }
            input.is_empty().then_some(out)
        }
        (20 | 56 | 99 | 100 | 258, mut rest) => {
            let mut out = String::new();
            while let Some((&size, body)) = rest.split_first() {
                let (part, tail) = body.split_at_checked(size.into())?;
                append_text(&mut out, part);
                rest = tail;
            }
            Some(out)
        }
        (256, [a, b, c, d, target @ ..]) => {
            let mut out = format!(
                "{} {}",
                u16::from_be_bytes([*a, *b]),
                u16::from_be_bytes([*c, *d])
            );
            append_escaped(&mut out, target);
            Some(out)
        }
        (46 | 47 | 50 | 51 | 63, _) => super::dnssec::text(code, bytes),
        (31 | 32, _) => Some(hex::encode_upper(bytes)),
        (101 | 102, _) => Some(u32::from_be_bytes(bytes.try_into().ok()?).to_string()),
        (104 | 106, [a, b, node @ ..]) if node.len() == 8 => {
            let mut out = u16::from_be_bytes([*a, *b]).to_string();
            for (i, group) in node.chunks_exact(2).enumerate() {
                out.push(if i == 0 { ' ' } else { ':' });
                write!(out, "{:04x}", u16::from_be_bytes([group[0], group[1]])).unwrap();
            }
            if code == 106 {
                out.make_ascii_uppercase();
            }
            Some(out)
        }
        (105, [a, b, addr @ ..]) => {
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(addr).ok()?);
            Some(format!("{} {ip}", u16::from_be_bytes([*a, *b])))
        }
        (43 | 59 | 32768 | 32769, [a, b, algorithm, digest, data @ ..]) => Some(format!(
            "{} {algorithm} {digest} {}",
            u16::from_be_bytes([*a, *b]),
            hex::encode_upper(data)
        )),
        (25 | 48 | 57 | 60, [a, b, protocol, algorithm, data @ ..]) => Some(format!(
            "{} {protocol} {algorithm} {}",
            u16::from_be_bytes([*a, *b]),
            STANDARD.encode(data)
        )),
        (108, [..]) if bytes.len() == 6 => Some(eui(bytes)),
        (109, [..]) if bytes.len() == 8 => Some(eui(bytes)),
        // 固定版按已知类型名的头长截取 RFC 3597 文本。CLASS1 比 IN 多四个字符。
        _ if matches!(code, 34 | 103) || crate::dns::qtype::lookup(code).is_none() => {
            let kind = format!("TYPE{code}");
            let start = crate::dns::qtype::lookup(code).unwrap_or(&kind).len() - 3;
            Some(format!(
                "{}\t\\# {} {}",
                &kind[start..],
                bytes.len(),
                hex::encode(bytes)
            ))
        }
        _ => names(code, bytes),
    }
}

/// 邮件、路由和指针记录由可选的优先级和一到两个域名组成。
fn names(code: u16, bytes: &[u8]) -> Option<String> {
    let (preference, count) = crate::dns::legacy::layout(code)?;
    let mut input = BinDecoder::new(bytes);
    let mut out = String::new();
    if preference {
        let preference = input.read_u16().ok()?.unverified();
        write!(out, "{preference} ").unwrap();
    }
    out.push_str(&display(&Name::read(&mut input).ok()?));
    if count == 2 {
        out.push(' ');
        out.push_str(&display(&Name::read(&mut input).ok()?));
    }
    input.is_empty().then_some(out)
}

fn eui(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        if !out.is_empty() {
            out.push('-');
        }
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// 固定版在写出 URI 和 CAA 时先读取 DNS 转义；TXT 和 NAPTR 直接按原始字节显示。
fn append_escaped(out: &mut String, mut bytes: &[u8]) {
    out.push_str(" \"");
    while let Some(index) = bytes.iter().position(|&b| b == b'\\') {
        escape(out, &bytes[..index], Text::Quoted);
        bytes = &bytes[index + 1..];
        if let Some(byte) = super::name::escaped_byte(&mut bytes) {
            escape(out, &[byte], Text::Quoted);
        }
    }
    escape(out, bytes, Text::Quoted);
    out.push('"');
}

fn append_text(out: &mut String, bytes: &[u8]) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push('"');
    escape(out, bytes, Text::Quoted);
    out.push('"');
}

#[derive(Clone, Copy)]
enum Text {
    Quoted,
    Parameter,
    Alpn,
}

fn escape(out: &mut String, bytes: &[u8], style: Text) {
    for &byte in bytes {
        match byte {
            // ALPN 同时转义列表分隔符和 DNS 文本中的反斜杠。
            b',' | b'\\' if matches!(style, Text::Alpn) => write!(out, "\\\\\\{byte:03}").unwrap(),
            b' ' | b';' if !matches!(style, Text::Quoted) => {
                out.push('\\');
                out.push(char::from(byte));
            }
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            32..=126 => out.push(char::from(byte)),
            _ => write!(out, "\\{byte:03}").unwrap(),
        }
    }
}

fn key_name(key: SvcParamKey) -> String {
    match key {
        SvcParamKey::Unknown(7) => "dohpath".into(),
        SvcParamKey::Unknown(8) => "ohttp".into(),
        SvcParamKey::Unknown(code) => format!("key{code}"),
        _ => key.to_string(),
    }
}

fn service(svc: &SVCB) -> String {
    let mut out = format!("{} {}", svc.svc_priority, display(&svc.target_name));
    for (key, value) in &svc.svc_params {
        write!(out, " {}=\"", key_name(*key)).unwrap();
        match value {
            SvcParamValue::Mandatory(keys) => {
                for (i, &key) in keys.0.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&key_name(key));
                }
            }
            SvcParamValue::Alpn(protocols) => {
                for (i, protocol) in protocols.0.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape(&mut out, protocol.as_bytes(), Text::Alpn);
                }
            }
            SvcParamValue::NoDefaultAlpn => {}
            SvcParamValue::Port(port) => write!(out, "{port}").unwrap(),
            SvcParamValue::EchConfigList(ech) => STANDARD.encode_string(&ech.0, &mut out),
            SvcParamValue::Ipv4Hint(_) | SvcParamValue::Ipv6Hint(_) => {
                out.push_str(value.to_string().trim_end_matches(','))
            }
            SvcParamValue::Unknown(raw) => escape(&mut out, &raw.0, Text::Parameter),
        }
        out.push('"');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_opaque_records_use_the_default_representation() {
        for (code, bytes) in [
            (99, &[1, b'a', 2, b'b'][..]),
            (258, &[1][..]),
            (14, &[0][..]),
            (18, &[1][..]),
            (27, &[0, 0][..]),
            (39, &[3, b'x'][..]),
            (43, &[0, 1, 2][..]),
            (46, &[0; 17][..]),
            (47, &[0, 1, 33][..]),
            (50, &[1, 0, 0, 0, 0, 8][..]),
            (256, &[1, 2][..]),
            (109, &[0; 7][..]),
        ] {
            assert_eq!(opaque(code, bytes), None);
        }
    }
}
