use std::fmt::Write;

use hickory_proto::{op::Edns, rr::rdata::opt::EdnsOption};
use serde_json::{Value, json};

/// 固定版对 OPT 也按普通记录头的长度截取文本。记录头与伪段落前缀长度不同，
/// 所以 payload 和 TTL 的位数会影响 data 开头剩下的字符。
pub(super) fn additional(edns: &Edns) -> Value {
    let size = edns.max_payload();
    let version = edns.version();
    let flags = edns.flags();
    let ttl = u32::from_be_bytes([edns.rcode_high(), version, 0, 0]) | u32::from(u16::from(*flags));
    let offset = format!(";.\t{ttl}\tCLASS{size}\tOPT\t").len();
    let mut text = format!("\n;; OPT PSEUDOSECTION:\n; EDNS: version {version}; flags:");
    if flags.dnssec_ok {
        text.push_str(" do");
    }
    text.push_str("; ");
    if flags.z != 0 {
        write!(text, "MBZ: 0x{:04x}, ", flags.z).unwrap();
    }
    write!(text, "udp: {size}").unwrap();
    for (_, option) in &edns.options().options {
        match option {
            EdnsOption::Subnet(net) => {
                let addr = net.addr();
                text.push_str("\n; SUBNET: ");
                if addr.is_ipv6() {
                    write!(text, "[{addr}]").unwrap();
                } else {
                    write!(text, "{addr}").unwrap();
                }
                write!(text, "/{}/{}", net.source_prefix(), net.scope_prefix()).unwrap();
            }
            EdnsOption::NSID(id) => {
                write!(text, "\n; NSID: {}  ", hex::encode(id.as_ref())).unwrap();
                for &b in id.as_ref() {
                    text.push('(');
                    if b != 0 {
                        text.push(char::from(b));
                    }
                    text.push(')');
                }
            }
            EdnsOption::Unknown(1, bytes) if bytes.len() == 18 => {
                let version = u16::from_be_bytes([bytes[0], bytes[1]]);
                let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
                let error = u16::from_be_bytes([bytes[4], bytes[5]]);
                let id = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
                let life = u32::from_be_bytes(bytes[14..].try_into().unwrap());
                write!(
                    text,
                    "\n; LONG LIVED QUERIES: {version} {opcode} {error} {id} {life}"
                )
                .unwrap();
            }
            EdnsOption::Unknown(2, bytes) if matches!(bytes.len(), 4 | 8) => {
                // 短格式只有租期，固定版仍会显示为零的密钥租期。
                let lease = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                let key_lease = bytes[4..].try_into().map(u32::from_be_bytes).unwrap_or(0);
                write!(text, "\n; UPDATE LEASE: {lease} {key_lease}").unwrap();
            }
            EdnsOption::Unknown(code @ 5..=7, bytes) => {
                let label = match code {
                    5 => "DNSSEC ALGORITHM",
                    6 => "DS HASH",
                    _ => "NSEC3 HASH",
                };
                write!(text, "\n; {label} UNDERSTOOD: ").unwrap();
                for &number in bytes {
                    let name = if *code == 5 {
                        super::dnssec::algorithm(number)
                    } else {
                        match number {
                            1 => Some("SHA1"),
                            2 => Some("SHA256"),
                            3 => Some("GOST94"),
                            4 => Some("SHA384"),
                            5 => Some("SHA512"),
                            _ => None,
                        }
                    };
                    if let Some(name) = name {
                        write!(text, " {name}").unwrap();
                    } else {
                        write!(text, " {number}").unwrap();
                    }
                }
            }
            EdnsOption::Unknown(9, bytes) if matches!(bytes.len(), 0 | 4) => {
                text.push_str("\n; EXPIRE: ");
                if let Ok(raw) = bytes.as_slice().try_into() {
                    write!(text, "{}", u32::from_be_bytes(raw)).unwrap();
                }
            }
            EdnsOption::Unknown(11, bytes) if matches!(bytes.len(), 0 | 2) => {
                text.push_str("\n; KEEPALIVE: use tcp keep-alive, timeout ");
                let timeout = bytes
                    .as_slice()
                    .try_into()
                    .map(u16::from_be_bytes)
                    .unwrap_or(0);
                if timeout == 0 {
                    text.push_str("omitted");
                } else {
                    // 固定版在 16 位整数范围内将十分之一秒换算成毫秒。
                    write!(text, "{}ms", timeout.wrapping_mul(100)).unwrap();
                }
            }
            EdnsOption::Unknown(10, bytes) => {
                write!(text, "\n; COOKIE: {}", hex::encode(bytes)).unwrap()
            }
            EdnsOption::Unknown(12, bytes) => {
                write!(text, "\n; PADDING: {}", hex::encode(bytes)).unwrap()
            }
            EdnsOption::Unknown(15, bytes) if bytes.len() >= 2 => {
                let code = u16::from_be_bytes([bytes[0], bytes[1]]);
                write!(text, "\n; EDE: {code}").unwrap();
                if let Some(reason) = EXTENDED_ERRORS.get(usize::from(code)) {
                    write!(text, " ({reason})").unwrap();
                }
                write!(text, ": ({})", String::from_utf8_lossy(&bytes[2..])).unwrap();
            }
            EdnsOption::Unknown(code, bytes) => {
                write!(text, "\n; LOCAL OPT: {code}:0x{}", hex::encode(bytes)).unwrap()
            }
            _ => {}
        }
    }
    json!({"name": ".", "type": 41, "TTL": ttl, "data": &text[offset..]})
}

const EXTENDED_ERRORS: &[&str] = &[
    "Other",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDOMAIN Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
    "Signature Expired Before Valid",
    "Too Early",
    "Unsupported NSEC3 Iterations Value",
    "Unable To Conform To Policy",
    "Synthesized",
    "Invalid Query Type",
];
