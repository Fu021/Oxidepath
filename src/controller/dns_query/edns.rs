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
            EdnsOption::Subnet(net) => write!(
                text,
                "\n; SUBNET: {}/{}/{}",
                net.addr(),
                net.source_prefix(),
                net.scope_prefix()
            )
            .unwrap(),
            EdnsOption::NSID(id) => {
                write!(text, "\n; NSID: {}  ", hex::encode(id.as_ref())).unwrap();
                for &b in id.as_ref() {
                    write!(text, "({})", char::from(b)).unwrap();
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
