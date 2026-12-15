//! mihomo's `convert-ruleset` subcommand: text and YAML rule sets to MRS, and
//! MRS back to text.

use std::{
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use serde::Deserialize;

use super::{Behavior, Format, Rules, mrs};

const USAGE: &str = "Usage: convert-ruleset <behavior> <format> <source file> <target file>";

/// Runs the subcommand with the arguments after its name. Errors carry the
/// message mihomo panics with.
pub(crate) fn main(args: &[String]) -> Result<(), String> {
    let [behavior, format, source, target, ..] = args else {
        return Err(USAGE.into());
    };
    let behavior = match behavior.as_str() {
        "domain" => Behavior::Domain,
        "ipcidr" => Behavior::Ipcidr,
        "classical" => Behavior::Classical,
        other => return Err(format!("unsupported behavior type: {other}")),
    };
    let format = match format.as_str() {
        "" | "yaml" => Format::Yaml,
        "text" => Format::Text,
        "mrs" => Format::Mrs,
        other => return Err(format!("unsupported format type: {other}")),
    };
    let mut contents = Vec::new();
    fs::File::open(source)
        .map_err(|error| path_error("open", source, &error))?
        .read_to_end(&mut contents)
        .map_err(|error| path_error("read", source, &error))?;
    // mihomo truncates the target before converting, so failures leave it empty.
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    let mut file = options
        .open(target)
        .map_err(|error| path_error("open", target, &error))?;
    let output = convert(&contents, behavior, format)?;
    file.write_all(&output)
        .map_err(|error| path_error("write", target, &error))
}

fn convert(contents: &[u8], behavior: Behavior, format: Format) -> Result<Vec<u8>, String> {
    let entries = match format {
        Format::Mrs => return dump(contents, behavior),
        Format::Text => text_entries(contents),
        Format::Yaml => yaml_entries(contents)?,
    };
    match behavior {
        // mihomo has no MRS form for classical rules. With any entry it
        // dereferences a nil parser instead of reporting this.
        Behavior::Classical if entries.is_empty() => Err("empty rule".into()),
        Behavior::Classical => Err("invalid format".into()),
        Behavior::Domain => {
            let mut keys = Vec::new();
            let mut count = 0;
            for entry in &entries {
                let reason = if entry.contains('/') {
                    Err("slash is not allowed".to_owned())
                } else {
                    split_domain(entry)
                };
                match reason {
                    Ok(parts) => {
                        count += 1;
                        domain_keys(parts, &mut keys);
                    }
                    Err(reason) => warn(&format!(
                        "skip invalid domain from rule provider: invalid domain {}: {reason}",
                        go_quote(entry)
                    )),
                }
            }
            if count == 0 {
                return Err("empty rule".into());
            }
            Ok(mrs::encode(0, count, &mrs::encode_domains(keys)))
        }
        Behavior::Ipcidr => {
            let mut ranges = Vec::new();
            for entry in &entries {
                match parse_prefix(entry) {
                    Some(range) => ranges.push(range),
                    None => warn(&format!("invalid Ipcidr:[{entry}]")),
                }
            }
            if ranges.is_empty() {
                return Err("empty rule".into());
            }
            let count = ranges.len();
            Ok(mrs::encode(1, count, &mrs::encode_ranges(merge(ranges))))
        }
    }
}

fn dump(contents: &[u8], behavior: Behavior) -> Result<Vec<u8>, String> {
    if matches!(behavior, Behavior::Classical) {
        return Err("invalid format".into());
    }
    let (rules, count) =
        mrs::decode(contents, behavior.mrs_byte()).map_err(|error| error.to_string())?;
    if count == 0 {
        return Err("empty rule".into());
    }
    let lines = match &rules {
        Rules::MrsDomain(domains) => compact_domains(domains.keys()),
        Rules::Ipcidr(ranges) => ranges
            .ranges()
            .iter()
            .flat_map(|range| prefixes(*range.start(), *range.end()))
            .collect(),
        Rules::Domain(_) | Rules::Classical(_) => unreachable!("decoded MRS rules"),
    };
    Ok(lines
        .into_iter()
        .flat_map(|line| [line, "\n".to_owned()])
        .collect::<String>()
        .into_bytes())
}

/// Text rule lines as mihomo's provider parser keeps them.
pub(super) fn text_entries(contents: &[u8]) -> Vec<String> {
    contents
        .split(|byte| *byte == b'\n')
        .map(String::from_utf8_lossy)
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .collect()
}

/// mihomo decodes YAML rule files one line at a time: it looks for a header
/// that starts a `payload` or `rules` list, then parses each later line
/// together with that header and skips lines that do not parse.
pub(super) fn yaml_entries(contents: &[u8]) -> Result<Vec<String>, String> {
    #[derive(Default, Deserialize)]
    struct Payload {
        payload: Option<Vec<String>>,
        rules: Option<Vec<String>>,
    }
    fn parse(buffer: &str) -> Option<Payload> {
        serde_saphyr::from_str::<Option<Payload>>(buffer)
            .ok()
            .map(Option::unwrap_or_default)
    }

    let mut entries = Vec::new();
    let mut header = String::new();
    for line in contents.split_inclusive(|byte| *byte == b'\n') {
        if !line.ends_with(b"\n") && header.is_empty() {
            return Err("file must have a `payload` field".into());
        }
        let line = String::from_utf8_lossy(line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if header.is_empty() {
            let probe = format!("{line}  - ''");
            let found = parse(&probe).is_some_and(|schema| {
                schema.rules.is_some_and(|rules| !rules.is_empty())
                    || schema.payload.is_some_and(|payload| !payload.is_empty())
            });
            if found {
                header = line.into_owned();
            }
            continue;
        }
        let Some(schema) = parse(&format!("{header}{line}")) else {
            continue;
        };
        let mut entry = schema.rules.and_then(|rules| rules.into_iter().next());
        if let Some(payload) = schema
            .payload
            .and_then(|payload| payload.into_iter().next())
        {
            entry = Some(payload);
        }
        if let Some(entry) = entry.filter(|entry| !entry.is_empty()) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Validates and lowercases a domain pattern like mihomo's
/// `trie.ValidAndSplitDomain`. Errors are the reason text.
fn split_domain(domain: &str) -> Result<Vec<String>, String> {
    if domain.is_empty() {
        return Err("domain is empty".into());
    }
    if domain.ends_with('.') {
        return Err("trailing dot is not allowed".into());
    }
    if domain.chars().next().is_some_and(char::is_whitespace) {
        return Err("leading whitespace is not allowed".into());
    }
    if domain.chars().next_back().is_some_and(char::is_whitespace) {
        return Err("trailing whitespace is not allowed".into());
    }
    let lower: String = domain
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect();
    let parts: Vec<String> = lower.split('.').map(str::to_owned).collect();
    if parts.len() == 1 && parts[0].is_empty() {
        return Err("domain is empty".into());
    }
    if let Some(index) = parts.iter().skip(1).position(String::is_empty) {
        return Err(format!("label {} is empty", index + 2));
    }
    for (index, part) in parts.iter().enumerate() {
        if part.contains('+') {
            if part != "+" {
                return Err(format!(
                    "\"+\" wildcard must occupy the entire label {}",
                    index + 1
                ));
            }
            if index != 0 {
                return Err("\"+\" wildcard is only allowed in the first label".into());
            }
            if parts.len() == 1 {
                return Err("\"+\" wildcard must be followed by another label".into());
            }
        }
        if part.contains('*') && part != "*" {
            return Err(format!(
                "\"*\" wildcard must occupy the entire label {}",
                index + 1
            ));
        }
    }
    Ok(parts)
}

/// Adds the reversed trie keys mihomo's `DomainSetBuilder` stores for a
/// pattern: `+.a` covers `a` and its subdomains, `.a` only the subdomains.
fn domain_keys(mut parts: Vec<String>, keys: &mut Vec<Vec<u8>>) {
    let key = |parts: &[String]| {
        parts
            .join(".")
            .chars()
            .rev()
            .collect::<String>()
            .into_bytes()
    };
    if parts[0] == "+" {
        keys.push(key(&parts[1..]));
    } else if parts[0].is_empty() {
        parts[0] = "+".into();
    }
    keys.push(key(&parts));
}

/// mihomo's MRS text export: `a` and `.a` combine into `+.a`, sorted.
fn compact_domains(keys: Vec<Vec<u8>>) -> Vec<String> {
    let mut domains: Vec<String> = keys
        .iter()
        .map(|key| {
            let key = String::from_utf8_lossy(key);
            let key = key.strip_suffix('+').unwrap_or(&key);
            key.chars().rev().collect()
        })
        .collect();
    let bare = |domain: &str| domain.strip_prefix('.').unwrap_or(domain).to_owned();
    domains.sort_by_key(|domain| bare(domain));
    let mut index = 0;
    while index + 1 < domains.len() {
        let domain = bare(&domains[index]);
        if domain == bare(&domains[index + 1]) {
            domains[index] = format!("+.{domain}");
            domains[index + 1].clear();
            index += 1;
        }
        index += 1;
    }
    domains.retain(|domain| !domain.is_empty());
    domains.sort();
    domains
}

/// An address range from `netip.ParsePrefix` syntax. IPv4-mapped IPv6
/// prefixes stay IPv6.
fn parse_prefix(text: &str) -> Option<(bool, u128, u128)> {
    let (address, bits) = text.rsplit_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    if bits.is_empty()
        || !bits.bytes().all(|byte| byte.is_ascii_digit())
        || (bits.len() > 1 && bits.starts_with('0'))
    {
        return None;
    }
    let bits: u32 = bits.parse().ok()?;
    let (ipv6, value, width) = match address {
        IpAddr::V4(address) => (false, u128::from(u32::from(address)), 32),
        IpAddr::V6(address) => (true, u128::from(address), 128),
    };
    if bits > width {
        return None;
    }
    let host = if bits == width {
        0
    } else {
        (1u128 << (width - bits)) - 1
    };
    Some((ipv6, value & !host, value | host))
}

/// Joins overlapping and adjacent ranges like `netipx.IPSetBuilder`, with
/// IPv4 ranges first.
fn merge(mut ranges: Vec<(bool, u128, u128)>) -> Vec<(bool, u128, u128)> {
    ranges.sort_unstable();
    let mut merged: Vec<(bool, u128, u128)> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last)
                if last.0 == range.0
                    && last.2.checked_add(1).is_none_or(|next| next >= range.1) =>
            {
                last.2 = last.2.max(range.2);
            }
            _ => merged.push(range),
        }
    }
    merged
}

/// The smallest list of prefixes covering a range, in address order.
fn prefixes(start: IpAddr, end: IpAddr) -> Vec<String> {
    let (width, mut start, end) = match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            (32, u128::from(u32::from(start)), u128::from(u32::from(end)))
        }
        (start, end) => (128, v6(start), v6(end)),
    };
    let mut output = Vec::new();
    while start <= end {
        let mut size = start.trailing_zeros().min(width);
        let last = |size: u32| {
            if size == 128 {
                u128::MAX
            } else {
                start | ((1u128 << size) - 1)
            }
        };
        while last(size) > end {
            size -= 1;
        }
        let address = if width == 32 {
            IpAddr::V4(Ipv4Addr::from(start as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(start))
        };
        output.push(format!("{address}/{}", width - size));
        match last(size).checked_add(1) {
            Some(next) if last(size) != end => start = next,
            _ => break,
        }
    }
    output
}

fn v6(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(address.to_ipv6_mapped()),
        IpAddr::V6(address) => u128::from(address),
    }
}

/// A warning in mihomo's logrus text format on standard output.
fn warn(message: &str) {
    println!(
        "time=\"{}\" level=warning msg={}",
        chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        go_quote(message)
    );
}

/// Go's `strconv.Quote` for valid UTF-8.
fn go_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\x07' => quoted.push_str("\\a"),
            '\x08' => quoted.push_str("\\b"),
            '\x0c' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\x0b' => quoted.push_str("\\v"),
            character if (character as u32) < 0x20 || character == '\x7f' => {
                quoted.push_str(&format!("\\x{:02x}", character as u32));
            }
            character if character.is_control() => {
                quoted.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

/// A Go `*PathError` text such as `open x: no such file or directory`.
fn path_error(operation: &str, path: &str, error: &io::Error) -> String {
    let text = error.to_string();
    let text = text
        .split_once(" (os error ")
        .map_or(text.as_str(), |(text, _)| text);
    let mut characters = text.chars();
    let text = characters
        .next()
        .map(|first| first.to_lowercase().chain(characters).collect::<String>())
        .unwrap_or_default();
    format!("{operation} {path}: {text}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_split_into_minimal_prefixes() {
        let start: IpAddr = "10.0.0.0".parse().unwrap();
        let end: IpAddr = "10.0.2.255".parse().unwrap();
        assert_eq!(prefixes(start, end), ["10.0.0.0/23", "10.0.2.0/24"]);
        let all: IpAddr = "::".parse().unwrap();
        let top = IpAddr::V6(Ipv6Addr::from(u128::MAX));
        assert_eq!(prefixes(all, top), ["::/0"]);
    }

    #[test]
    fn adjacent_ranges_merge_by_family() {
        let ranges = [
            "10.0.1.0/25",
            "10.0.0.0/24",
            "::ffff:10.0.1.128/121",
            "10.0.1.128/25",
        ]
        .map(|text| parse_prefix(text).unwrap());
        let merged = merge(ranges.to_vec());
        assert_eq!(merged.len(), 2);
        assert!(!merged[0].0 && merged[1].0);
        assert!(parse_prefix("1.2.3.0/024").is_none());
    }

    #[test]
    fn domain_patterns_follow_mihomo_validation() {
        assert_eq!(
            split_domain("a*b.com").unwrap_err(),
            "\"*\" wildcard must occupy the entire label 1"
        );
        assert_eq!(split_domain("bad..dot").unwrap_err(), "label 2 is empty");
        let mut keys = Vec::new();
        domain_keys(split_domain("+.Example.org").unwrap(), &mut keys);
        domain_keys(split_domain(".suffix.net").unwrap(), &mut keys);
        assert_eq!(compact_domains(keys), ["+.example.org", ".suffix.net"]);
    }
}
