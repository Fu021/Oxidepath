//! Go `net/netip` 的地址与前缀解析，错误文本与其相同，供需要回显 mihomo 报错的配置项使用。

use std::net::IpAddr;

use ipnet::IpNet;

use crate::logging::go_quote;

/// Go `netip.ParsePrefix`。
pub(crate) fn parse_prefix(text: &str) -> Result<IpNet, String> {
    let failure = |message: &str| format!("netip.ParsePrefix({}): {message}", go_quote(text));
    let slash = text.rfind('/').ok_or_else(|| failure("no '/'"))?;
    let (address, bits) = (&text[..slash], &text[slash + 1..]);
    let ip = parse_addr(address).map_err(|error| failure(&error))?;
    if address.contains('%') {
        return Err(failure("IPv6 zones cannot be present in a prefix"));
    }
    let bad_bits = || failure(&format!("bad bits after slash: {}", go_quote(bits)));
    if bits.len() > 1 && !matches!(bits.as_bytes()[0], b'1'..=b'9') {
        return Err(bad_bits());
    }
    let digits = bits.strip_prefix(['+', '-']).unwrap_or(bits);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad_bits());
    }
    let length = digits.parse::<u32>().unwrap_or(u32::MAX);
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits.starts_with('-') && length != 0 || length > max {
        return Err(failure("prefix length out of range"));
    }
    IpNet::new(ip, length as u8).map_err(|_| failure("prefix length out of range"))
}

/// Go `netip.ParseAddr`；IPv6 区域标识只校验、不保留。
pub(crate) fn parse_addr(text: &str) -> Result<IpAddr, String> {
    for byte in text.bytes() {
        match byte {
            b'.' => return parse_ipv4(text, text).map(IpAddr::from),
            b':' => return parse_ipv6(text),
            b'%' => return Err(error(text, "missing IPv6 address", "")),
            _ => {}
        }
    }
    Err(error(text, "unable to parse IP", ""))
}

fn error(input: &str, message: &str, at: &str) -> String {
    if at.is_empty() {
        format!("ParseAddr({}): {message}", go_quote(input))
    } else {
        format!(
            "ParseAddr({}): {message} (at {})",
            go_quote(input),
            go_quote(at)
        )
    }
}

fn parse_ipv4(input: &str, part: &str) -> Result<[u8; 4], String> {
    let mut fields = [0u8; 4];
    let (mut value, mut position, mut digits) = (0u32, 0, 0);
    let bytes = part.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if digits == 1 && value == 0 {
                    return Err(error(input, "IPv4 field has octet with leading zero", ""));
                }
                value = value * 10 + u32::from(byte - b'0');
                digits += 1;
                if value > 255 {
                    return Err(error(input, "IPv4 field has value >255", ""));
                }
            }
            b'.' => {
                if index == 0 || index == bytes.len() - 1 || bytes[index - 1] == b'.' {
                    return Err(error(
                        input,
                        "IPv4 field must have at least one digit",
                        &part[index..],
                    ));
                }
                if position == 3 {
                    return Err(error(input, "IPv4 address too long", ""));
                }
                fields[position] = value as u8;
                position += 1;
                (value, digits) = (0, 0);
            }
            _ => return Err(error(input, "unexpected character", &part[index..])),
        }
    }
    if position < 3 {
        return Err(error(input, "IPv4 address too short", ""));
    }
    fields[3] = value as u8;
    Ok(fields)
}

fn parse_ipv6(input: &str) -> Result<IpAddr, String> {
    let mut rest = input;
    if let Some((address, zone)) = input.split_once('%') {
        if zone.is_empty() {
            return Err(error(input, "zone must be a non-empty string", ""));
        }
        rest = address;
    }
    let mut ip = [0u8; 16];
    let mut ellipsis: Option<usize> = None;
    if rest.starts_with("::") {
        ellipsis = Some(0);
        rest = &rest[2..];
        if rest.is_empty() {
            return Ok(IpAddr::from(ip));
        }
    }
    let mut index = 0;
    while index < 16 {
        let bytes = rest.as_bytes();
        let mut offset = 0;
        let mut accumulator = 0u32;
        while offset < bytes.len() {
            let Some(digit) = (bytes[offset] as char).to_digit(16) else {
                break;
            };
            accumulator = (accumulator << 4) + digit;
            if offset > 3 {
                return Err(error(input, "each group must have 4 or less digits", rest));
            }
            if accumulator > u32::from(u16::MAX) {
                return Err(error(input, "IPv6 field has value >=2^16", rest));
            }
            offset += 1;
        }
        if offset == 0 {
            return Err(error(
                input,
                "each colon-separated field must have at least one digit",
                rest,
            ));
        }
        if bytes.get(offset) == Some(&b'.') {
            if ellipsis.is_none() && index != 12 {
                return Err(error(
                    input,
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    rest,
                ));
            }
            if index + 4 > 16 {
                return Err(error(
                    input,
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    rest,
                ));
            }
            ip[index..index + 4].copy_from_slice(&parse_ipv4(input, rest)?);
            rest = "";
            index += 4;
            break;
        }
        ip[index] = (accumulator >> 8) as u8;
        ip[index + 1] = accumulator as u8;
        index += 2;
        rest = &rest[offset..];
        if rest.is_empty() {
            break;
        }
        if !rest.starts_with(':') {
            return Err(error(input, "unexpected character, want colon", rest));
        }
        if rest.len() == 1 {
            return Err(error(
                input,
                "colon must be followed by more characters",
                rest,
            ));
        }
        rest = &rest[1..];
        if rest.starts_with(':') {
            if ellipsis.is_some() {
                return Err(error(input, "multiple :: in address", rest));
            }
            ellipsis = Some(index);
            rest = &rest[1..];
            if rest.is_empty() {
                break;
            }
        }
    }
    if !rest.is_empty() {
        return Err(error(input, "trailing garbage after address", rest));
    }
    if index < 16 {
        let Some(ellipsis) = ellipsis else {
            return Err(error(input, "address string too short", ""));
        };
        let shift = 16 - index;
        ip.copy_within(ellipsis..index, ellipsis + shift);
        ip[ellipsis..ellipsis + shift].fill(0);
    } else if ellipsis.is_some() {
        return Err(error(
            input,
            "the :: must expand to at least one field of zeros",
            "",
        ));
    }
    Ok(IpAddr::from(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_like_go() {
        assert_eq!(
            parse_prefix("10.0.0.0/8"),
            Ok("10.0.0.0/8".parse().unwrap())
        );
        assert_eq!(
            parse_prefix("2001:db8::/32"),
            Ok("2001:db8::/32".parse().unwrap())
        );
        assert_eq!(
            parse_prefix("::ffff:1.2.3.4/120"),
            Ok("::ffff:1.2.3.4/120".parse().unwrap())
        );
        for (input, message) in [
            ("x", r#"netip.ParsePrefix("x"): no '/'"#),
            (
                "1.2.3.4/33",
                r#"netip.ParsePrefix("1.2.3.4/33"): prefix length out of range"#,
            ),
            (
                "1.2.3.4/08",
                r#"netip.ParsePrefix("1.2.3.4/08"): bad bits after slash: "08""#,
            ),
            (
                "1.2.3.4/",
                r#"netip.ParsePrefix("1.2.3.4/"): bad bits after slash: """#,
            ),
            (
                "y/8",
                r#"netip.ParsePrefix("y/8"): ParseAddr("y"): unable to parse IP"#,
            ),
            (
                "1.2.3.256/8",
                r#"netip.ParsePrefix("1.2.3.256/8"): ParseAddr("1.2.3.256"): IPv4 field has value >255"#,
            ),
            (
                "1..2.3/8",
                r#"netip.ParsePrefix("1..2.3/8"): ParseAddr("1..2.3"): IPv4 field must have at least one digit (at ".2.3")"#,
            ),
            (
                "fe80::1%eth0/64",
                r#"netip.ParsePrefix("fe80::1%eth0/64"): IPv6 zones cannot be present in a prefix"#,
            ),
            (
                "1:2::3::4/64",
                r#"netip.ParsePrefix("1:2::3::4/64"): ParseAddr("1:2::3::4"): multiple :: in address (at ":4")"#,
            ),
            (
                "1:2:3/64",
                r#"netip.ParsePrefix("1:2:3/64"): ParseAddr("1:2:3"): address string too short"#,
            ),
        ] {
            assert_eq!(parse_prefix(input), Err(message.to_owned()), "{input}");
        }
    }
}
