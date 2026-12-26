use std::fmt::Write;

use hickory_proto::rr::Name;

/// DNS 文本使用十进制转义，普通非 ASCII 字符直接按 UTF-8 字节发送。
pub(super) fn parse(text: &str) -> Result<Name, &'static str> {
    const BAD: &str = "bad rdata";
    const TOO_LONG: &str = "domain name exceeded 255 wire-format octets";
    let mut name = Name::root();
    if text.is_empty() || text == "." {
        return Ok(name);
    }
    let mut input = text.as_bytes();
    let mut label = [0; 63];
    let mut len = 0;
    while let Some((&current, rest)) = input.split_first() {
        input = rest;
        let byte = match current {
            b'.' => {
                if len == 0 {
                    return Err(BAD);
                }
                name = name.append_label(&label[..len]).map_err(|_| TOO_LONG)?;
                len = 0;
                continue;
            }
            b'\\' => escaped_byte(&mut input).ok_or("domain must be fully qualified")?,
            byte => byte,
        };
        *label.get_mut(len).ok_or(BAD)? = byte;
        len += 1;
    }
    if len > 0 {
        name = name.append_label(&label[..len]).map_err(|_| TOO_LONG)?;
    }
    Ok(name)
}

/// 三位十进制转义的结果按单字节截断；其他转义只保留后一个字节。
pub(super) fn escaped_byte(input: &mut &[u8]) -> Option<u8> {
    match *input {
        [a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', rest @ ..] => {
            *input = rest;
            let hundreds = u16::from(a - b'0') * 100;
            Some((hundreds + u16::from((b - b'0') * 10 + (c - b'0'))) as u8)
        }
        [byte, rest @ ..] => {
            *input = rest;
            Some(*byte)
        }
        [] => None,
    }
}

pub(super) fn display(name: &Name) -> String {
    if name.is_root() {
        return ".".into();
    }
    let mut out = String::new();
    for label in name.iter() {
        for &byte in label {
            match byte {
                b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => {
                    out.push('\\');
                    out.push(char::from(byte));
                }
                32..=126 => out.push(char::from(byte)),
                _ => write!(out, "\\{byte:03}").unwrap(),
            }
        }
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_names_round_trip_as_bytes() {
        for text in ["", ".", "MiXeD.Test", r"a\.b.\000\255", r"\\.", "中文.测试"] {
            let name = parse(text).unwrap();
            assert_eq!(parse(&display(&name)).unwrap(), name);
        }
        assert_eq!(display(&parse(r"\046\032\092\123").unwrap()), r"\.\ \\{.");
    }

    #[test]
    fn limits_apply_after_unescaping() {
        let label = r"\097".repeat(63);
        let prefix = format!("{label}.{label}.{label}.");
        assert!(parse(&format!("{prefix}{}", "a".repeat(61))).is_ok());
        assert!(parse(&format!("{prefix}{}", "a".repeat(62))).is_err());
        assert!(parse(&format!("{label}a")).is_err());
        for invalid in [".host", "host..", "a..b", "a\\"] {
            assert!(parse(invalid).is_err());
        }
    }
}
