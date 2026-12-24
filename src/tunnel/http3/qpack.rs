//! 不使用动态表的 QPACK 编解码（RFC 9204），编码方式与固定版所用的 quic-go 一致。

use std::borrow::Cow;

use crate::tunnel::huffman;

pub(super) type Field<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

/// 逐个取出字段，遇到动态表引用或残缺编码时出错。
pub(super) struct Decoder<'a> {
    input: &'a [u8],
}

#[derive(Debug)]
pub(super) struct Invalid;

impl<'a> Decoder<'a> {
    pub(super) fn new(input: &'a [u8]) -> Result<Self, Invalid> {
        let mut decoder = Self { input };
        // 所需插入计数与基准都必须为零。
        for prefix in [8, 7] {
            if decoder.integer(prefix)? != 0 {
                return Err(Invalid);
            }
        }
        Ok(decoder)
    }

    pub(super) fn next(&mut self) -> Result<Option<Field<'a>>, Invalid> {
        let Some(&first) = self.input.first() else {
            return Ok(None);
        };
        if first & 0x80 != 0 {
            if first & 0x40 == 0 {
                return Err(Invalid);
            }
            let (name, value) = self.entry(6)?;
            return Ok(Some((
                Cow::Borrowed(name.as_bytes()),
                Cow::Borrowed(value.as_bytes()),
            )));
        }
        let name = if first & 0x40 != 0 {
            if first & 0x10 == 0 {
                return Err(Invalid);
            }
            Cow::Borrowed(self.entry(4)?.0.as_bytes())
        } else if first & 0x20 != 0 {
            self.string(3)?
        } else {
            return Err(Invalid);
        };
        let value = self.string(7)?;
        Ok(Some((name, value)))
    }

    fn entry(&mut self, prefix: u32) -> Result<(&'static str, &'static str), Invalid> {
        let index = usize::try_from(self.integer(prefix)?).map_err(|_| Invalid)?;
        STATIC.get(index).copied().ok_or(Invalid)
    }

    fn integer(&mut self, prefix: u32) -> Result<u64, Invalid> {
        let (&first, mut rest) = self.input.split_first().ok_or(Invalid)?;
        let mask = (1u64 << prefix) - 1;
        let mut value = u64::from(first) & mask;
        if value == mask {
            let mut shift = 0;
            loop {
                let (&byte, tail) = rest.split_first().ok_or(Invalid)?;
                rest = tail;
                value = value.wrapping_add(u64::from(byte & 0x7f) << shift);
                if byte & 0x80 == 0 {
                    break;
                }
                shift += 7;
                if shift >= 63 {
                    return Err(Invalid);
                }
            }
        }
        self.input = rest;
        Ok(value)
    }

    fn string(&mut self, prefix: u32) -> Result<Cow<'a, [u8]>, Invalid> {
        let coded = self.input.first().ok_or(Invalid)? >> prefix & 1 == 1;
        let length = usize::try_from(self.integer(prefix)?).map_err(|_| Invalid)?;
        let (value, rest) = self.input.split_at_checked(length).ok_or(Invalid)?;
        self.input = rest;
        if coded {
            huffman::decode(value).map(Cow::Owned).ok_or(Invalid)
        } else {
            Ok(Cow::Borrowed(value))
        }
    }
}

pub(super) fn encode<'a>(fields: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Vec<u8> {
    let mut output = vec![0, 0];
    for (name, value) in fields {
        let named = STATIC.iter().position(|entry| entry.0 == name);
        let exact = STATIC
            .iter()
            .position(|entry| entry.0 == name && entry.1.as_bytes() == value);
        match (exact, named) {
            (Some(index), _) => integer(&mut output, 6, 0xc0, index),
            (None, Some(index)) => {
                integer(&mut output, 4, 0x50, index);
                string(&mut output, 7, 0x80, value);
            }
            (None, None) => {
                string(&mut output, 3, 0x28, name.as_bytes());
                string(&mut output, 7, 0x80, value);
            }
        }
    }
    output
}

fn string(output: &mut Vec<u8>, prefix: u32, flags: u8, value: &[u8]) {
    integer(output, prefix, flags, huffman::encoded_length(value));
    huffman::encode(value, output);
}

fn integer(output: &mut Vec<u8>, prefix: u32, flags: u8, value: usize) {
    let mask = (1 << prefix) - 1;
    if value < mask {
        output.push(flags | value as u8);
        return;
    }
    output.push(flags | mask as u8);
    let mut rest = value - mask;
    while rest >= 128 {
        output.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    output.push(rest as u8);
}

const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_fields_decode_to_the_same_values() {
        let long = "x".repeat(300);
        let fields = [
            (":status", "404"),
            (":status", "233"),
            ("content-length", "19"),
            ("hysteria-udp", "true"),
            ("x-long", long.as_str()),
            ("server", ""),
        ];
        let block = encode(fields.map(|(name, value)| (name, value.as_bytes())));
        assert_eq!(block[2], 0xc0 | 27);
        let mut decoder = Decoder::new(&block).unwrap();
        for (name, value) in fields {
            let field = decoder.next().unwrap().unwrap();
            assert_eq!((&*field.0, &*field.1), (name.as_bytes(), value.as_bytes()));
        }
        assert!(decoder.next().unwrap().is_none());
    }
}
