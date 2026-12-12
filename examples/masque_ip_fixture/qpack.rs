//! Static QPACK fields used by the CONNECT-IP fixture (RFC 9204 Appendix A).

use std::collections::BTreeMap;

pub(super) fn headers(mut input: &[u8]) -> Option<BTreeMap<String, String>> {
    input = input.strip_prefix(&[0, 0])?;
    let mut fields = BTreeMap::new();
    while let Some(&first) = input.first() {
        let (name, value) = if first & 0xc0 == 0xc0 {
            let index = integer(&mut input, 6)?;
            let (name, value) = static_field(index)?;
            (name.to_owned(), value.to_owned())
        } else if first & 0xd0 == 0x50 {
            let index = integer(&mut input, 4)?;
            let (name, _) = static_field(index)?;
            (name.to_owned(), literal(&mut input, 7)?)
        } else if first & 0xe0 == 0x20 {
            (literal(&mut input, 3)?, literal(&mut input, 7)?)
        } else {
            return None;
        };
        if fields.insert(name, value).is_some() {
            return None;
        }
    }
    Some(fields)
}

fn static_field(index: usize) -> Option<(&'static str, &'static str)> {
    Some(match index {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        17 => (":method", "GET"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        31 => ("accept-encoding", "gzip, deflate, br"),
        95 => ("user-agent", ""),
        _ => return None,
    })
}

fn integer(input: &mut &[u8], prefix: u8) -> Option<usize> {
    let (first, rest) = input.split_first()?;
    *input = rest;
    let max = (1usize << prefix) - 1;
    let mut value = usize::from(*first) & max;
    if value == max {
        for shift in (0..usize::BITS - 7).step_by(7) {
            let (byte, rest) = input.split_first()?;
            *input = rest;
            value = value.checked_add(usize::from(byte & 127) << shift)?;
            if byte & 128 == 0 {
                return Some(value);
            }
        }
        return None;
    }
    Some(value)
}

fn literal(input: &mut &[u8], prefix: u8) -> Option<String> {
    let huffman = input.first()? & (1 << prefix) != 0;
    let length = integer(input, prefix)?;
    let (value, rest) = input.split_at_checked(length)?;
    *input = rest;
    if huffman {
        decode_huffman(value)
    } else {
        std::str::from_utf8(value).ok().map(str::to_owned)
    }
}

fn decode_huffman(input: &[u8]) -> Option<String> {
    let mut value = String::new();
    let mut length = 0u8;
    let mut code = 0u32;
    for &byte in input {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> bit) & 1);
            length += 1;
            if let Some(index) = ASCII_CODES
                .iter()
                .position(|candidate| *candidate == (code, length))
            {
                value.push(char::from(b' ' + index as u8));
                code = 0;
                length = 0;
            } else if length > 30 {
                return None;
            }
        }
    }
    (length <= 7 && code == (1 << length) - 1).then_some(value)
}

// Printable ASCII codes from RFC 7541 Appendix B.
#[rustfmt::skip]
const ASCII_CODES: [(u32, u8); 95] = [
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8),
    (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6),
    (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6),
    (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6), (0x5d, 7),
    (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7),
    (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7),
    (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14),
    (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6),
    (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7),
    (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13),
];
