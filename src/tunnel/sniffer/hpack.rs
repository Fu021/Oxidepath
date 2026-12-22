//! 只为嗅探取出 `:authority` 与 `host` 的 HPACK 解码器（RFC 7541）。头部块可以分段送入，
//! 已完整到达的字段立即可用，不必等整个头部块。

use std::{collections::VecDeque, sync::LazyLock};

const TABLE_SIZE: usize = 4096;
const STATIC_NAMES: [&str; 61] = [
    ":authority",
    ":method",
    ":method",
    ":path",
    ":path",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "accept",
    "access-control-allow-origin",
    "age",
    "allow",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expect",
    "expires",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "proxy-authenticate",
    "proxy-authorization",
    "range",
    "referer",
    "refresh",
    "retry-after",
    "server",
    "set-cookie",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
    "via",
    "www-authenticate",
];

enum Stop {
    /// 当前字段还没收全。
    Partial,
    Invalid,
}

pub(super) struct Decoder {
    pub authority: Vec<u8>,
    pub host: Vec<u8>,
    /// 新条目在前。
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    limit: usize,
    started: bool,
    pending: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Self {
            authority: Vec::new(),
            host: Vec::new(),
            table: VecDeque::new(),
            size: 0,
            limit: TABLE_SIZE,
            started: false,
            pending: Vec::new(),
        }
    }

    pub fn feed(&mut self, fragment: &[u8]) -> Result<(), ()> {
        let mut block = std::mem::take(&mut self.pending);
        block.extend_from_slice(fragment);
        let mut rest = &block[..];
        while !rest.is_empty() {
            let mut input = rest;
            match self.field(&mut input) {
                Ok(()) => rest = input,
                Err(Stop::Partial) => {
                    self.pending = rest.to_vec();
                    break;
                }
                Err(Stop::Invalid) => return Err(()),
            }
            self.started = true;
        }
        Ok(())
    }

    fn field(&mut self, input: &mut &[u8]) -> Result<(), Stop> {
        let first = input[0];
        if first & 0x80 != 0 {
            let index = integer(input, 7)?;
            let (name, value) = self.entry(index)?;
            self.emit(name, value);
            return Ok(());
        }
        if first & 0xe0 == 0x20 {
            // 表大小更新只能出现在头部块开头。
            if self.started && self.size > 0 {
                return Err(Stop::Invalid);
            }
            let limit = integer(input, 5)?;
            if limit > TABLE_SIZE {
                return Err(Stop::Invalid);
            }
            self.limit = limit;
            self.evict();
            return Ok(());
        }
        let indexing = first & 0x40 != 0;
        let name = match integer(input, if indexing { 6 } else { 4 })? {
            0 => Err(string(input)?),
            index => Ok(self.entry(index)?.0),
        };
        let value = decode(string(input)?)?;
        let name = name.or_else(decode)?;
        if indexing {
            self.size += name.len() + value.len() + 32;
            self.table.push_front((name.clone(), value.clone()));
            self.evict();
        }
        self.emit(name, value);
        Ok(())
    }

    fn entry(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), Stop> {
        let index = index.checked_sub(1).ok_or(Stop::Invalid)?;
        if let Some(name) = STATIC_NAMES.get(index) {
            // 静态表里 `:authority` 和 `host` 的值为空，其他字段的值用不到。
            return Ok((name.as_bytes().to_vec(), Vec::new()));
        }
        self.table
            .get(index - STATIC_NAMES.len())
            .cloned()
            .ok_or(Stop::Invalid)
    }

    fn emit(&mut self, name: Vec<u8>, value: Vec<u8>) {
        match &name[..] {
            b":authority" => self.authority = value,
            b"host" => self.host = value,
            _ => {}
        }
    }

    fn evict(&mut self) {
        while self.size > self.limit {
            let Some((name, value)) = self.table.pop_back() else {
                break;
            };
            self.size -= name.len() + value.len() + 32;
        }
    }
}

fn integer(input: &mut &[u8], prefix: u32) -> Result<usize, Stop> {
    let (&first, mut rest) = input.split_first().ok_or(Stop::Partial)?;
    let mask = (1u8 << prefix) - 1;
    let mut value = u64::from(first & mask);
    if first & mask == mask {
        let mut shift = 0;
        loop {
            let (&byte, tail) = rest.split_first().ok_or(Stop::Partial)?;
            rest = tail;
            value = value.wrapping_add(u64::from(byte & 0x7f) << shift);
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 63 {
                return Err(Stop::Invalid);
            }
        }
    }
    *input = rest;
    usize::try_from(value).map_err(|_| Stop::Invalid)
}

fn string<'a>(input: &mut &'a [u8]) -> Result<(bool, &'a [u8]), Stop> {
    let huffman = input.first().ok_or(Stop::Partial)? & 0x80 != 0;
    let length = integer(input, 7)?;
    let (value, rest) = input.split_at_checked(length).ok_or(Stop::Partial)?;
    *input = rest;
    Ok((huffman, value))
}

fn decode((huffman, value): (bool, &[u8])) -> Result<Vec<u8>, Stop> {
    if !huffman {
        return Ok(value.to_vec());
    }
    let codes = &*CODES;
    let mut output = Vec::with_capacity(value.len() * 8 / 5);
    let (mut code, mut length) = (0u32, 0usize);
    for bit in value
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1))
    {
        code = code << 1 | u32::from(bit);
        length += 1;
        let Some(&(first, ref symbols)) = codes.get(length) else {
            return Err(Stop::Invalid);
        };
        if let Some(&symbol) = code
            .checked_sub(first)
            .and_then(|index| symbols.get(index as usize))
        {
            output.push(symbol);
            (code, length) = (0, 0);
        }
    }
    // 末尾只能用不足一字节的全 1 填充。
    if length > 7 || code != (1 << length) - 1 {
        return Err(Stop::Invalid);
    }
    Ok(output)
}

/// 每个码长的首个编码与按值排列的符号。HPACK 的编码是规范霍夫曼码，由码长即可推出。
static CODES: LazyLock<Vec<(u32, Vec<u8>)>> = LazyLock::new(|| {
    let mut first = 0;
    (0..=30)
        .map(|length| {
            let symbols: Vec<u8> = (0..=u8::MAX)
                .filter(|&symbol| usize::from(HUFFMAN_LENGTHS[usize::from(symbol)]) == length)
                .collect();
            let start = first;
            first = (first + symbols.len() as u32) << 1;
            (start, symbols)
        })
        .collect()
});

/// RFC 7541 附录 B 中各字节的霍夫曼码长。
pub(crate) const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];
