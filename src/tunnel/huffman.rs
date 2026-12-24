//! HPACK 与 QPACK 共用的霍夫曼编码（RFC 7541 附录 B）。

use std::sync::LazyLock;

pub(crate) fn decode(value: &[u8]) -> Option<Vec<u8>> {
    let codes = &*CODES;
    let mut output = Vec::with_capacity(value.len() * 8 / 5);
    let (mut code, mut length) = (0u32, 0usize);
    for bit in value
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1))
    {
        code = code << 1 | u32::from(bit);
        length += 1;
        let &(first, ref symbols) = codes.get(length)?;
        if let Some(&symbol) = code
            .checked_sub(first)
            .and_then(|index| symbols.get(index as usize))
        {
            output.push(symbol);
            (code, length) = (0, 0);
        }
    }
    // 末尾只能用不足一字节的全 1 填充。
    (length <= 7 && code == (1 << length) - 1).then_some(output)
}

pub(crate) fn encoded_length(value: &[u8]) -> usize {
    let bits: usize = value
        .iter()
        .map(|&byte| usize::from(LENGTHS[usize::from(byte)]))
        .sum();
    bits.div_ceil(8)
}

pub(crate) fn encode(value: &[u8], output: &mut Vec<u8>) {
    let (mut pending, mut bits) = (0u64, 0);
    for &byte in value {
        let length = usize::from(LENGTHS[usize::from(byte)]);
        let &(first, ref symbols) = &CODES[length];
        let index = symbols.binary_search(&byte).expect("every byte has a code");
        pending = pending << length | u64::from(first + index as u32);
        bits += length;
        while bits >= 8 {
            bits -= 8;
            output.push((pending >> bits) as u8);
        }
    }
    if bits > 0 {
        output.push((pending << (8 - bits)) as u8 | (0xff >> bits));
    }
}

/// 每个码长的首个编码与按值排列的符号。HPACK 的编码是规范霍夫曼码，由码长即可推出。
static CODES: LazyLock<Vec<(u32, Vec<u8>)>> = LazyLock::new(|| {
    let mut first = 0;
    (0..=30)
        .map(|length| {
            let symbols: Vec<u8> = (0..=u8::MAX)
                .filter(|&symbol| usize::from(LENGTHS[usize::from(symbol)]) == length)
                .collect();
            let start = first;
            first = (first + symbols.len() as u32) << 1;
            (start, symbols)
        })
        .collect()
});

/// RFC 7541 附录 B 中各字节的霍夫曼码长。
pub(crate) const LENGTHS: [u8; 256] = [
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_example_and_round_trips() {
        let mut output = Vec::new();
        encode(b"www.example.com", &mut output);
        assert_eq!(hex::encode(&output), "f1e3c2e5f23a6ba0ab90f4ff");
        assert_eq!(encoded_length(b"www.example.com"), output.len());
        let every: Vec<u8> = (0..=u8::MAX).collect();
        output.clear();
        encode(&every, &mut output);
        assert_eq!(decode(&output), Some(every));
        assert_eq!(decode(&[0xff]), None);
    }
}
