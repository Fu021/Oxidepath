//! Go `encoding/base64` 非严格模式的解码。参考实现从不调用 `Strict()`，因此解码时
//! 忽略 `\r`、`\n`，并接受末位非零的填充位；填充要求与对应编码一致。

use base64::{
    DecodeError, Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};

const PADDED: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
    .with_decode_allow_trailing_bits(true);
const RAW: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_encode_padding(false)
    .with_decode_padding_mode(DecodePaddingMode::RequireNone)
    .with_decode_allow_trailing_bits(true);

pub(crate) struct Encoding {
    engine: GeneralPurpose,
    url_safe: bool,
    padded: bool,
}

impl Encoding {
    const fn new(url_safe: bool, padded: bool) -> Self {
        let alphabet = if url_safe {
            &alphabet::URL_SAFE
        } else {
            &alphabet::STANDARD
        };
        Self {
            engine: GeneralPurpose::new(alphabet, if padded { PADDED } else { RAW }),
            url_safe,
            padded,
        }
    }
}

/// `base64.StdEncoding`
pub(crate) const STD: Encoding = Encoding::new(false, true);
/// `base64.RawStdEncoding`
pub(crate) const RAW_STD: Encoding = Encoding::new(false, false);
/// `base64.URLEncoding`
pub(crate) const URL: Encoding = Encoding::new(true, true);
/// `base64.RawURLEncoding`
pub(crate) const RAW_URL: Encoding = Encoding::new(true, false);

impl Encoding {
    pub(crate) fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        let input = input.as_ref();
        if input.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
            let compact: Vec<u8> = input
                .iter()
                .copied()
                .filter(|byte| !matches!(byte, b'\r' | b'\n'))
                .collect();
            self.engine.decode(compact)
        } else {
            self.engine.decode(input)
        }
    }

    /// `DecodeString` with its error ignored: the bytes of the whole groups decoded before the
    /// first error, as Go returns them alongside it.
    pub(crate) fn decode_prefix(&self, input: impl AsRef<[u8]>) -> Vec<u8> {
        self.decode_go(input).unwrap_or_else(|(prefix, _)| prefix)
    }

    /// `DecodeString`. On error, returns the bytes Go decodes before it and the offset of
    /// its `CorruptInputError`.
    pub(crate) fn decode_go(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, (Vec<u8>, usize)> {
        let input = input.as_ref();
        let skip_newlines = |mut index: usize| {
            while input
                .get(index)
                .is_some_and(|byte| matches!(byte, b'\r' | b'\n'))
            {
                index += 1;
            }
            index
        };
        let mut out = Vec::new();
        let mut index = 0;
        loop {
            // `decodeQuantum`.
            let mut group = [0u32; 4];
            let mut length = 4;
            let mut slot = 0;
            let mut trailing = None;
            while slot < 4 {
                let Some(&byte) = input.get(index) else {
                    if slot == 0 {
                        return Ok(out);
                    }
                    if slot == 1 || self.padded {
                        return Err((out, index - slot));
                    }
                    length = slot;
                    break;
                };
                index += 1;
                if let Some(value) = self.value(byte) {
                    group[slot] = value;
                    slot += 1;
                    continue;
                }
                if matches!(byte, b'\r' | b'\n') {
                    continue;
                }
                if !self.padded || byte != b'=' || slot < 2 {
                    return Err((out, index - 1));
                }
                if slot == 2 {
                    index = skip_newlines(index);
                    match input.get(index) {
                        None => return Err((out, input.len())),
                        Some(b'=') => index += 1,
                        Some(_) => return Err((out, index - 1)),
                    }
                }
                index = skip_newlines(index);
                trailing = (index < input.len()).then_some(index);
                length = slot;
                break;
            }
            let value = group[0] << 18 | group[1] << 12 | group[2] << 6 | group[3];
            let bytes = [(value >> 16) as u8, (value >> 8) as u8, value as u8];
            out.extend_from_slice(&bytes[..length - 1]);
            if let Some(offset) = trailing {
                return Err((out, offset));
            }
            if length < 4 {
                return Ok(out);
            }
        }
    }

    fn value(&self, byte: u8) -> Option<u32> {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' if !self.url_safe => 62,
            b'/' if !self.url_safe => 63,
            b'-' if self.url_safe => 62,
            b'_' if self.url_safe => 63,
            _ => return None,
        };
        Some(u32::from(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_like_go_lenient_encodings() {
        // "dup:second" ends with four padding bits; Go accepts any value in them.
        assert_eq!(STD.decode("ZHVwOnNlY29uZA==").unwrap(), b"dup:second");
        assert_eq!(STD.decode("ZHVwOnNlY29uZB==").unwrap(), b"dup:second");
        assert_eq!(STD.decode("ZHVw\r\nOnNlY29uZA==\n").unwrap(), b"dup:second");
        assert!(STD.decode("ZHVwOnNlY29uZA").is_err());
        assert!(STD.decode("ZHVwOnNlY29uZA=").is_err());
        assert_eq!(RAW_STD.decode("ZHVwOnNlY29uZB").unwrap(), b"dup:second");
        assert!(RAW_STD.decode("ZHVwOnNlY29uZA==").is_err());
        assert_eq!(URL.decode("dXJsOng-Pj8=").unwrap(), b"url:x>>?");
        assert!(URL.decode("dXJsOng+Pj8=").is_err());
        assert_eq!(RAW_URL.decode("dXJsOng-Pj9").unwrap(), b"url:x>>?");
        for (encoding, input, prefix) in [
            (&STD, "YWVzLTEyOC1nY206cHd+Yg", &b"aes-128-gcm:pw~"[..]),
            (&STD, "YWVzLTEyOC1nY206cHd-Yg==", b"aes-128-gcm:"),
            (&STD, "ZHVw\r\nOnNlY29uZA==", b"dup:second"),
            (&STD, "ZHVwOnNlY29uZA==ZHVw", b"dup:second"),
            (&STD, "ZHVwOnNlY29uZA=", b"dup:secon"),
            (&RAW_STD, "YWVzLTEyOC1nY206cHd+Yg", b"aes-128-gcm:pw~b"),
            (&RAW_STD, "ZHVwOnNlY29uZA==", b"dup:secon"),
            (&RAW_STD, "Z", b""),
        ] {
            assert_eq!(encoding.decode_prefix(input), prefix, "{input}");
        }
        // Offsets observed from Go's `base64.StdEncoding.DecodeString` (go1.26).
        for (input, offset) in [
            ("!!!!", 0),
            ("zz", 0),
            ("abc", 0),
            ("abcd!", 4),
            ("ab=", 3),
            ("ab=x", 2),
            ("a===", 1),
            ("abc=x", 4),
            ("ab\n=", 4),
        ] {
            assert_eq!(
                STD.decode_go(input).map_err(|(_, at)| at),
                Err(offset),
                "{input}"
            );
        }
        assert_eq!(STD.decode_go("ZHVw").unwrap(), b"dup");
        assert_eq!(STD.decode_go("ab==\n").unwrap(), b"i");
        assert_eq!(STD.decode_go("abcd!"), Err((b"i\xb7\x1d".to_vec(), 4)));
        assert_eq!(STD.decode_go("abc=\nx"), Err((b"i\xb7".to_vec(), 5)));
    }
}
