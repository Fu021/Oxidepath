//! mieru's `TrafficPattern`: a base64 protocol buffer that shapes nonces, padding,
//! TCP writes and payload entropy. Unset fields are filled from a stable seed.

use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::STANDARD};

const MAX_PADDING: i32 = 255;

pub(crate) const NONCE_PRINTABLE: i32 = 1;
pub(crate) const NONCE_PRINTABLE_SUBSET: i32 = 2;
pub(crate) const NONCE_FIXED: i32 = 3;

#[derive(Clone, Debug, Default)]
pub(crate) struct TcpFragment {
    pub enable: Option<bool>,
    pub max_sleep_ms: Option<i32>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NoncePattern {
    pub kind: Option<i32>,
    pub apply_to_all_udp: Option<bool>,
    pub min_len: Option<i32>,
    pub max_len: Option<i32>,
    pub custom: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Padding {
    pub max_middle: Option<i32>,
    pub max_end: Option<i32>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LowEntropy {
    pub mode: Option<i32>,
    pub rotation: Option<i32>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TrafficPattern {
    seed: Option<i32>,
    unlock_all: bool,
    pub tcp_fragment: Option<TcpFragment>,
    pub nonce: Option<NoncePattern>,
    pub padding: Option<Padding>,
    pub low_entropy: Option<LowEntropy>,
    /// Custom hex strings as written, for validation messages.
    custom_hex: Vec<String>,
}

/// The low entropy rotations mieru defines: none, right 1–15, left 1–15 (×16).
pub(crate) fn valid_rotation(rotation: i32) -> bool {
    (0..=15).contains(&rotation) || (16..=240).contains(&rotation) && rotation % 16 == 0
}

impl TrafficPattern {
    /// `trafficpattern.Decode` followed by `trafficpattern.Validate`.
    pub fn parse(encoded: &str) -> Result<Self, String> {
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|error| format!("decode base64 string failed: {error}"))?;
        let pattern = decode(&bytes)
            .ok_or_else(|| "proto.Unmarshal() failed: invalid wire format".to_owned())?;
        pattern.validate()?;
        Ok(pattern)
    }

    fn validate(&self) -> Result<(), String> {
        if let Some(sleep) = self.tcp_fragment.as_ref().and_then(|f| f.max_sleep_ms) {
            if sleep < 0 {
                return Err(format!("TCPFragment maxSleepMs {sleep} is negative"));
            }
            if sleep > 100 {
                return Err(format!(
                    "TCPFragment maxSleepMs {sleep} exceeds maximum value 100"
                ));
            }
        }
        if let Some(nonce) = &self.nonce {
            for (name, value) in [("minLen", nonce.min_len), ("maxLen", nonce.max_len)] {
                if let Some(value) = value {
                    if value < 0 {
                        return Err(format!("NoncePattern {name} {value} is negative"));
                    }
                    if value > 12 {
                        return Err(format!(
                            "NoncePattern {name} {value} exceeds maximum value 12"
                        ));
                    }
                }
            }
            if let (Some(min), Some(max)) = (nonce.min_len, nonce.max_len)
                && min > max
            {
                return Err(format!(
                    "NoncePattern minLen {min} is greater than maxLen {max}"
                ));
            }
        }
        for (index, text) in self.custom_hex.iter().enumerate() {
            let Some(decoded) = hex(text) else {
                return Err(format!(
                    "NoncePattern customHexStrings[{index}] {text:?} is not a valid hex string"
                ));
            };
            if decoded.len() > 12 {
                return Err(format!(
                    "NoncePattern customHexStrings[{index}] decoded length {} exceeds maximum 12 bytes",
                    decoded.len()
                ));
            }
        }
        if let Some(padding) = &self.padding {
            for (name, value) in [
                ("maxMiddlePaddingLen", padding.max_middle),
                ("maxEndPaddingLen", padding.max_end),
            ] {
                if let Some(value) = value {
                    if value < 0 {
                        return Err(format!("PaddingPattern {name} {value} is negative"));
                    }
                    if value > MAX_PADDING {
                        return Err(format!(
                            "PaddingPattern {name} {value} exceeds maximum value {MAX_PADDING}"
                        ));
                    }
                }
            }
        }
        if let Some(low) = &self.low_entropy {
            if let Some(mode) = low.mode
                && !(0..=4).contains(&mode)
            {
                return Err(format!("LowEntropyPattern mode {mode} is invalid"));
            }
            if let Some(rotation) = low.rotation
                && !valid_rotation(rotation)
            {
                return Err(format!(
                    "LowEntropyPattern maskRotation {rotation} is invalid"
                ));
            }
        }
        Ok(())
    }

    /// `Config.Effective`: every unset field generated from the seed, or from a
    /// value stable for this host when no seed is given.
    pub fn effective(&self) -> Effective {
        let seed = self.seed.map_or_else(host_seed, i64::from);
        let unlock = self.unlock_all;
        let fixed = |n: i64, name: &str| fixed_int(n, &format!("{seed}:{name}"));
        let fragment = self.tcp_fragment.clone().unwrap_or_default();
        let fragment_enable = fragment
            .enable
            .unwrap_or_else(|| unlock && fixed(2, "tcpFragment.enable") == 1);
        let max_sleep_ms = fragment.max_sleep_ms.unwrap_or_else(|| {
            if unlock {
                fixed(100, "tcpFragment.maxSleepMs") as i32 + 1
            } else {
                0
            }
        });
        let nonce = self.nonce.clone().unwrap_or_default();
        let kind = nonce.kind.unwrap_or_else(|| {
            if unlock {
                fixed(3, "nonce.type") as i32
            } else {
                fixed(2, "nonce.type") as i32 + 1
            }
        });
        let apply_to_all_udp = nonce
            .apply_to_all_udp
            .unwrap_or_else(|| fixed(2, "nonce.applyToAllUDPPacket") == 1);
        let min_len = nonce.min_len.unwrap_or_else(|| {
            if unlock {
                fixed(13, "nonce.minLen") as i32
            } else {
                fixed(7, "nonce.minLen") as i32 + 6
            }
        });
        let max_len = nonce
            .max_len
            .unwrap_or_else(|| min_len + fixed(i64::from(13 - min_len), "nonce.maxLen") as i32);
        let padding = self.padding.clone().unwrap_or_default();
        let max_middle = padding.max_middle.unwrap_or_else(|| {
            (fixed(i64::from(MAX_PADDING) + 1, "padding.maxMiddlePaddingLen") as i32 - 128).max(0)
        });
        let max_end = padding.max_end.unwrap_or_else(|| {
            if unlock {
                fixed(i64::from(MAX_PADDING) + 1, "padding.maxEndPaddingLen") as i32
            } else {
                MAX_PADDING
            }
        });
        let low = self.low_entropy.clone().unwrap_or_default();
        let mode = low.mode.unwrap_or_else(|| {
            if unlock {
                fixed(5, "lowEntropy.mode") as i32
            } else {
                0
            }
        });
        let rotation = low.rotation.unwrap_or_else(|| {
            let index = fixed(31, "lowEntropy.maskRotation") as i32;
            if index <= 15 {
                index
            } else {
                (index - 15) * 16
            }
        });
        Effective {
            fragment: fragment_enable.then_some(max_sleep_ms.max(0) as u64),
            nonce: Nonce {
                kind,
                apply_to_all_udp,
                min_len: min_len.max(0) as usize,
                max_len: max_len.max(0) as usize,
                custom: nonce.custom,
            },
            max_middle: max_middle.clamp(0, MAX_PADDING) as usize,
            max_end: max_end.clamp(0, MAX_PADDING) as usize,
            low_entropy: (mode != 0).then_some((mode as u8, rotation as u8)),
        }
    }
}

/// The traffic pattern a sender applies.
#[derive(Clone, Debug)]
pub(crate) struct Effective {
    /// Split each TCP write into fragments, sleeping up to this many milliseconds.
    pub fragment: Option<u64>,
    pub nonce: Nonce,
    pub max_middle: usize,
    pub max_end: usize,
    /// Low entropy mode (1–4) and mask rotation.
    pub low_entropy: Option<(u8, u8)>,
}

#[derive(Clone, Debug)]
pub(crate) struct Nonce {
    pub kind: i32,
    pub apply_to_all_udp: bool,
    pub min_len: usize,
    pub max_len: usize,
    pub custom: Vec<Vec<u8>>,
}

/// A number in `[0, n)` that stays the same for the same hint.
pub(crate) fn fixed_int(n: i64, hint: &str) -> i64 {
    if n <= 0 {
        return 0;
    }
    let hash = digest(&SHA256, hint.as_bytes());
    let value = u64::from_be_bytes(hash.as_ref()[..8].try_into().expect("eight bytes"));
    (value % n as u64) as i64
}

/// A seed stable for this host, like mieru's `rng.FixedIntVH`.
fn host_seed() -> i64 {
    let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    fixed_int(
        i64::from(i32::MAX),
        &format!("oxidepath-mieru:{}", host.trim()),
    )
}

fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(text.get(index..index + 2)?, 16).ok())
        .collect()
}

struct Reader<'a> {
    input: &'a [u8],
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Other,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for index in 0..10 {
            let (&byte, rest) = self.input.split_first()?;
            self.input = rest;
            value |= u64::from(byte & 0x7F) << (7 * index);
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }

    fn field(&mut self) -> Option<Option<(u64, Value<'a>)>> {
        if self.input.is_empty() {
            return Some(None);
        }
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.input = self.input.get(8..)?;
                Value::Other
            }
            2 => {
                let length = usize::try_from(self.varint()?).ok()?;
                let (bytes, rest) = (self.input.get(..length)?, self.input.get(length..)?);
                self.input = rest;
                Value::Bytes(bytes)
            }
            5 => {
                self.input = self.input.get(4..)?;
                Value::Other
            }
            _ => return None,
        };
        Some(Some((number, value)))
    }
}

/// Decodes a message, calling `visit` for each field with a well-typed value.
fn fields<'a>(input: &'a [u8], mut visit: impl FnMut(u64, Value<'a>) -> Option<()>) -> Option<()> {
    let mut reader = Reader { input };
    while let Some((number, value)) = reader.field()? {
        visit(number, value)?;
    }
    Some(())
}

fn int32(value: u64) -> i32 {
    value as i64 as i32
}

fn decode(input: &[u8]) -> Option<TrafficPattern> {
    let mut pattern = TrafficPattern::default();
    fields(input, |number, value| {
        match (number, value) {
            (1, Value::Varint(value)) => pattern.seed = Some(int32(value)),
            (2, Value::Varint(value)) => pattern.unlock_all = value != 0,
            (3, Value::Bytes(bytes)) => {
                let fragment = pattern.tcp_fragment.get_or_insert_with(Default::default);
                fields(bytes, |number, value| {
                    match (number, value) {
                        (1, Value::Varint(value)) => fragment.enable = Some(value != 0),
                        (2, Value::Varint(value)) => fragment.max_sleep_ms = Some(int32(value)),
                        _ => {}
                    }
                    Some(())
                })?;
            }
            (4, Value::Bytes(bytes)) => {
                let nonce = pattern.nonce.get_or_insert_with(Default::default);
                let custom_hex = &mut pattern.custom_hex;
                fields(bytes, |number, value| {
                    match (number, value) {
                        (1, Value::Varint(value)) => nonce.kind = Some(int32(value)),
                        (2, Value::Varint(value)) => nonce.apply_to_all_udp = Some(value != 0),
                        (3, Value::Varint(value)) => nonce.min_len = Some(int32(value)),
                        (4, Value::Varint(value)) => nonce.max_len = Some(int32(value)),
                        (5, Value::Bytes(bytes)) => {
                            let text = std::str::from_utf8(bytes).ok()?;
                            custom_hex.push(text.to_owned());
                            nonce.custom.push(hex(text).unwrap_or_default());
                        }
                        _ => {}
                    }
                    Some(())
                })?;
            }
            (5, Value::Bytes(bytes)) => {
                let padding = pattern.padding.get_or_insert_with(Default::default);
                fields(bytes, |number, value| {
                    match (number, value) {
                        (1, Value::Varint(value)) => padding.max_middle = Some(int32(value)),
                        (2, Value::Varint(value)) => padding.max_end = Some(int32(value)),
                        _ => {}
                    }
                    Some(())
                })?;
            }
            (6, Value::Bytes(bytes)) => {
                let low = pattern.low_entropy.get_or_insert_with(Default::default);
                fields(bytes, |number, value| {
                    match (number, value) {
                        (1, Value::Varint(value)) => low.mode = Some(int32(value)),
                        (2, Value::Varint(value)) => low.rotation = Some(int32(value)),
                        _ => {}
                    }
                    Some(())
                })?;
            }
            _ => {}
        }
        Some(())
    })?;
    Some(pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_follow_mieru_validation() {
        // tcpFragment{enable, maxSleepMs: 2}, lowEntropy{mode 1, rotation 3}.
        let pattern = TrafficPattern::parse("GgQIARACMgQIARAD").unwrap();
        let effective = pattern.effective();
        assert_eq!(effective.fragment, Some(2));
        assert_eq!(effective.low_entropy, Some((1, 3)));
        assert!(TrafficPattern::parse("%%%").is_err());
        // tcpFragment{maxSleepMs: 200}
        assert!(TrafficPattern::parse("GgMQyAE=").is_err());
        // lowEntropy{mode: 9}
        assert!(TrafficPattern::parse("MgIICQ==").is_err());
        let implicit = TrafficPattern::default().effective();
        assert!(matches!(
            implicit.nonce.kind,
            NONCE_PRINTABLE | NONCE_PRINTABLE_SUBSET
        ));
        assert!((6..=12).contains(&implicit.nonce.min_len));
        assert!(implicit.nonce.max_len >= implicit.nonce.min_len && implicit.nonce.max_len <= 12);
        assert_eq!(implicit.low_entropy, None);
        assert_eq!(implicit.fragment, None);
    }
}
