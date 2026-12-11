//! mieru's wire format: time-derived XChaCha20-Poly1305 keys, user hints in nonces,
//! 32-byte segment metadata, low entropy payload encoding and padding.

use std::{
    num::NonZeroU32,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    pbkdf2,
};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use rand::{Rng, RngCore};

use super::pattern::{self, Nonce};

pub(crate) const NONCE: usize = 24;
pub(crate) const TAG: usize = 16;
pub(crate) const METADATA: usize = 32;
pub(crate) const MAX_SESSION_PAYLOAD: usize = 1024;
pub(crate) const MAX_PDU: usize = 32 * 1024;
/// A UDP segment's fixed cost: nonce, metadata and two tags.
pub(crate) const PACKET_OVERHEAD: usize = NONCE + METADATA + TAG * 2;
pub(crate) const DEFAULT_MTU: usize = 1400;
const KEY_INTERVAL: u64 = 120;
const HINT_INPUT: usize = 16;
const HINT: usize = 4;
const CHUNK: usize = 8;

pub(crate) const OPEN_SESSION_REQUEST: u8 = 2;
pub(crate) const OPEN_SESSION_RESPONSE: u8 = 3;
pub(crate) const CLOSE_SESSION_REQUEST: u8 = 4;
pub(crate) const CLOSE_SESSION_RESPONSE: u8 = 5;
pub(crate) const DATA_CLIENT_TO_SERVER: u8 = 6;
pub(crate) const DATA_SERVER_TO_CLIENT: u8 = 7;
pub(crate) const ACK_CLIENT_TO_SERVER: u8 = 8;
pub(crate) const ACK_SERVER_TO_CLIENT: u8 = 9;
pub(crate) const DATA_CLIENT_TO_SERVER_LOW_ENTROPY: u8 = 10;
pub(crate) const DATA_SERVER_TO_CLIENT_LOW_ENTROPY: u8 = 11;

const PRINTABLE_SUBSET: &[u8; 64] =
    b"CCOzB3KKr9NDAgVnJcCn9ib37T1JH6vRSVx8YaNnXbfo6yFU1EHPy2r3D5LM1Qi4";

/// `HashPassword`: SHA-256 of the password, a zero byte and the user name.
pub(crate) fn hash_password(password: &str, user: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(password.len() + 1 + user.len());
    input.extend_from_slice(password.as_bytes());
    input.push(0);
    input.extend_from_slice(user.as_bytes());
    digest(&SHA256, &input)
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

pub(crate) fn unix_minutes() -> u32 {
    (unix_millis() / 60_000) as u32
}

/// Keys for the two-minute slots before, at and after the current time, rounded
/// to the nearest slot.
pub(crate) fn keys(hashed: &[u8; 32]) -> [[u8; 32]; 3] {
    let interval = KEY_INTERVAL * 1000;
    let rounded = (unix_millis() + interval / 2) / interval * KEY_INTERVAL;
    [rounded - KEY_INTERVAL, rounded, rounded + KEY_INTERVAL].map(|slot| {
        let salt = digest(&SHA256, &slot.to_be_bytes());
        let mut key = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(64).expect("non-zero"),
            salt.as_ref(),
            hashed,
            &mut key,
        );
        key
    })
}

/// The last four nonce bytes name the user: SHA-256 of the name and the first
/// sixteen nonce bytes.
fn user_hint(user: &str, nonce: &[u8]) -> [u8; HINT] {
    let mut input = Vec::with_capacity(user.len() + HINT_INPUT);
    input.extend_from_slice(user.as_bytes());
    input.extend_from_slice(&nonce[..HINT_INPUT]);
    digest(&SHA256, &input).as_ref()[..HINT]
        .try_into()
        .expect("four bytes")
}

pub(crate) fn hint_matches(user: &str, nonce: &[u8]) -> bool {
    nonce.len() >= NONCE && user_hint(user, nonce) == nonce[NONCE - HINT..NONCE]
}

fn to_printable(bytes: &mut [u8]) {
    let mut random = rand::rng();
    for byte in bytes {
        if !(0x20..=0x7E).contains(byte) {
            let low = *byte & 0x7F;
            *byte = if *byte & 0x80 != 0 && (0x20..=0x7E).contains(&low) {
                low
            } else {
                random.random_range(0x20..=0x7E)
            };
        }
    }
}

/// An XChaCha20-Poly1305 cipher with mieru's nonce rules.
#[derive(Clone)]
pub(crate) struct Cipher {
    aead: XChaCha20Poly1305,
    key: [u8; 32],
    /// The user whose hint goes into fresh nonces.
    pub user: String,
    nonce_pattern: Option<Nonce>,
    pattern_applied: bool,
    /// The running nonce of a stream direction, once the first one is sent or read.
    implicit: Option<[u8; NONCE]>,
}

impl Cipher {
    pub fn new(key: [u8; 32], user: String, nonce_pattern: Option<Nonce>) -> Self {
        Self {
            aead: XChaCha20Poly1305::new(&key.into()),
            key,
            user,
            nonce_pattern,
            pattern_applied: false,
            implicit: None,
        }
    }

    /// A clone with the same key and user but no running nonce.
    pub fn fresh(&self, nonce_pattern: Option<Nonce>) -> Self {
        Self::new(self.key, self.user.clone(), nonce_pattern)
    }

    fn new_nonce(&mut self, stream: bool) -> [u8; NONCE] {
        let mut nonce = [0; NONCE];
        rand::rng().fill_bytes(&mut nonce);
        if let Some(pattern) = &self.nonce_pattern
            && (stream || !self.pattern_applied || pattern.apply_to_all_udp)
        {
            match pattern.kind {
                pattern::NONCE_PRINTABLE => {
                    let length = rewrite_len(pattern);
                    to_printable(&mut nonce[..length]);
                }
                pattern::NONCE_PRINTABLE_SUBSET => {
                    let length = rewrite_len(pattern);
                    for byte in &mut nonce[..length] {
                        *byte = PRINTABLE_SUBSET[usize::from(*byte & 0x3F)];
                    }
                }
                pattern::NONCE_FIXED if !pattern.custom.is_empty() => {
                    let prefix = &pattern.custom[rand::rng().random_range(0..pattern.custom.len())];
                    let length = prefix.len().min(NONCE);
                    nonce[..length].copy_from_slice(&prefix[..length]);
                }
                _ => {}
            }
            self.pattern_applied = true;
        }
        if !self.user.is_empty() {
            let hint = user_hint(&self.user, &nonce);
            nonce[NONCE - HINT..].copy_from_slice(&hint);
        }
        nonce
    }

    fn advance(&mut self) -> [u8; NONCE] {
        let nonce = self.implicit.as_mut().expect("running nonce");
        for byte in nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        *nonce
    }

    /// Stream encryption: the first call sends a fresh nonce, later calls count up.
    pub fn seal_stream(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) {
        let nonce = if self.implicit.is_none() {
            let nonce = self.new_nonce(true);
            self.implicit = Some(nonce);
            out.extend_from_slice(&nonce);
            nonce
        } else {
            self.advance()
        };
        self.seal_with(out, &nonce, plaintext);
    }

    /// Stream decryption; the first call takes the nonce from the input.
    pub fn open_stream(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = match self.implicit {
            None => {
                let nonce: [u8; NONCE] = input.get(..NONCE)?.try_into().ok()?;
                let plaintext = self.open_with(&nonce, &input[NONCE..])?;
                self.implicit = Some(nonce);
                return Some(plaintext);
            }
            Some(_) => (self.advance(), input),
        };
        self.open_with(&nonce, ciphertext)
    }

    /// Packet encryption of the metadata under a fresh nonce, which is returned.
    pub fn seal_packet(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> [u8; NONCE] {
        let nonce = self.new_nonce(false);
        out.extend_from_slice(&nonce);
        self.seal_with(out, &nonce, plaintext);
        nonce
    }

    pub fn seal_with(&self, out: &mut Vec<u8>, nonce: &[u8; NONCE], plaintext: &[u8]) {
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .aead
            .encrypt_in_place_detached(XNonce::from_slice(nonce), &[], &mut out[start..])
            .expect("in-memory encryption");
        out.extend_from_slice(&tag);
    }

    pub fn open_with(&self, nonce: &[u8; NONCE], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let split = ciphertext.len().checked_sub(TAG)?;
        let mut plaintext = ciphertext[..split].to_vec();
        self.aead
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                &[],
                &mut plaintext,
                ciphertext[split..].into(),
            )
            .ok()?;
        Some(plaintext)
    }
}

fn rewrite_len(pattern: &Nonce) -> usize {
    let max = pattern.max_len.min(NONCE);
    let min = pattern.min_len.min(max);
    if min == max {
        min
    } else {
        rand::rng().random_range(min..=max)
    }
}

/// Segment metadata, session or data/ack.
#[derive(Clone, Debug, Default)]
pub(crate) struct Metadata {
    pub protocol: u8,
    pub session: u32,
    pub seq: u32,
    /// Data/ack: sequences below this one are acknowledged.
    pub unack: u32,
    pub window: u16,
    pub fragment: u8,
    pub status: u8,
    pub prefix: u8,
    pub payload: u16,
    pub suffix: u8,
    pub low_mode: u8,
    pub low_mask: u32,
    pub extracted: u16,
    pub low_rotation: u8,
}

pub(crate) fn is_session(protocol: u8) -> bool {
    (OPEN_SESSION_REQUEST..=CLOSE_SESSION_RESPONSE).contains(&protocol)
}

pub(crate) fn is_low_entropy(protocol: u8) -> bool {
    matches!(
        protocol,
        DATA_CLIENT_TO_SERVER_LOW_ENTROPY | DATA_SERVER_TO_CLIENT_LOW_ENTROPY
    )
}

pub(crate) fn is_data(protocol: u8) -> bool {
    matches!(protocol, DATA_CLIENT_TO_SERVER | DATA_SERVER_TO_CLIENT) || is_low_entropy(protocol)
}

pub(crate) fn is_ack(protocol: u8) -> bool {
    matches!(protocol, ACK_CLIENT_TO_SERVER | ACK_SERVER_TO_CLIENT)
}

impl Metadata {
    pub fn marshal(&self) -> [u8; METADATA] {
        let mut out = [0; METADATA];
        out[0] = self.protocol;
        out[2..6].copy_from_slice(&unix_minutes().to_be_bytes());
        out[6..10].copy_from_slice(&self.session.to_be_bytes());
        out[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if is_session(self.protocol) {
            out[14] = self.status;
            out[15..17].copy_from_slice(&self.payload.to_be_bytes());
            out[17] = self.suffix;
        } else {
            out[14..18].copy_from_slice(&self.unack.to_be_bytes());
            out[18..20].copy_from_slice(&self.window.to_be_bytes());
            out[20] = self.fragment;
            out[21] = self.prefix;
            out[22..24].copy_from_slice(&self.payload.to_be_bytes());
            out[24] = self.suffix;
            if is_low_entropy(self.protocol) {
                out[1] = self.low_mode;
                out[25..29].copy_from_slice(&self.low_mask.to_be_bytes());
                out[29..31].copy_from_slice(&self.extracted.to_be_bytes());
                out[31] = self.low_rotation;
            }
        }
        out
    }

    /// Parses decrypted metadata, rejecting clocks more than a minute apart.
    pub fn unmarshal(input: &[u8]) -> Result<Self, &'static str> {
        let input: &[u8; METADATA] = input.try_into().map_err(|_| "metadata size")?;
        let protocol = input[0];
        if !is_session(protocol) && !is_data(protocol) && !is_ack(protocol) {
            return Err("unknown protocol");
        }
        let minutes = u32::from_be_bytes(input[2..6].try_into().expect("four bytes"));
        if unix_minutes().abs_diff(minutes) > 1 {
            return Err("invalid timestamp");
        }
        let word =
            |start: usize| u32::from_be_bytes(input[start..start + 4].try_into().expect("4"));
        let half = |start: usize| u16::from_be_bytes([input[start], input[start + 1]]);
        let mut metadata = Self {
            protocol,
            session: word(6),
            seq: word(10),
            ..Self::default()
        };
        if is_session(protocol) {
            metadata.status = input[14];
            metadata.payload = half(15);
            metadata.suffix = input[17];
            if usize::from(metadata.payload) > MAX_SESSION_PAYLOAD {
                return Err("session payload too large");
            }
        } else {
            metadata.unack = word(14);
            metadata.window = half(18);
            metadata.fragment = input[20];
            metadata.prefix = input[21];
            metadata.payload = half(22);
            metadata.suffix = input[24];
            if is_low_entropy(protocol) {
                metadata.low_mode = input[1];
                metadata.low_mask = word(25);
                metadata.extracted = half(29);
                metadata.low_rotation = input[31];
                metadata.validate_low_entropy()?;
            }
        }
        Ok(metadata)
    }

    fn validate_low_entropy(&self) -> Result<(), &'static str> {
        if usize::from(self.extracted) > MAX_PDU {
            return Err("invalid extracted payload length");
        }
        if !usize::from(self.payload).is_multiple_of(CHUNK) {
            return Err("invalid low entropy payload length");
        }
        let source = source_bytes(self.low_mode).ok_or("invalid low entropy mode")?;
        if self.low_mask.count_ones() as usize != source * 4 {
            return Err("invalid low entropy mask");
        }
        if !pattern::valid_rotation(i32::from(self.low_rotation)) {
            return Err("invalid low entropy mask rotation");
        }
        let expected = if self.extracted == 0 {
            0
        } else {
            encoded_len(usize::from(self.extracted), self.low_mode).ok_or("too long")?
        };
        if usize::from(self.payload) != expected {
            return Err("low entropy payload length mismatch");
        }
        Ok(())
    }

    /// Sets up low entropy encoding for a payload of `length` bytes.
    pub fn prepare_low_entropy(&mut self, mode: u8, rotation: u8, length: usize) {
        let source = source_bytes(mode).expect("valid mode");
        self.low_mode = mode;
        self.low_rotation = rotation;
        self.extracted = length as u16;
        self.payload = encoded_len(length, mode).expect("bounded fragment") as u16;
        self.low_mask = random_mask(source * 4);
    }
}

/// Source bytes per eight-byte chunk for each low entropy mode.
fn source_bytes(mode: u8) -> Option<usize> {
    match mode {
        1..=4 => Some(usize::from(mode) + 3),
        _ => None,
    }
}

fn encoded_len(extracted: usize, mode: u8) -> Option<usize> {
    let source = source_bytes(mode)?;
    let chunks = extracted.div_ceil(source);
    (chunks <= usize::from(u16::MAX) / CHUNK).then_some(chunks * CHUNK)
}

/// The largest fragment a segment carries for this transport and mode.
pub(crate) fn max_fragment(mtu: usize, stream: bool, mode: Option<u8>) -> usize {
    let plain = if stream {
        MAX_PDU
    } else {
        mtu.saturating_sub(PACKET_OVERHEAD)
    };
    let Some(source) = mode.and_then(source_bytes) else {
        return plain;
    };
    if stream {
        plain.min(usize::from(u16::MAX) / CHUNK * source)
    } else {
        mtu.saturating_sub(PACKET_OVERHEAD) / CHUNK * source
    }
}

fn random_mask(ones: usize) -> u32 {
    let mut positions: [u32; 32] = std::array::from_fn(|index| index as u32);
    let mut random = rand::rng();
    let mut mask = 0;
    for index in 0..ones {
        let pick = random.random_range(index..32);
        positions.swap(index, pick);
        mask |= 1 << positions[index];
    }
    mask
}

fn pdep(mut source: u64, mut mask: u64) -> u64 {
    let mut result = 0;
    while mask != 0 {
        let bit = mask & mask.wrapping_neg();
        if source & 1 != 0 {
            result |= bit;
        }
        source >>= 1;
        mask &= mask - 1;
    }
    result
}

fn pext(value: u64, mut mask: u64) -> u64 {
    let mut result = 0;
    let mut position = 0;
    while mask != 0 {
        let bit = mask & mask.wrapping_neg();
        if value & bit != 0 {
            result |= 1 << position;
        }
        position += 1;
        mask &= mask - 1;
    }
    result
}

fn chunk_mask(initial: u64, rotation: u8, index: usize) -> u64 {
    if rotation == 0 || index == 0 {
        return initial;
    }
    let steps = (index % 64) as u32;
    if rotation <= 15 {
        initial.rotate_right(steps * u32::from(rotation) % 64)
    } else {
        initial.rotate_left(steps * u32::from(rotation / 16) % 64)
    }
}

fn low_bits(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

/// Encodes the ciphertext body; the tag that follows stays as it is.
pub(crate) fn encode_low_entropy(body: &[u8], metadata: &Metadata, padding_bit: bool) -> Vec<u8> {
    let source = source_bytes(metadata.low_mode).expect("valid mode");
    let initial = u64::from(metadata.low_mask) << 32 | u64::from(metadata.low_mask);
    let mut encoded = Vec::with_capacity(usize::from(metadata.payload));
    for (index, chunk) in body.chunks(source).enumerate() {
        let mut scratch = [0; CHUNK];
        scratch[CHUNK - chunk.len()..].copy_from_slice(chunk);
        let mask = chunk_mask(initial, metadata.low_rotation, index);
        let data = pdep(low_bits(chunk.len() * 8), mask);
        let mut value = pdep(u64::from_be_bytes(scratch), mask);
        if padding_bit {
            value |= !data;
        }
        encoded.extend_from_slice(&value.to_be_bytes());
    }
    encoded
}

pub(crate) fn decode_low_entropy(encoded: &[u8], metadata: &Metadata) -> Option<Vec<u8>> {
    let source = source_bytes(metadata.low_mode)?;
    let extracted = usize::from(metadata.extracted);
    if encoded.len() != encoded_len(extracted, metadata.low_mode)? {
        return None;
    }
    let initial = u64::from(metadata.low_mask) << 32 | u64::from(metadata.low_mask);
    let mut decoded = Vec::with_capacity(extracted);
    let mut padding_bit = false;
    for (index, chunk) in encoded.chunks(CHUNK).enumerate() {
        let length = source.min(extracted - decoded.len());
        let value = u64::from_be_bytes(chunk.try_into().ok()?);
        let mask = chunk_mask(initial, metadata.low_rotation, index);
        let padding_mask = !pdep(low_bits(length * 8), mask);
        let padding = value & padding_mask;
        if index == 0 {
            padding_bit = match padding {
                0 => false,
                _ if padding == padding_mask => true,
                _ => return None,
            };
        } else if padding != if padding_bit { padding_mask } else { 0 } {
            return None;
        }
        let bytes = pext(value, mask).to_be_bytes();
        decoded.extend_from_slice(&bytes[CHUNK - length..]);
    }
    Some(decoded)
}

/// Random padding of up to `max` bytes, as mieru builds for data segments.
pub(crate) fn data_padding(max: usize) -> Vec<u8> {
    let mut random = rand::rng();
    let mut padding = vec![0; random.random_range(0..=max)];
    random.fill_bytes(&mut padding);
    padding
}

/// Padding for session segments: a printable run or bits that pull the segment's
/// one-bit ratio towards a target, chosen per user.
pub(crate) fn session_padding(max: usize, data: usize, user: &str) -> Vec<u8> {
    let mut random = rand::rng();
    if pattern::fixed_int(2, user) == 0 {
        let run = max.min(24 + pattern::fixed_int(17, "oxidepath-mieru-ascii") as usize);
        let length = random.random_range(run..=max);
        let mut padding = vec![0; length];
        random.fill_bytes(&mut padding);
        let begin = if length > run {
            random.random_range(0..length - run)
        } else {
            0
        };
        to_printable(&mut padding[begin..begin + run]);
        return padding;
    }
    // Random data stands in for the encrypted segment, as in mieru.
    let mut existing = vec![0u8; data];
    random.fill_bytes(&mut existing);
    let ones: usize = existing.iter().map(|byte| byte.count_ones() as usize).sum();
    let zeros = existing.len() * 8 - ones;
    let (lower_is_one, lower) = if ones < zeros {
        (true, ones)
    } else {
        (false, zeros)
    };
    let target = 0.325;
    let min_bits = ((lower as f64 / target) - (existing.len() * 8) as f64).max(0.0) as usize;
    let min_bytes = min_bits.div_ceil(8);
    let length = if min_bytes >= max {
        max
    } else {
        random.random_range(min_bytes..=max)
    };
    let mut padding = vec![if lower_is_one { 0 } else { 0xFF }; length];
    if length == 0 {
        return padding;
    }
    let flips = ((((existing.len() + length) * 8) as f64 * target) as usize)
        .saturating_sub(lower)
        .min(length * 8);
    for _ in 0..flips {
        let bit = random.random_range(0..length * 8);
        if lower_is_one {
            padding[bit / 8] |= 1 << (bit % 8);
        } else {
            padding[bit / 8] &= !(1 << (bit % 8));
        }
    }
    padding
}

/// The uniform padding bit this host uses in low entropy chunks.
pub(crate) fn low_entropy_padding_bit() -> bool {
    pattern::fixed_int(2, "oxidepath-mieru-low-entropy") == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_entropy_matches_the_protocol_example() {
        let mut metadata = Metadata {
            protocol: DATA_CLIENT_TO_SERVER_LOW_ENTROPY,
            low_mode: 1,
            low_mask: 0x0f0f0f0f,
            extracted: 4,
            payload: 8,
            ..Metadata::default()
        };
        let source = [0x12, 0x34, 0x56, 0x78];
        assert_eq!(
            encode_low_entropy(&source, &metadata, false),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        let ones = encode_low_entropy(&source, &metadata, true);
        assert_eq!(ones, [0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8]);
        assert_eq!(decode_low_entropy(&ones, &metadata).unwrap(), source);
        for rotation in [0, 3, 15, 32, 240] {
            for mode in 1..=4 {
                let body: Vec<u8> = (0..=200).collect();
                metadata.prepare_low_entropy(mode, rotation, body.len());
                let encoded = encode_low_entropy(&body, &metadata, rotation % 2 == 0);
                assert_eq!(encoded.len(), usize::from(metadata.payload));
                assert_eq!(decode_low_entropy(&encoded, &metadata).unwrap(), body);
                assert!(metadata.validate_low_entropy().is_ok());
            }
        }
    }

    #[test]
    fn stream_nonces_count_up_and_carry_the_user_hint() {
        let hashed = hash_password("password", "user");
        let key = keys(&hashed)[1];
        let mut sender = Cipher::new(key, "user".into(), None);
        let mut receiver = Cipher::new(key, String::new(), None);
        let mut first = Vec::new();
        sender.seal_stream(&mut first, b"one");
        assert!(hint_matches("user", &first));
        assert_eq!(receiver.open_stream(&first).unwrap(), b"one");
        let mut second = Vec::new();
        sender.seal_stream(&mut second, b"two");
        assert_eq!(second.len(), 3 + TAG);
        assert_eq!(receiver.open_stream(&second).unwrap(), b"two");
    }
}
