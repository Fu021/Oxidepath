use std::{
    io,
    time::{Duration, Instant},
};

use argon2::{Algorithm as Kdf, Argon2, Params, Version};
use aws_lc_rs::{
    aead::{
        AES_128_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, MAX_TAG_LEN, Nonce, UnboundKey,
    },
    rand,
};
use tokio_util::{
    bytes::{Buf, Bytes, BytesMut},
    codec::{Decoder, Encoder},
};

use super::profile::Profile;

pub(super) const PACKET_LIMIT: usize = 0x3fff;
const SALT_LEN: usize = 16;
const LEGACY_HEADER_LEN: usize = 2;
const HEADER_LEN: usize = 7;
const V4_SEGMENT: usize = 1460 - HEADER_LEN - 2 * MAX_TAG_LEN;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    LegacyChaCha20,
    LegacyAes128,
    V4,
    V6,
    V6Unshaped,
    V6Raw,
}

impl Mode {
    fn aead(self) -> Option<&'static Algorithm> {
        match self {
            Self::LegacyChaCha20 => Some(&CHACHA20_POLY1305),
            Self::LegacyAes128 | Self::V4 | Self::V6 | Self::V6Unshaped => Some(&AES_128_GCM),
            Self::V6Raw => None,
        }
    }

    fn legacy(self) -> bool {
        matches!(self, Self::LegacyChaCha20 | Self::LegacyAes128)
    }

    fn tag_len(self) -> usize {
        self.aead().map_or(0, Algorithm::tag_len)
    }

    fn record_limit(self) -> usize {
        match self {
            Self::V6 | Self::V6Unshaped | Self::V6Raw => usize::from(u16::MAX),
            _ => PACKET_LIMIT,
        }
    }
}

struct Session {
    key: LessSafeKey,
    counter: u128,
}

impl Session {
    fn new(algorithm: &'static Algorithm, psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let params =
            Params::new(8, 3, 1, Some(32)).map_err(|_| invalid("invalid Snell KDF parameters"))?;
        let mut key = [0; 32];
        Argon2::new(Kdf::Argon2id, Version::V0x13, params)
            .hash_password_into(psk, salt, &mut key)
            .map_err(|_| invalid("Snell key derivation failed"))?;
        Ok(Self {
            key: LessSafeKey::new(
                UnboundKey::new(algorithm, &key[..algorithm.key_len()])
                    .map_err(|_| invalid("invalid Snell key"))?,
            ),
            counter: 0,
        })
    }

    fn nonce(&mut self) -> io::Result<Nonce> {
        if self.counter >= 1 << 96 {
            return Err(invalid("Snell nonce exhausted"));
        }
        let value = self.counter.to_le_bytes();
        self.counter += 1;
        Nonce::try_assume_unique_for_key(&value[..12]).map_err(|_| invalid("invalid Snell nonce"))
    }

    fn open(&mut self, frame: &mut BytesMut, associated: &[u8]) -> io::Result<()> {
        let nonce = self.nonce()?;
        let length = self
            .key
            .open_in_place(nonce, Aad::from(associated), frame)
            .map_err(|_| invalid("Snell record authentication failed"))?
            .len();
        frame.truncate(length);
        Ok(())
    }

    fn seal(
        &mut self,
        frame: &mut BytesMut,
        associated_start: usize,
        offset: usize,
    ) -> io::Result<()> {
        let nonce = self.nonce()?;
        let (associated, plaintext) =
            frame[associated_start..].split_at_mut(offset - associated_start);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(associated), plaintext)
            .map_err(|_| invalid("Snell record encryption failed"))?;
        frame.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

struct Body {
    padding: usize,
    payload: usize,
}

pub(super) struct Codec {
    mode: Mode,
    psk: Bytes,
    reader: Option<Session>,
    body: Option<Body>,
    writer: Option<Session>,
    profile: Option<Profile>,
    read_sequence: u32,
    write_sequence: u32,
    chunk: usize,
    v4_padding: usize,
    v4_chunk: usize,
    last_write: Option<Instant>,
}

impl Codec {
    pub fn new(mode: Mode, psk: Bytes) -> Self {
        let profile = matches!(mode, Mode::V6).then(|| Profile::new(&psk));
        Self {
            mode,
            psk,
            reader: None,
            body: None,
            writer: None,
            profile,
            read_sequence: 0,
            write_sequence: 0,
            chunk: 0,
            v4_padding: 0,
            v4_chunk: 0,
            last_write: None,
        }
    }

    pub fn stream_limit(&mut self, now: Instant) -> usize {
        if let Some(profile) = &self.profile {
            let idle = self.last_write.replace(now).is_some_and(|previous| {
                now.duration_since(previous).as_secs() > profile.idle_reset()
            });
            return profile.chunk_limit(self.write_sequence, &mut self.chunk, idle);
        }
        if !matches!(self.mode, Mode::V4) {
            return self.mode.record_limit();
        }
        let limit = match self.last_write.replace(now) {
            None => {
                self.v4_padding = ::rand::random_range(256..512);
                V4_SEGMENT - SALT_LEN - self.v4_padding
            }
            Some(previous) if now.duration_since(previous) > Duration::from_secs(30) => V4_SEGMENT,
            Some(_) => self.v4_chunk,
        };
        self.v4_chunk = (limit + V4_SEGMENT).min(PACKET_LIMIT);
        limit
    }

    fn parse_header(&self, header: &[u8]) -> io::Result<Body> {
        if self.mode.legacy() {
            let payload = usize::from(u16::from_be_bytes([header[0], header[1]])) & PACKET_LIMIT;
            return Ok(Body {
                padding: 0,
                payload,
            });
        }
        if header[0] != 4 || !matches!(self.mode, Mode::V4 | Mode::V6) && header[1..3] != [0, 0] {
            return Err(invalid("invalid Snell record header"));
        }
        let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let payload = usize::from(u16::from_be_bytes([header[5], header[6]]));
        if payload > self.mode.record_limit()
            || matches!(self.mode, Mode::V4)
                && (padding > PACKET_LIMIT || padding != 0 && payload == 0)
            || matches!(self.mode, Mode::V6Unshaped | Mode::V6Raw) && padding != 0
        {
            return Err(invalid("invalid Snell record length"));
        }
        Ok(Body { padding, payload })
    }
}

impl Decoder for Codec {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if let Some(algorithm) = self.mode.aead()
            && self.reader.is_none()
        {
            let salt_length = self
                .profile
                .as_ref()
                .map_or(SALT_LEN, |profile| profile.salt_length);
            let Some(block) = input.get(..salt_length) else {
                return Ok(None);
            };
            let salt = self.profile.as_ref().map_or_else(
                || <[u8; SALT_LEN]>::try_from(block).unwrap(),
                |profile| profile.read_salt(block),
            );
            self.reader = Some(Session::new(algorithm, &self.psk, &salt)?);
            input.advance(salt_length);
        }
        if self.body.is_none() {
            let header_len = if self.mode.legacy() {
                LEGACY_HEADER_LEN
            } else {
                HEADER_LEN
            };
            let prefix_len = self
                .profile
                .as_ref()
                .map_or(0, |profile| profile.prefix_length(self.read_sequence));
            let wire_len = prefix_len + header_len + self.mode.tag_len();
            if input.len() < wire_len {
                return Ok(None);
            }
            let prefix = input.split_to(prefix_len);
            let mut header = input.split_to(wire_len - prefix_len);
            if let Some(reader) = &mut self.reader {
                reader.open(&mut header, &prefix)?;
            }
            let body = self.parse_header(&header)?;
            self.body = Some(body);
        }
        let body = self.body.as_ref().unwrap();
        let length = body.padding
            + body.payload
            + if body.payload == 0 {
                0
            } else {
                self.mode.tag_len()
            };
        if input.len() < length {
            return Ok(None);
        }
        let mut frame = input.split_to(length);
        let (padding, payload) = frame.split_at_mut(body.padding);
        if let Some(profile) = &self.profile {
            profile.mix_payload(self.read_sequence, padding, payload);
        } else if matches!(self.mode, Mode::V4) {
            swap_v4_padding(padding, payload);
        }
        let padding = frame.split_to(body.padding);
        if body.payload == 0 {
            self.read_sequence = self.read_sequence.wrapping_add(1);
            self.body = None;
            return Ok(Some(Bytes::new()));
        }
        if let Some(reader) = &mut self.reader {
            reader.open(
                &mut frame,
                if self.profile.is_some() {
                    &padding
                } else {
                    &[]
                },
            )?;
        }
        self.read_sequence = self.read_sequence.wrapping_add(1);
        self.body = None;
        Ok(Some(frame.freeze()))
    }

    fn decode_eof(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let record = self.decode(input)?;
        if record.is_none() && (!input.is_empty() || self.body.is_some()) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(record)
    }
}

impl<T: AsRef<[u8]>> Encoder<T> for Codec {
    type Error = io::Error;

    fn encode(&mut self, payload: T, output: &mut BytesMut) -> io::Result<()> {
        let payload = payload.as_ref();
        let length = payload.len();
        if length > self.mode.record_limit() {
            return Err(invalid("Snell record payload too large"));
        }
        let mut padding = 0;
        let first = self.writer.is_none();
        if let Some(algorithm) = self.mode.aead()
            && first
        {
            let mut salt = [0; SALT_LEN];
            rand::fill(&mut salt).map_err(io::Error::other)?;
            self.writer = Some(Session::new(algorithm, &self.psk, &salt)?);
            if let Some(profile) = &self.profile {
                let start = output.len();
                output.resize(start + profile.salt_length, 0);
                let block = &mut output[start..];
                profile.padding(u32::MAX, block);
                profile.write_salt(&salt, block);
            } else {
                output.extend_from_slice(&salt);
            }
            if length != 0 && matches!(self.mode, Mode::V4) {
                padding = self.v4_padding;
            }
        }
        let prefix_len = self
            .profile
            .as_ref()
            .map_or(0, |profile| profile.prefix_length(self.write_sequence));
        let prefix_start = output.len();
        output.resize(prefix_start + prefix_len, 0);
        if let Some(profile) = &self.profile {
            profile.padding(self.write_sequence, &mut output[prefix_start..]);
            padding = profile.padding_length(self.write_sequence, length, prefix_len, first);
        }
        let start = output.len();
        let size = (length as u16).to_be_bytes();
        if self.mode.legacy() {
            output.extend_from_slice(&size);
        } else {
            let padding_len = (padding as u16).to_be_bytes();
            output.extend_from_slice(&[4, 0, 0, padding_len[0], padding_len[1], size[0], size[1]]);
        }
        if let Some(writer) = &mut self.writer {
            writer.seal(output, prefix_start, start)?;
        }
        if length == 0 {
            if let Some(profile) = &self.profile {
                let start = output.len();
                output.resize(start + padding, 0);
                profile.padding(self.write_sequence, &mut output[start..]);
            }
            self.write_sequence = self.write_sequence.wrapping_add(1);
            return Ok(());
        }
        let padding_start = output.len();
        let payload_start = padding_start + padding;
        output.resize(payload_start, 0);
        if let Some(profile) = &self.profile {
            profile.padding(
                self.write_sequence,
                &mut output[padding_start..payload_start],
            );
        }
        output.extend_from_slice(payload);
        if let Some(writer) = &mut self.writer {
            let associated_start = if self.profile.is_some() {
                padding_start
            } else {
                payload_start
            };
            writer.seal(output, associated_start, payload_start)?;
        }
        if let Some(profile) = &self.profile {
            let (padding, payload) = output[padding_start..].split_at_mut(padding);
            profile.mix_payload(self.write_sequence, padding, payload);
        } else if padding != 0 {
            let (padding, payload) = output[padding_start..].split_at_mut(padding);
            fill_v4_padding(padding, payload)?;
            swap_v4_padding(padding, payload);
        }
        self.write_sequence = self.write_sequence.wrapping_add(1);
        Ok(())
    }
}

fn swap_v4_padding(padding: &mut [u8], payload: &mut [u8]) {
    for (pad, byte) in padding.iter_mut().zip(payload).step_by(2) {
        std::mem::swap(pad, byte);
    }
}

fn fill_v4_padding(padding: &mut [u8], payload: &[u8]) -> io::Result<()> {
    use ::rand::seq::SliceRandom;

    let ones: u32 = payload
        .chunks_exact(4)
        .flatten()
        .map(|byte| byte.count_ones())
        .sum();
    let zeros = 8 * payload.len() - ones as usize;
    let ratio = f64::from(ones) / zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        return rand::fill(padding).map_err(io::Error::other);
    }
    let base = if ratio > 1.0 { 0.4 } else { 1.6 };
    let target = base + ::rand::random_range(0.0..0.1);
    let bits = 8 * padding.len();
    let required =
        ((bits + 8 * payload.len()) as f64 * target / (target + 1.0) - f64::from(ones)) as isize;
    if required < 0 || required as usize > bits {
        return rand::fill(padding).map_err(io::Error::other);
    }
    let mut flags = vec![false; bits];
    flags[..required as usize].fill(true);
    flags.shuffle(&mut ::rand::rng());
    for (byte, flags) in padding.iter_mut().zip(flags.chunks_exact(8)) {
        *byte = flags
            .iter()
            .enumerate()
            .fold(0, |value, (bit, flag)| value | (u8::from(*flag) << bit));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
