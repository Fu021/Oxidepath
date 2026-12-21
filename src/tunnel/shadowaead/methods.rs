//! Shadowsocks methods other than AEAD-2022: AEAD constructions keyed per
//! session, stream ciphers and `none`.
//!
//! The names, key sizes and nonce sizes follow `sing-shadowsocks2`, which mihomo
//! uses for outbounds. Nonces start at zero and are incremented little-endian
//! after every seal or open.

use std::io;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{AesGcm, aead::consts::U12};
use aws_lc_rs::aead::{
    AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce,
    UnboundKey,
};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{AeadInPlace, KeyInit, generic_array::GenericArray};

use super::{
    aez::Aez,
    lea::{Lea128, Lea192, Lea256},
};

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const MAX_KEY: usize = 48;
const MAX_NONCE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Aead {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    ChaCha8Poly1305,
    XChaCha8Poly1305,
    Rabbit128Poly1305,
    Aes128Ccm,
    Aes192Ccm,
    Aes256Ccm,
    Aes128GcmSiv,
    Aes256GcmSiv,
    Aegis128L,
    Aegis256,
    DeoxysII256,
    Ascon128,
    Ascon128a,
    Aez384,
    Lea128Gcm,
    Lea192Gcm,
    Lea256Gcm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stream {
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Rc4Md5,
    ChaCha20Ietf,
    XChaCha20,
    ChaCha20,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Aead(Aead),
    Stream(Stream),
    None,
}

impl Method {
    /// Matches the exact lowercase names `sing-shadowsocks2` registers.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        use Aead::*;
        use Stream::*;
        Some(match name {
            "aes-128-gcm" => Self::Aead(Aes128Gcm),
            "aes-192-gcm" => Self::Aead(Aes192Gcm),
            "aes-256-gcm" => Self::Aead(Aes256Gcm),
            "chacha20-ietf-poly1305" => Self::Aead(ChaCha20Poly1305),
            "xchacha20-ietf-poly1305" => Self::Aead(XChaCha20Poly1305),
            "chacha8-ietf-poly1305" => Self::Aead(ChaCha8Poly1305),
            "xchacha8-ietf-poly1305" => Self::Aead(XChaCha8Poly1305),
            "rabbit128-poly1305" => Self::Aead(Rabbit128Poly1305),
            "aes-128-ccm" => Self::Aead(Aes128Ccm),
            "aes-192-ccm" => Self::Aead(Aes192Ccm),
            "aes-256-ccm" => Self::Aead(Aes256Ccm),
            "aes-128-gcm-siv" => Self::Aead(Aes128GcmSiv),
            "aes-256-gcm-siv" => Self::Aead(Aes256GcmSiv),
            "aegis-128l" => Self::Aead(Aegis128L),
            "aegis-256" => Self::Aead(Aegis256),
            "deoxys-ii-256-128" => Self::Aead(DeoxysII256),
            "ascon128" => Self::Aead(Ascon128),
            "ascon128a" => Self::Aead(Ascon128a),
            "aez-384" => Self::Aead(Aez384),
            "lea-128-gcm" => Self::Aead(Lea128Gcm),
            "lea-192-gcm" => Self::Aead(Lea192Gcm),
            "lea-256-gcm" => Self::Aead(Lea256Gcm),
            "aes-128-ctr" => Self::Stream(Aes128Ctr),
            "aes-192-ctr" => Self::Stream(Aes192Ctr),
            "aes-256-ctr" => Self::Stream(Aes256Ctr),
            "aes-128-cfb" => Self::Stream(Aes128Cfb),
            "aes-192-cfb" => Self::Stream(Aes192Cfb),
            "aes-256-cfb" => Self::Stream(Aes256Cfb),
            "rc4-md5" => Self::Stream(Rc4Md5),
            "chacha20-ietf" => Self::Stream(ChaCha20Ietf),
            "xchacha20" => Self::Stream(XChaCha20),
            "chacha20" => Self::Stream(ChaCha20),
            "none" => Self::None,
            _ => return None,
        })
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aead(aead) => aead.key_len(),
            Self::Stream(stream) => stream.key_len(),
            Self::None => 0,
        }
    }

    /// Bytes sent before the first ciphertext of a stream or packet.
    pub(crate) fn salt_len(self) -> usize {
        match self {
            Self::Aead(aead) => aead.key_len(),
            Self::Stream(stream) => stream.iv_len(),
            Self::None => 0,
        }
    }
}

impl Aead {
    pub(crate) fn key_len(self) -> usize {
        use Aead::*;
        match self {
            Aes128Gcm | Rabbit128Poly1305 | Aes128Ccm | Aes128GcmSiv | Aegis128L | Ascon128
            | Ascon128a | Lea128Gcm => 16,
            Aes192Gcm | Aes192Ccm | Lea192Gcm => 24,
            Aez384 => 48,
            _ => 32,
        }
    }

    fn nonce_len(self) -> usize {
        use Aead::*;
        match self {
            XChaCha20Poly1305 | XChaCha8Poly1305 => 24,
            Rabbit128Poly1305 => 8,
            Aegis128L | Ascon128 | Ascon128a | Aez384 => 16,
            Aegis256 => 32,
            DeoxysII256 => 15,
            _ => 12,
        }
    }
}

impl Stream {
    fn key_len(self) -> usize {
        use Stream::*;
        match self {
            Aes128Ctr | Aes128Cfb | Rc4Md5 => 16,
            Aes192Ctr | Aes192Cfb => 24,
            _ => 32,
        }
    }

    fn iv_len(self) -> usize {
        use Stream::*;
        match self {
            ChaCha20Ietf => 12,
            XChaCha20 => 24,
            ChaCha20 => 8,
            _ => 16,
        }
    }
}

pub(crate) fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Shadowsocks AEAD operation failed",
    )
}

enum Primitive {
    AwsLc(LessSafeKey),
    XChaCha20Poly1305(Box<chacha20poly1305::XChaCha20Poly1305>),
    ChaCha8Poly1305(Box<chacha20poly1305::ChaCha8Poly1305>),
    XChaCha8Poly1305([u8; 32]),
    Rabbit([u8; 16]),
    Aes128Ccm(Box<ccm::Ccm<Aes128, ccm::consts::U16, ccm::consts::U12>>),
    Aes192Ccm(Box<ccm::Ccm<Aes192, ccm::consts::U16, ccm::consts::U12>>),
    Aes256Ccm(Box<ccm::Ccm<Aes256, ccm::consts::U16, ccm::consts::U12>>),
    Aes128GcmSiv(Box<aes_gcm_siv::Aes128GcmSiv>),
    Aes256GcmSiv(Box<aes_gcm_siv::Aes256GcmSiv>),
    Aegis128L([u8; 16]),
    Aegis256([u8; 32]),
    DeoxysII256(Box<deoxys::DeoxysII256>),
    Ascon128(Box<ascon_aead::Ascon128>),
    Ascon128a(Box<ascon_aead::Ascon128a>),
    Aez(Box<Aez>),
    Lea128Gcm(Box<AesGcm<Lea128, U12>>),
    Lea192Gcm(Box<AesGcm<Lea192, U12>>),
    Lea256Gcm(Box<AesGcm<Lea256, U12>>),
}

/// One direction of an AEAD session with its nonce counter.
pub(crate) struct Session {
    primitive: Primitive,
    nonce: [u8; MAX_NONCE],
    nonce_len: usize,
}

fn rust_seal<A: AeadInPlace>(aead: &A, nonce: &[u8], data: &mut [u8]) -> Option<[u8; TAG_LEN]> {
    let tag = aead
        .encrypt_in_place_detached(GenericArray::from_slice(nonce), &[], data)
        .ok()?;
    tag.as_slice().try_into().ok()
}

fn rust_open<A: AeadInPlace>(aead: &A, nonce: &[u8], data: &mut [u8], tag: &[u8]) -> Option<()> {
    aead.decrypt_in_place_detached(
        GenericArray::from_slice(nonce),
        &[],
        data,
        GenericArray::from_slice(tag),
    )
    .ok()
}

/// xchacha8-ietf-poly1305 from `metacubex/chacha`, which derives the subkey
/// with the 20-round HChaCha even though the payload uses ChaCha8.
fn xchacha8(key: &[u8; 32], nonce: &[u8]) -> (chacha20poly1305::ChaCha8Poly1305, [u8; 12]) {
    let subkey = chacha20::hchacha::<chacha20::cipher::consts::U10>(
        key.into(),
        GenericArray::from_slice(&nonce[..16]),
    );
    let mut short = [0u8; 12];
    short[4..].copy_from_slice(&nonce[16..24]);
    (chacha20poly1305::ChaCha8Poly1305::new(&subkey), short)
}

/// rabbit128-poly1305 from `sina-ghaderi/rabaead`: the one-time Poly1305 key is
/// the first 32 keystream bytes, and the payload is encrypted with a fresh
/// keystream from the same key and IV.
fn rabbit_mac(key: &[u8; 16], nonce: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    use poly1305::universal_hash::{KeyInit as _, UniversalHash};

    let mut one_time = [0u8; 32];
    Rabbit::new(key, nonce).apply(&mut one_time);
    let mut mac = poly1305::Poly1305::new(GenericArray::from_slice(&one_time));
    mac.update_padded(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&[lengths.into()]);
    mac.finalize().into()
}

fn rabbit_xor(key: &[u8; 16], nonce: &[u8], data: &mut [u8]) {
    Rabbit::new(key, nonce).apply(data);
}

const RABBIT_A: [u32; 8] = [
    0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d, 0xd34d34d3,
];

/// Rabbit as `sina-ghaderi/rabbitio` implements it, which differs from RFC 4503
/// in the counter step.
struct Rabbit {
    x: [u32; 8],
    c: [u32; 8],
    carry: u32,
    block: [u8; 16],
    used: usize,
}

impl Rabbit {
    fn new(key: &[u8; 16], iv: &[u8]) -> Self {
        let k: [u32; 4] = std::array::from_fn(|i| {
            u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().expect("Rabbit key word"))
        });
        let high = 0xffff_0000;
        let mut rabbit = Self {
            x: [
                k[0],
                k[3] << 16 | k[2] >> 16,
                k[1],
                k[0] << 16 | k[3] >> 16,
                k[2],
                k[1] << 16 | k[0] >> 16,
                k[3],
                k[2] << 16 | k[1] >> 16,
            ],
            c: [
                k[2].rotate_left(16),
                k[0] & high | k[1] & 0xffff,
                k[3].rotate_left(16),
                k[1] & high | k[2] & 0xffff,
                k[0].rotate_left(16),
                k[2] & high | k[3] & 0xffff,
                k[1].rotate_left(16),
                k[3] & high | k[0] & 0xffff,
            ],
            carry: 0,
            block: [0; 16],
            used: 16,
        };
        for _ in 0..4 {
            rabbit.next();
        }
        for j in 0..8 {
            rabbit.c[j] ^= rabbit.x[(j + 4) % 8];
        }
        if iv.len() == 8 {
            let v: [u32; 4] =
                std::array::from_fn(|i| u32::from(u16::from_le_bytes([iv[2 * i], iv[2 * i + 1]])));
            let words = [
                v[1] << 16 | v[0],
                v[3] << 16 | v[1],
                v[3] << 16 | v[2],
                v[2] << 16 | v[0],
            ];
            for j in 0..8 {
                rabbit.c[j] ^= words[j % 4];
            }
            for _ in 0..4 {
                rabbit.next();
            }
        }
        rabbit
    }

    fn next(&mut self) {
        // `r.carry, r.cbit[i] = bits.Sub32(a, c, carry)` stores the difference
        // as the next borrow and the borrow bit as the counter.
        for (counter, constant) in self.c.iter_mut().zip(RABBIT_A) {
            let difference = constant.wrapping_sub(*counter).wrapping_sub(self.carry);
            let borrow = ((!constant & *counter) | (!(constant ^ *counter) & difference)) >> 31;
            self.carry = difference;
            *counter = borrow;
        }
        let g: [u32; 8] = std::array::from_fn(|i| {
            let sum = u64::from(self.x[i].wrapping_add(self.c[i]));
            let square = sum * sum;
            (square >> 32) as u32 ^ square as u32
        });
        for j in 0..8 {
            let (previous, before) = (g[(j + 7) % 8], g[(j + 6) % 8]);
            self.x[j] = if j % 2 == 0 {
                g[j].wrapping_add(previous.rotate_left(16))
                    .wrapping_add(before.rotate_left(16))
            } else {
                g[j].wrapping_add(previous.rotate_left(8))
                    .wrapping_add(before)
            };
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.used == 16 {
                self.next();
                let x = &self.x;
                let words = [
                    x[0] ^ (x[5] >> 16 | x[3] << 16),
                    x[2] ^ (x[7] >> 16 | x[5] << 16),
                    x[4] ^ (x[1] >> 16 | x[7] << 16),
                    x[6] ^ (x[3] >> 16 | x[1] << 16),
                ];
                for (chunk, word) in self.block.chunks_exact_mut(4).zip(words) {
                    chunk.copy_from_slice(&word.to_le_bytes());
                }
                self.used = 0;
            }
            *byte ^= self.block[self.used];
            self.used += 1;
        }
    }
}

impl Session {
    pub(crate) fn new(aead: Aead, key: &[u8]) -> io::Result<Self> {
        let invalid = |_| crypto_error();
        let primitive = match aead {
            Aead::Aes128Gcm | Aead::Aes192Gcm | Aead::Aes256Gcm | Aead::ChaCha20Poly1305 => {
                let algorithm: &'static Algorithm = match aead {
                    Aead::Aes128Gcm => &AES_128_GCM,
                    Aead::Aes192Gcm => &AES_192_GCM,
                    Aead::Aes256Gcm => &AES_256_GCM,
                    _ => &CHACHA20_POLY1305,
                };
                Primitive::AwsLc(LessSafeKey::new(
                    UnboundKey::new(algorithm, key).map_err(|_| crypto_error())?,
                ))
            }
            Aead::XChaCha20Poly1305 => Primitive::XChaCha20Poly1305(Box::new(
                chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::ChaCha8Poly1305 => Primitive::ChaCha8Poly1305(Box::new(
                chacha20poly1305::ChaCha8Poly1305::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::XChaCha8Poly1305 => {
                Primitive::XChaCha8Poly1305(key.try_into().map_err(|_| crypto_error())?)
            }
            Aead::Rabbit128Poly1305 => {
                Primitive::Rabbit(key.try_into().map_err(|_| crypto_error())?)
            }
            Aead::Aes128Ccm => {
                Primitive::Aes128Ccm(Box::new(ccm::Ccm::new_from_slice(key).map_err(invalid)?))
            }
            Aead::Aes192Ccm => {
                Primitive::Aes192Ccm(Box::new(ccm::Ccm::new_from_slice(key).map_err(invalid)?))
            }
            Aead::Aes256Ccm => {
                Primitive::Aes256Ccm(Box::new(ccm::Ccm::new_from_slice(key).map_err(invalid)?))
            }
            Aead::Aes128GcmSiv => Primitive::Aes128GcmSiv(Box::new(
                aes_gcm_siv::Aes128GcmSiv::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::Aes256GcmSiv => Primitive::Aes256GcmSiv(Box::new(
                aes_gcm_siv::Aes256GcmSiv::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::Aegis128L => Primitive::Aegis128L(key.try_into().map_err(|_| crypto_error())?),
            Aead::Aegis256 => Primitive::Aegis256(key.try_into().map_err(|_| crypto_error())?),
            Aead::DeoxysII256 => Primitive::DeoxysII256(Box::new(
                deoxys::DeoxysII256::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::Ascon128 => Primitive::Ascon128(Box::new(
                ascon_aead::Ascon128::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::Ascon128a => Primitive::Ascon128a(Box::new(
                ascon_aead::Ascon128a::new_from_slice(key).map_err(invalid)?,
            )),
            Aead::Aez384 => Primitive::Aez(Box::new(Aez::new(
                key.try_into().map_err(|_| crypto_error())?,
            ))),
            Aead::Lea128Gcm => {
                Primitive::Lea128Gcm(Box::new(AesGcm::new_from_slice(key).map_err(invalid)?))
            }
            Aead::Lea192Gcm => {
                Primitive::Lea192Gcm(Box::new(AesGcm::new_from_slice(key).map_err(invalid)?))
            }
            Aead::Lea256Gcm => {
                Primitive::Lea256Gcm(Box::new(AesGcm::new_from_slice(key).map_err(invalid)?))
            }
        };
        Ok(Self {
            primitive,
            nonce: [0; MAX_NONCE],
            nonce_len: aead.nonce_len(),
        })
    }

    fn advance(&mut self) {
        for byte in &mut self.nonce[..self.nonce_len] {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    /// Encrypts `data` in place and returns its tag.
    pub(crate) fn seal(&mut self, data: &mut [u8]) -> io::Result<[u8; TAG_LEN]> {
        let nonce = &self.nonce[..self.nonce_len];
        let tag = match &self.primitive {
            Primitive::AwsLc(key) => key
                .seal_in_place_separate_tag(
                    Nonce::try_assume_unique_for_key(nonce).map_err(|_| crypto_error())?,
                    Aad::empty(),
                    data,
                )
                .ok()
                .and_then(|tag| tag.as_ref().try_into().ok()),
            Primitive::XChaCha20Poly1305(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::ChaCha8Poly1305(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::XChaCha8Poly1305(key) => {
                let (aead, nonce) = xchacha8(key, nonce);
                rust_seal(&aead, &nonce, data)
            }
            Primitive::Rabbit(key) => {
                rabbit_xor(key, nonce, data);
                Some(rabbit_mac(key, nonce, data))
            }
            Primitive::Aes128Ccm(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aes192Ccm(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aes256Ccm(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aes128GcmSiv(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aes256GcmSiv(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aegis128L(key) => Some(
                aegis::aegis128l::Aegis128L::<TAG_LEN>::new(key, nonce.try_into().unwrap())
                    .encrypt_in_place(data, &[]),
            ),
            Primitive::Aegis256(key) => Some(
                aegis::aegis256::Aegis256::<TAG_LEN>::new(key, nonce.try_into().unwrap())
                    .encrypt_in_place(data, &[]),
            ),
            Primitive::DeoxysII256(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Ascon128(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Ascon128a(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Aez(aez) => Some(aez.seal(nonce, data)),
            Primitive::Lea128Gcm(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Lea192Gcm(aead) => rust_seal(aead.as_ref(), nonce, data),
            Primitive::Lea256Gcm(aead) => rust_seal(aead.as_ref(), nonce, data),
        }
        .ok_or_else(crypto_error)?;
        self.advance();
        Ok(tag)
    }

    /// Decrypts `data`, a ciphertext followed by its tag, and returns the plaintext.
    pub(crate) fn open<'a>(&mut self, data: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let length = data.len().checked_sub(TAG_LEN).ok_or_else(crypto_error)?;
        let nonce = &self.nonce[..self.nonce_len];
        match &self.primitive {
            Primitive::AwsLc(key) => {
                let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| crypto_error())?;
                key.open_in_place(nonce, Aad::empty(), data)
                    .map_err(|_| crypto_error())?;
                self.advance();
                return Ok(&mut data[..length]);
            }
            Primitive::Aez(aez) => {
                if !aez.open(nonce, data) {
                    return Err(crypto_error());
                }
                self.advance();
                return Ok(&mut data[..length]);
            }
            _ => {}
        }
        let (ciphertext, tag) = data.split_at_mut(length);
        let opened = match &self.primitive {
            Primitive::AwsLc(_) | Primitive::Aez(_) => unreachable!("opened above"),
            Primitive::XChaCha20Poly1305(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::ChaCha8Poly1305(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::XChaCha8Poly1305(key) => {
                let (aead, nonce) = xchacha8(key, nonce);
                rust_open(&aead, &nonce, ciphertext, tag)
            }
            Primitive::Rabbit(key) => {
                let expected = rabbit_mac(key, nonce, ciphertext);
                bool::from(subtle::ConstantTimeEq::ct_eq(expected.as_slice(), &*tag)).then(|| {
                    rabbit_xor(key, nonce, ciphertext);
                })
            }
            Primitive::Aes128Ccm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Aes192Ccm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Aes256Ccm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Aes128GcmSiv(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Aes256GcmSiv(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Aegis128L(key) => {
                aegis::aegis128l::Aegis128L::<TAG_LEN>::new(key, nonce.try_into().unwrap())
                    .decrypt_in_place(ciphertext, (&*tag).try_into().unwrap(), &[])
                    .ok()
            }
            Primitive::Aegis256(key) => {
                aegis::aegis256::Aegis256::<TAG_LEN>::new(key, nonce.try_into().unwrap())
                    .decrypt_in_place(ciphertext, (&*tag).try_into().unwrap(), &[])
                    .ok()
            }
            Primitive::DeoxysII256(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Ascon128(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Ascon128a(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Lea128Gcm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Lea192Gcm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
            Primitive::Lea256Gcm(aead) => rust_open(aead.as_ref(), nonce, ciphertext, tag),
        };
        opened.ok_or_else(crypto_error)?;
        self.advance();
        Ok(&mut data[..length])
    }
}

type Ctr<C> = ctr::Ctr128BE<C>;

/// Keystream state for one direction of a stream-cipher connection or packet.
pub(crate) enum Keystream {
    Aes128Ctr(Box<Ctr<Aes128>>),
    Aes192Ctr(Box<Ctr<Aes192>>),
    Aes256Ctr(Box<Ctr<Aes256>>),
    Aes128CfbEncrypt(Box<cfb_mode::BufEncryptor<Aes128>>),
    Aes192CfbEncrypt(Box<cfb_mode::BufEncryptor<Aes192>>),
    Aes256CfbEncrypt(Box<cfb_mode::BufEncryptor<Aes256>>),
    Aes128CfbDecrypt(Box<cfb_mode::BufDecryptor<Aes128>>),
    Aes192CfbDecrypt(Box<cfb_mode::BufDecryptor<Aes192>>),
    Aes256CfbDecrypt(Box<cfb_mode::BufDecryptor<Aes256>>),
    Rc4(Box<Rc4>),
    ChaCha20Ietf(Box<chacha20::ChaCha20>),
    XChaCha20(Box<chacha20::XChaCha20>),
    ChaCha20(Box<chacha20::ChaCha20Legacy>),
}

impl Keystream {
    pub(crate) fn new(stream: Stream, key: &[u8], iv: &[u8], encrypt: bool) -> io::Result<Self> {
        let invalid = |_| crypto_error();
        Ok(match (stream, encrypt) {
            (Stream::Aes128Ctr, _) => {
                Self::Aes128Ctr(Box::new(Ctr::new_from_slices(key, iv).map_err(invalid)?))
            }
            (Stream::Aes192Ctr, _) => {
                Self::Aes192Ctr(Box::new(Ctr::new_from_slices(key, iv).map_err(invalid)?))
            }
            (Stream::Aes256Ctr, _) => {
                Self::Aes256Ctr(Box::new(Ctr::new_from_slices(key, iv).map_err(invalid)?))
            }
            (Stream::Aes128Cfb, true) => Self::Aes128CfbEncrypt(Box::new(
                cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Aes192Cfb, true) => Self::Aes192CfbEncrypt(Box::new(
                cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Aes256Cfb, true) => Self::Aes256CfbEncrypt(Box::new(
                cfb_mode::BufEncryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Aes128Cfb, false) => Self::Aes128CfbDecrypt(Box::new(
                cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Aes192Cfb, false) => Self::Aes192CfbDecrypt(Box::new(
                cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Aes256Cfb, false) => Self::Aes256CfbDecrypt(Box::new(
                cfb_mode::BufDecryptor::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::Rc4Md5, _) => {
                let mut context = md5::Context::new();
                context.consume(key);
                context.consume(iv);
                Self::Rc4(Box::new(Rc4::new(&context.finalize().0)))
            }
            (Stream::ChaCha20Ietf, _) => Self::ChaCha20Ietf(Box::new(
                chacha20::ChaCha20::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::XChaCha20, _) => Self::XChaCha20(Box::new(
                chacha20::XChaCha20::new_from_slices(key, iv).map_err(invalid)?,
            )),
            (Stream::ChaCha20, _) => Self::ChaCha20(Box::new(
                chacha20::ChaCha20Legacy::new_from_slices(key, iv).map_err(invalid)?,
            )),
        })
    }

    pub(crate) fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Ctr(stream) => stream.apply_keystream(data),
            Self::Aes192Ctr(stream) => stream.apply_keystream(data),
            Self::Aes256Ctr(stream) => stream.apply_keystream(data),
            Self::Aes128CfbEncrypt(stream) => stream.encrypt(data),
            Self::Aes192CfbEncrypt(stream) => stream.encrypt(data),
            Self::Aes256CfbEncrypt(stream) => stream.encrypt(data),
            Self::Aes128CfbDecrypt(stream) => stream.decrypt(data),
            Self::Aes192CfbDecrypt(stream) => stream.decrypt(data),
            Self::Aes256CfbDecrypt(stream) => stream.decrypt(data),
            Self::Rc4(stream) => stream.apply(data),
            // Like the reference, the 32-bit IETF counter is not limited.
            Self::ChaCha20Ietf(stream) => {
                let _ = stream.try_apply_keystream(data);
            }
            Self::XChaCha20(stream) => stream.apply_keystream(data),
            Self::ChaCha20(stream) => stream.apply_keystream(data),
        }
    }
}

pub(crate) struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut state = [0u8; 256];
        for (index, value) in state.iter_mut().enumerate() {
            *value = index as u8;
        }
        let mut j = 0u8;
        for index in 0..256 {
            j = j
                .wrapping_add(state[index])
                .wrapping_add(key[index % key.len()]);
            state.swap(index, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.state[usize::from(self.i)]);
            self.state.swap(usize::from(self.i), usize::from(self.j));
            let index =
                self.state[usize::from(self.i)].wrapping_add(self.state[usize::from(self.j)]);
            *byte ^= self.state[usize::from(index)];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{rabbit_mac, rabbit_xor, rust_seal, xchacha8};

    fn pattern(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 7) as u8).wrapping_add(seed))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Produced by `rabaead.NewAEAD` and `chacha.NewXChaCha8IETFPoly1305`.
    #[test]
    fn nonstandard_constructions_match_reference() {
        let key: [u8; 16] = pattern(16, 4).try_into().unwrap();
        let nonce = pattern(8, 6);
        let mut data = pattern(50, 1);
        rabbit_xor(&key, &nonce, &mut data);
        let tag = rabbit_mac(&key, &nonce, &data);
        data.extend_from_slice(&tag);
        assert_eq!(
            hex(&data),
            "993cabe25705fd64e4e06370d6eacd6cfd50b34cf7ab71d2dab1339cbb5c6d97ac580f3dddebdf56a957a607b4560868a9ae8d4723500e3358804f4c92cdeafb3597"
        );

        let key: [u8; 32] = pattern(32, 2).try_into().unwrap();
        let (aead, nonce) = xchacha8(&key, &pattern(24, 3));
        let mut data = pattern(50, 1);
        let tag = rust_seal(&aead, &nonce, &mut data).unwrap();
        data.extend_from_slice(&tag);
        assert_eq!(
            hex(&data),
            "eb0b08bdaa99f4b1048f9637166359b1e2b549aac7735231acb99361c3090b445300360ae33abe2a375403456e0a8bea8cb0af16bdc00a999838b46c943396c09d96"
        );
    }
}
