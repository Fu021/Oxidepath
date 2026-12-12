//! KcpTun packet protection. Legacy modes include a random 16-byte prefix and
//! IEEE CRC32. The AEAD variant has its own explicit nonce and tag instead.
use std::{io, num::NonZeroU32};

use aes::cipher::BlockEncrypt;
use aws_lc_rs::{aead, pbkdf2};
use des::cipher::{BlockCipherEncrypt, KeyInit};
use rand::RngCore;
use salsa20::cipher::{KeyIvInit, StreamCipher};

const IV: [u8; 16] = [
    167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107,
];

type Encrypt = Box<dyn Fn(&mut [u8; 16]) + Send + Sync>;

pub(super) enum Cipher {
    Null,
    Gcm(Box<aead::LessSafeKey>),
    None,
    Xor(Box<[u8; 1500]>),
    Salsa([u8; 32]),
    Cfb(usize, Encrypt),
}

fn derive(key: &[u8], salt: &[u8], rounds: u32, output: &mut [u8]) {
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(rounds).unwrap(),
        salt,
        key,
        output,
    );
}

impl Cipher {
    pub(super) fn new(name: &str, pass: &str) -> io::Result<Self> {
        if name == "null" {
            return Ok(Self::Null);
        }
        if name == "none" {
            return Ok(Self::None);
        }
        let mut key = [0; 32];
        derive(pass.as_bytes(), b"kcp-go", 4096, &mut key);
        macro_rules! block {
            ($ty:ty,$n:literal,$size:literal) => {{
                let cipher = <$ty>::new_from_slice(&key[..$n]).map_err(io::Error::other)?;
                Self::Cfb(
                    $size,
                    Box::new(move |buf| {
                        let block: &mut [u8; $size] = (&mut buf[..$size]).try_into().unwrap();
                        cipher.encrypt_block(block.into());
                    }),
                )
            }};
        }
        macro_rules! aes {
            ($ty:ty,$n:literal) => {{
                let cipher = <$ty as aes::cipher::KeyInit>::new_from_slice(&key[..$n])
                    .map_err(io::Error::other)?;
                Self::Cfb(16, Box::new(move |buf| cipher.encrypt_block(buf.into())))
            }};
        }
        Ok(match name {
            "xor" => {
                let mut table = Box::new([0; 1500]);
                derive(&key, b"sH3CIVoF#rWLtJo6", 32, table.as_mut());
                Self::Xor(table)
            }
            "salsa20" => Self::Salsa(key),
            "aes-128-gcm" => {
                let key = aead::UnboundKey::new(&aead::AES_128_GCM, &key[..16])
                    .map_err(io::Error::other)?;
                Self::Gcm(Box::new(aead::LessSafeKey::new(key)))
            }
            "tea" | "xtea" => {
                let words = std::array::from_fn(|i| {
                    u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap())
                });
                let extended = name == "xtea";
                Self::Cfb(8, Box::new(move |buf| tea(buf, words, extended)))
            }
            "cast5" => block!(cast5::Cast5, 16, 8),
            "blowfish" => block!(blowfish::Blowfish, 32, 8),
            "twofish" => block!(twofish::Twofish, 32, 16),
            "3des" => block!(des::TdesEde3, 24, 8),
            "aes-128" => aes!(aes::Aes128, 16),
            "aes-192" => aes!(aes::Aes192, 24),
            _ => aes!(aes::Aes256, 32),
        })
    }

    pub(super) fn overhead(&self) -> usize {
        match self {
            Self::Null => 0,
            Self::Gcm(_) => 28,
            _ => 20,
        }
    }

    fn transform(&self, data: &mut [u8], decrypt: bool) {
        match self {
            Self::Cfb(width, encrypt) => {
                let mut state = IV;
                for block in data.chunks_mut(*width) {
                    encrypt(&mut state);
                    for (value, mask) in block.iter_mut().zip(&mut state) {
                        let input = *value;
                        *value ^= *mask;
                        *mask = if decrypt { input } else { *value };
                    }
                }
            }
            Self::Salsa(key) => {
                let (nonce, payload) = data.split_at_mut(8);
                let mut stream = salsa20::Salsa20::new(key.into(), (&*nonce).try_into().unwrap());
                stream.apply_keystream(payload);
            }
            Self::Xor(table) => {
                for (byte, mask) in data.iter_mut().zip(table.iter()) {
                    *byte ^= mask;
                }
            }
            Self::None => {}
            Self::Gcm(_) | Self::Null => unreachable!(),
        }
    }

    pub(super) fn seal(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut data = Vec::with_capacity(payload.len() + self.overhead());
        match self {
            Self::Null => data.extend_from_slice(payload),
            Self::Gcm(key) => {
                let nonce = rand::random::<[u8; 12]>();
                data.extend_from_slice(&nonce);
                data.extend_from_slice(payload);
                let tag = key
                    .seal_in_place_separate_tag(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::empty(),
                        &mut data[12..],
                    )
                    .map_err(io::Error::other)?;
                data.extend_from_slice(tag.as_ref());
            }
            _ => {
                data.resize(16, 0);
                rand::rng().fill_bytes(&mut data);
                data.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
                data.extend_from_slice(payload);
                self.transform(&mut data, false);
            }
        }
        Ok(data)
    }

    pub(super) fn open<'a>(&self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if packet.len() > 1500 || packet.len() < self.overhead() {
            return None;
        }
        match self {
            Self::Null => Some(packet),
            Self::Gcm(key) => {
                let (nonce, sealed) = packet.split_at_mut(12);
                let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
                Some(key.open_in_place(nonce, aead::Aad::empty(), sealed).ok()?)
            }
            _ => {
                self.transform(packet, true);
                (packet[16..20] == crc32fast::hash(&packet[20..]).to_le_bytes())
                    .then_some(&packet[20..])
            }
        }
    }
}

// The reference uses 16 half-rounds for TEA and the full 64 for XTEA.
fn tea(buf: &mut [u8; 16], key: [u32; 4], extended: bool) {
    use std::num::Wrapping as W;
    let [mut a, mut b] = [0, 4].map(|i| W(u32::from_be_bytes(buf[i..i + 4].try_into().unwrap())));
    let k = key.map(W);
    let mut sum = W(0u32);
    let delta = W(0x9e3779b9u32);
    if extended {
        for _ in 0..32 {
            a += (((b << 4) ^ (b >> 5)) + b) ^ (sum + k[(sum.0 & 3) as usize]);
            sum += delta;
            b += (((a << 4) ^ (a >> 5)) + a) ^ (sum + k[((sum.0 >> 11) & 3) as usize]);
        }
    } else {
        for _ in 0..8 {
            sum += delta;
            a += ((b << 4) + k[0]) ^ (b + sum) ^ ((b >> 5) + k[1]);
            b += ((a << 4) + k[2]) ^ (a + sum) ^ ((a >> 5) + k[3]);
        }
    }
    buf[..4].copy_from_slice(&a.0.to_be_bytes());
    buf[4..8].copy_from_slice(&b.0.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupted_packets_do_not_enter_kcp() {
        for name in [
            "aes",
            "aes-128",
            "aes-192",
            "aes-128-gcm",
            "none",
            "xor",
            "salsa20",
            "twofish",
            "blowfish",
            "cast5",
            "tea",
            "xtea",
            "3des",
        ] {
            let cipher = Cipher::new(name, "test").unwrap();
            for length in [24, 29, 1300] {
                let payload = vec![0x5a; length];
                let mut wire = cipher.seal(&payload).unwrap();
                assert_eq!(wire.len(), length + cipher.overhead());
                assert_eq!(cipher.open(&mut wire.clone()), Some(payload.as_slice()));
                *wire.last_mut().unwrap() ^= 1;
                assert!(cipher.open(&mut wire).is_none(), "{name}");
                assert!(cipher.open(&mut wire[..11]).is_none());
            }
        }
    }
}
