//! Legacy Shadowsocks stream ciphers used by SSR.

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use chacha20::{
    ChaCha20, ChaCha20Legacy, XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};

#[derive(Clone, Copy)]
pub(super) enum Method {
    Dummy,
    Aes { bytes: usize, cfb: bool },
    ChaCha,
    ChaChaIetf,
    XChaCha,
    Rc4Md5,
}

impl Method {
    pub(super) fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "dummy" if name == "dummy" => Self::Dummy,
            "none" if name == "none" => Self::Dummy,
            "aes-128-ctr" => Self::Aes {
                bytes: 16,
                cfb: false,
            },
            "aes-192-ctr" => Self::Aes {
                bytes: 24,
                cfb: false,
            },
            "aes-256-ctr" => Self::Aes {
                bytes: 32,
                cfb: false,
            },
            "aes-128-cfb" => Self::Aes {
                bytes: 16,
                cfb: true,
            },
            "aes-192-cfb" => Self::Aes {
                bytes: 24,
                cfb: true,
            },
            "aes-256-cfb" => Self::Aes {
                bytes: 32,
                cfb: true,
            },
            "chacha20" => Self::ChaCha,
            "chacha20-ietf" => Self::ChaChaIetf,
            "xchacha20" => Self::XChaCha,
            "rc4-md5" => Self::Rc4Md5,
            _ => return None,
        })
    }

    pub(super) fn key_size(self) -> usize {
        match self {
            Self::Aes { bytes, .. } => bytes,
            Self::Dummy | Self::Rc4Md5 => 16,
            Self::ChaCha | Self::ChaChaIetf | Self::XChaCha => 32,
        }
    }

    pub(super) fn iv_size(self) -> usize {
        match self {
            Self::Dummy => 0,
            Self::ChaCha => 8,
            Self::ChaChaIetf => 12,
            Self::XChaCha => 24,
            Self::Aes { .. } | Self::Rc4Md5 => 16,
        }
    }

    pub(super) fn stream(self, key: &[u8], iv: &[u8], encrypt: bool) -> Stream {
        match self {
            Self::Dummy => Stream::Dummy,
            Self::Aes { bytes, cfb } => {
                let aes = match bytes {
                    16 => Aes::Aes128(Aes128::new(GenericArray::from_slice(key))),
                    24 => Aes::Aes192(Aes192::new(GenericArray::from_slice(key))),
                    _ => Aes::Aes256(Aes256::new(GenericArray::from_slice(key))),
                };
                Stream::Aes(Box::new(AesStream {
                    aes,
                    state: iv.try_into().expect("AES IV"),
                    mask: [0; 16],
                    offset: 16,
                    cfb,
                    encrypt,
                }))
            }
            Self::ChaCha => Stream::ChaCha(ChaCha20Legacy::new(key.into(), iv.into())),
            Self::ChaChaIetf => Stream::ChaChaIetf(ChaCha20::new(key.into(), iv.into())),
            Self::XChaCha => Stream::XChaCha(XChaCha20::new(key.into(), iv.into())),
            Self::Rc4Md5 => Stream::Rc4(Rc4::new(&md5::compute([key, iv].concat()).0)),
        }
    }
}

pub(super) fn derive_key(password: &[u8], length: usize) -> Vec<u8> {
    let mut key = Vec::new();
    let mut previous = None::<[u8; 16]>;
    while key.len() < length {
        let mut hash = md5::Context::new();
        if let Some(block) = previous {
            hash.consume(block);
        }
        hash.consume(password);
        let block = hash.finalize().0;
        key.extend_from_slice(&block);
        previous = Some(block);
    }
    key.truncate(length);
    key
}

enum Aes {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

pub(super) struct AesStream {
    aes: Aes,
    state: [u8; 16],
    mask: [u8; 16],
    offset: usize,
    cfb: bool,
    encrypt: bool,
}

impl AesStream {
    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            if self.offset == 16 {
                self.mask = self.state;
                let block = GenericArray::from_mut_slice(&mut self.mask);
                match &self.aes {
                    Aes::Aes128(aes) => aes.encrypt_block(block),
                    Aes::Aes192(aes) => aes.encrypt_block(block),
                    Aes::Aes256(aes) => aes.encrypt_block(block),
                }
                if !self.cfb {
                    self.state = u128::from_be_bytes(self.state)
                        .wrapping_add(1)
                        .to_be_bytes();
                }
                self.offset = 0;
            }
            let input = *byte;
            *byte ^= self.mask[self.offset];
            if self.cfb {
                self.state[self.offset] = if self.encrypt { *byte } else { input };
            }
            self.offset += 1;
        }
    }
}

pub(super) struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub(super) fn new(key: &[u8]) -> Self {
        let mut state = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..state.len() {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    pub(super) fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = self.i.wrapping_add(1);
            let i = usize::from(self.i);
            self.j = self.j.wrapping_add(self.state[i]);
            let j = usize::from(self.j);
            self.state.swap(i, j);
            *byte ^= self.state[usize::from(self.state[i].wrapping_add(self.state[j]))];
        }
    }
}

pub(super) enum Stream {
    Dummy,
    Aes(Box<AesStream>),
    ChaCha(ChaCha20Legacy),
    ChaChaIetf(ChaCha20),
    XChaCha(XChaCha20),
    Rc4(Rc4),
}

impl Stream {
    pub(super) fn apply(&mut self, bytes: &mut [u8]) -> std::io::Result<()> {
        match self {
            Self::Dummy => {}
            Self::Aes(cipher) => cipher.apply(bytes),
            Self::Rc4(cipher) => cipher.apply(bytes),
            Self::ChaCha(cipher) => cipher
                .try_apply_keystream(bytes)
                .map_err(|_| super::invalid_data("SSR ChaCha20 counter exhausted"))?,
            Self::ChaChaIetf(cipher) => cipher
                .try_apply_keystream(bytes)
                .map_err(|_| super::invalid_data("SSR ChaCha20 counter exhausted"))?,
            Self::XChaCha(cipher) => cipher
                .try_apply_keystream(bytes)
                .map_err(|_| super::invalid_data("SSR ChaCha20 counter exhausted"))?,
        }
        Ok(())
    }
}
