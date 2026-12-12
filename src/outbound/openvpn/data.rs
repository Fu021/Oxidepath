//! OpenVPN P_DATA_V1 and P_DATA_V2 packet framing.
use std::io;

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{
        self, DecryptionContext, PaddedBlockDecryptingKey, PaddedBlockEncryptingKey,
        UnboundCipherKey,
    },
};
use subtle::ConstantTimeEq;

use super::{
    crypto::{Digest, Window},
    invalid,
};

pub(super) const PING: &[u8; 16] = &[
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

pub(super) fn normalize(name: &str) -> String {
    match name.trim().to_ascii_uppercase().as_str() {
        "" => "AES-128-GCM".into(),
        "AES-CBC" => "AES-128-CBC".into(),
        value => value.into(),
    }
}

enum Algorithm {
    Aead(&'static aead::Algorithm),
    Cbc(&'static cipher::Algorithm, usize),
}

fn algorithm(name: &str) -> io::Result<Algorithm> {
    match name {
        "AES-128-GCM" => Ok(Algorithm::Aead(&aead::AES_128_GCM)),
        "AES-192-GCM" => Ok(Algorithm::Aead(&aead::AES_192_GCM)),
        "AES-256-GCM" => Ok(Algorithm::Aead(&aead::AES_256_GCM)),
        "CHACHA20-POLY1305" => Ok(Algorithm::Aead(&aead::CHACHA20_POLY1305)),
        "AES-128-CBC" => Ok(Algorithm::Cbc(&cipher::AES_128, 16)),
        "AES-192-CBC" => Ok(Algorithm::Cbc(&cipher::AES_192, 24)),
        "AES-256-CBC" => Ok(Algorithm::Cbc(&cipher::AES_256, 32)),
        _ => Err(invalid("unsupported OpenVPN cipher")),
    }
}

pub(super) fn supported(name: &str) -> bool {
    algorithm(name).is_ok()
}

enum Keys {
    Aead {
        send: LessSafeKey,
        recv: LessSafeKey,
        send_iv: [u8; 8],
        recv_iv: [u8; 8],
    },
    Cbc {
        send: Box<PaddedBlockEncryptingKey>,
        recv: Box<PaddedBlockDecryptingKey>,
        digest: Digest,
        sign: Vec<u8>,
        verify: Vec<u8>,
    },
}

pub(super) struct Data {
    keys: Keys,
    header: Vec<u8>,
    counter: u32,
    window: Window,
    lzo: bool,
}

fn nonce(id: &[u8], iv: &[u8; 8]) -> Nonce {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(id);
    bytes[4..].copy_from_slice(iv);
    Nonce::assume_unique_for_key(bytes)
}

impl Data {
    pub(super) fn new(
        material: &[u8; 256],
        cipher: &str,
        digest: Digest,
        peer: u32,
        lzo: bool,
    ) -> io::Result<Self> {
        let keys = match algorithm(cipher)? {
            Algorithm::Aead(alg) => {
                let key = |offset| {
                    UnboundKey::new(alg, &material[offset..offset + alg.key_len()])
                        .map(LessSafeKey::new)
                        .map_err(invalid)
                };
                Keys::Aead {
                    send: key(0)?,
                    recv: key(128)?,
                    send_iv: material[64..72].try_into().unwrap(),
                    recv_iv: material[192..200].try_into().unwrap(),
                }
            }
            Algorithm::Cbc(alg, size) => {
                let key = |offset| {
                    UnboundCipherKey::new(alg, &material[offset..offset + size]).map_err(invalid)
                };
                Keys::Cbc {
                    send: Box::new(PaddedBlockEncryptingKey::cbc_pkcs7(key(0)?).map_err(invalid)?),
                    recv: Box::new(
                        PaddedBlockDecryptingKey::cbc_pkcs7(key(128)?).map_err(invalid)?,
                    ),
                    digest,
                    sign: material[64..64 + digest.size()].to_vec(),
                    verify: material[192..192 + digest.size()].to_vec(),
                }
            }
        };
        let header = if peer == 0xffffff {
            vec![6 << 3]
        } else {
            ((9 << 27) | peer).to_be_bytes().to_vec()
        };
        Ok(Self {
            keys,
            header,
            counter: 0,
            window: Window::default(),
            lzo,
        })
    }

    pub(super) fn key_id(&self) -> u8 {
        self.header[0] & 7
    }

    pub(super) fn set_key_id(&mut self, key: u8) {
        self.header[0] = (self.header[0] & !7) | (key & 7);
    }

    pub(super) fn seal(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        if self.counter >= 0xff000000 {
            return Err(invalid("OpenVPN data key exhausted"));
        }
        self.counter += 1;
        let id = self.counter.to_be_bytes();
        let mut body = Vec::with_capacity(packet.len() + 21);
        if matches!(self.keys, Keys::Cbc { .. }) {
            body.extend_from_slice(&id)
        }
        if self.lzo && packet != PING {
            body.push(0xfa)
        }
        body.extend_from_slice(packet);
        let mut out = self.header.clone();
        match &self.keys {
            Keys::Aead { send, send_iv, .. } => {
                out.extend_from_slice(&id);
                // Only P_DATA_V2 authenticates the peer-id header.
                let aad = if self.header.len() == 1 {
                    &out[1..]
                } else {
                    &out[..]
                };
                let tag = send
                    .seal_in_place_separate_tag(nonce(&id, send_iv), Aad::from(aad), &mut body)
                    .map_err(invalid)?;
                out.extend_from_slice(tag.as_ref());
            }
            Keys::Cbc {
                send, digest, sign, ..
            } => {
                let context = send.encrypt(&mut body).map_err(invalid)?;
                let iv: &[u8] = (&context).try_into().map_err(invalid)?;
                out.extend_from_slice(&digest.tag(sign, &[iv, &body]));
                out.extend_from_slice(iv);
            }
        }
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub(super) fn open(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.first()? & 7 != self.key_id() {
            return None;
        }
        let offset = match frame[0] & !7 {
            0x30 => 1,
            0x48 => 4,
            _ => return None,
        };
        let body = frame.get(offset..)?;
        let (id, mut plain) = match &self.keys {
            Keys::Aead { recv, recv_iv, .. } => {
                let mut encrypted = body.get(20..)?.to_vec();
                encrypted.extend_from_slice(&body[4..20]);
                let id = &body[..4];
                let aad = if offset == 1 { id } else { &frame[..8] };
                let plain = recv
                    .open_in_place(nonce(id, recv_iv), Aad::from(aad), &mut encrypted)
                    .ok()?;
                (id.try_into().ok()?, plain.to_vec())
            }
            Keys::Cbc {
                recv,
                digest,
                verify,
                ..
            } => {
                let (tag, ciphertext) = body.split_at_checked(digest.size())?;
                if !bool::from(digest.tag(verify, &[ciphertext]).ct_eq(tag)) {
                    return None;
                }
                let (iv, data) = ciphertext.split_at_checked(16)?;
                let iv: [u8; 16] = iv.try_into().ok()?;
                let mut data = data.to_vec();
                let decrypted = recv
                    .decrypt(&mut data, DecryptionContext::Iv128(iv.into()))
                    .ok()?;
                let (id, packet) = decrypted.split_at_checked(4)?;
                (id.try_into().ok()?, packet.to_vec())
            }
        };
        if !self.window.accept(u32::from_be_bytes(id)) {
            return None;
        }
        if self.lzo && plain != PING {
            match plain.split_first()? {
                (0xfa, _) => {
                    plain.remove(0);
                }
                (0x66, compressed) => {
                    // Bound decompression to one IP datagram, independent of the peer's input.
                    let mut packet = vec![0; usize::from(u16::MAX)];
                    let size = lzokay::decompress::decompress(compressed, &mut packet).ok()?;
                    packet.truncate(size);
                    return Some(packet);
                }
                _ => return None,
            }
        }
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_packets_can_arrive_out_of_order_but_only_once() -> io::Result<()> {
        let material = std::array::from_fn(|n| n as u8);
        let mut reversed = material;
        reversed.rotate_left(128);
        for cipher in [
            "AES-128-GCM",
            "AES-192-GCM",
            "AES-256-GCM",
            "CHACHA20-POLY1305",
            "AES-128-CBC",
            "AES-192-CBC",
            "AES-256-CBC",
        ] {
            for peer in [0xffffff, 0x010203] {
                let mut tx = Data::new(&material, cipher, Digest::Sha256, peer, true)?;
                let mut rx = Data::new(&reversed, cipher, Digest::Sha256, peer, true)?;
                let first = tx.seal(b"test")?;
                let second = tx.seal(PING)?;
                let mut forged = second.clone();
                *forged.last_mut().unwrap() ^= 1;
                assert!(rx.open(&forged).is_none());
                assert_eq!(rx.open(&second).as_deref(), Some(&PING[..]));
                assert_eq!(rx.open(&first).as_deref(), Some(&b"test"[..]));
                assert!(rx.open(&first).is_none());
                tx.counter = 0xff000000;
                assert!(tx.seal(b"limit").is_err());
            }
        }
        Ok(())
    }
}
