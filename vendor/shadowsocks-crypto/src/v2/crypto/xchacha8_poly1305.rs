//! XChaCha8-Poly1305 as `sing-shadowsocks` builds it: the subkey comes from the
//! 20-round HChaCha, and the payload is sealed with ChaCha8-Poly1305.

use chacha20::{cipher::consts::U10, hchacha};
use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    ChaCha8Poly1305,
    Nonce,
    Tag,
};

pub struct XChaCha8Poly1305([u8; 32]);

impl XChaCha8Poly1305 {
    pub fn new(key: &[u8]) -> XChaCha8Poly1305 {
        XChaCha8Poly1305(key.try_into().expect("XChaCha8Poly1305 key"))
    }

    pub fn key_size() -> usize {
        32
    }

    pub fn nonce_size() -> usize {
        24
    }

    pub fn tag_size() -> usize {
        16
    }

    fn cipher(&self, nonce: &[u8]) -> (ChaCha8Poly1305, Nonce) {
        let subkey = hchacha::<U10>(GenericArray::from_slice(&self.0), GenericArray::from_slice(&nonce[..16]));
        let mut short = Nonce::default();
        short[4..].copy_from_slice(&nonce[16..24]);
        (ChaCha8Poly1305::new(&subkey), short)
    }

    pub fn encrypt(&self, nonce: &[u8], plaintext_in_ciphertext_out: &mut [u8]) {
        let (cipher, nonce) = self.cipher(nonce);
        let (plaintext, out_tag) =
            plaintext_in_ciphertext_out.split_at_mut(plaintext_in_ciphertext_out.len() - Self::tag_size());
        let tag = cipher
            .encrypt_in_place_detached(&nonce, &[], plaintext)
            .expect("XCHACHA8_POLY1305 encrypt");
        out_tag.copy_from_slice(tag.as_slice())
    }

    pub fn decrypt(&self, nonce: &[u8], ciphertext_in_plaintext_out: &mut [u8]) -> bool {
        let (cipher, nonce) = self.cipher(nonce);
        let (ciphertext, in_tag) =
            ciphertext_in_plaintext_out.split_at_mut(ciphertext_in_plaintext_out.len() - Self::tag_size());
        let in_tag = Tag::from_slice(in_tag);
        cipher.decrypt_in_place_detached(&nonce, &[], ciphertext, in_tag).is_ok()
    }
}
