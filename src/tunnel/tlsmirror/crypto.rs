use std::io;

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
};
use chacha20::{
    XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};

use super::Options;

const ENCRYPT: &str = "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-";
const WATERMARK: &str = "v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-";

pub(super) struct Direction {
    key: LessSafeKey,
    mask: [u8; 12],
    sequence: u64,
    watermark: Option<XChaCha20>,
    pub explicit: usize,
    pub padding: bool,
}

impl Direction {
    pub(super) fn new(
        material: &[u8; 96],
        tag: &str,
        options: &Options,
        suite: u16,
    ) -> io::Result<Self> {
        // Each HKDF-Expand output fits in the first SHA-256 block. The
        // primary key and both hello randoms form the PRK without Extract.
        let prk = hmac::Key::new(hmac::HMAC_SHA256, material);
        let expand = |label: &str, purpose: &str| {
            hmac::sign(&prk, format!("{label}{purpose}:{tag}\x01").as_bytes())
        };
        let key = UnboundKey::new(&AES_128_GCM, &expand(ENCRYPT, "encryption").as_ref()[..16])
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let watermark = options.sequence_watermarking_enabled.then(|| {
            XChaCha20::new(
                expand(WATERMARK, "encryption").as_ref().into(),
                (&expand(WATERMARK, "noncemask").as_ref()[..24]).into(),
            )
        });
        Ok(Self {
            key: LessSafeKey::new(key),
            mask: expand(ENCRYPT, "noncemask").as_ref()[..12]
                .try_into()
                .unwrap(),
            sequence: 0,
            watermark,
            explicit: if options.explicit_nonce_ciphersuites.contains(&suite) {
                8
            } else {
                0
            },
            padding: options.transport_layer_padding.enabled,
        })
    }

    fn nonce(&self) -> Nonce {
        let mut nonce = self.mask;
        for (byte, counter) in nonce[4..].iter_mut().zip(self.sequence.to_le_bytes()) {
            *byte ^= counter;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    pub fn watermark(&mut self, record: &mut [u8]) {
        if self.sequence != 0
            && matches!(record[0], 21 | 23)
            && record.len() >= 21
            && let Some(cipher) = &mut self.watermark
        {
            let start = record.len() - 16;
            cipher.apply_keystream(&mut record[start..]);
        }
    }

    pub fn seal(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let length = data.len() + self.explicit + 16 + usize::from(self.padding) * 4;
        let mut record = Vec::with_capacity(length + 5);
        record.extend_from_slice(&[23, 3, 3]);
        record.extend_from_slice(&(length as u16).to_be_bytes());
        if self.explicit != 0 {
            record.extend_from_slice(&(self.sequence + 1).to_be_bytes());
        }
        record.extend_from_slice(data);
        if self.padding {
            record.extend_from_slice(&(data.len() as u32).to_be_bytes());
        }
        let tag = self
            .key
            .seal_in_place_separate_tag(
                self.nonce(),
                Aad::empty(),
                &mut record[5 + self.explicit..],
            )
            .map_err(|_| io::ErrorKind::InvalidData)?;
        record.extend_from_slice(tag.as_ref());
        self.watermark(&mut record);
        self.sequence += 1;
        Ok(record)
    }

    pub fn open(&mut self, record: &mut [u8]) -> Option<Vec<u8>> {
        self.watermark(record);
        if record[0] != 23 || record.len() < 5 + self.explicit + 16 {
            return None;
        }
        // The record can belong to the TLS session. Keep its original
        // ciphertext and the same nonce when authentication fails.
        let mut data = record[5 + self.explicit..].to_vec();
        let plain = self
            .key
            .open_in_place(self.nonce(), Aad::empty(), &mut data)
            .ok()?;
        self.sequence += 1;
        let len = if self.padding {
            plain
                .last_chunk::<4>()
                .map(|n| u32::from_be_bytes(*n) as usize)
                .filter(|n| *n + 4 <= plain.len())
                .unwrap_or_default()
        } else {
            plain.len()
        };
        data.truncate(len);
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_records_preserve_the_next_application_nonce() {
        let options = Options {
            sequence_watermarking_enabled: true,
            ..Default::default()
        };
        let mut tx = Direction::new(&[7; 96], "s2c", &options, 0x1301).unwrap();
        let mut rx = Direction::new(&[7; 96], "s2c", &options, 0x1301).unwrap();
        for payload in [b"first".as_slice(), b"second"] {
            let mut carrier = vec![23, 3, 3, 0, 32];
            carrier.extend_from_slice(&[99; 32]);
            let mut wire = carrier.clone();
            tx.watermark(&mut wire);
            assert!(rx.open(&mut wire).is_none());
            assert_eq!(wire, carrier);

            let mut record = tx.seal(payload).unwrap();
            assert_eq!(rx.open(&mut record).as_deref(), Some(payload));
        }
    }
}
