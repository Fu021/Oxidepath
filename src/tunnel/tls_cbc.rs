//! TLS 1.2 ECDHE suites with AES-CBC and HMAC, which rustls does not implement.
//!
//! Go offers and accepts them, and the `360` client fingerprint offers nothing newer.
//! Suites with HMAC-SHA384 are missing because rustls limits a write key to 32 bytes.

use aws_lc_rs::{
    cipher::{AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey},
    hmac,
    iv::FixedLength,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

const BLOCK: usize = 16;
/// The suites with HMAC-SHA1, which Go enables by default.
pub(crate) const GO_DEFAULTS: usize = 4;
pub(crate) const ALL: usize = 6;

/// The MAC key travels as the rustls write key and the AES key as its fixed IV, because the
/// key block holds both MAC keys, then both cipher keys.
struct Shape {
    mac: hmac::Algorithm,
    mac_length: usize,
    key_length: usize,
}

static AES128_SHA1: Shape = Shape {
    mac: hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    mac_length: 20,
    key_length: 16,
};
static AES256_SHA1: Shape = Shape {
    key_length: 32,
    ..AES128_SHA1
};
static AES128_SHA256: Shape = Shape {
    mac: hmac::HMAC_SHA256,
    mac_length: 32,
    key_length: 16,
};

impl Shape {
    fn cipher_key(&self, key: &[u8]) -> UnboundCipherKey {
        let algorithm = if self.key_length == 16 {
            &AES_128
        } else {
            &AES_256
        };
        UnboundCipherKey::new(algorithm, key).expect("the key block has the AES key length")
    }

    fn sealed_length(&self, length: usize) -> usize {
        BLOCK + (length + self.mac_length) / BLOCK * BLOCK + BLOCK
    }
}

struct Sealer {
    shape: &'static Shape,
    mac: hmac::Key,
    cipher: EncryptingKey,
}

impl Sealer {
    fn new(shape: &'static Shape, mac: &[u8], key: &[u8]) -> Self {
        Self {
            shape,
            mac: hmac::Key::new(shape.mac, mac),
            cipher: EncryptingKey::cbc(shape.cipher_key(key)).expect("AES supports CBC"),
        }
    }

    /// Encrypts `record`, which is room for the IV followed by the plaintext, and returns the
    /// bytes to append.
    fn seal(&self, header: &[u8], record: &mut Vec<u8>) -> Option<()> {
        let mut mac = hmac::Context::with_key(&self.mac);
        mac.update(header);
        mac.update(&record[BLOCK..]);
        record.extend_from_slice(mac.sign().as_ref());
        let padding = BLOCK - (record.len() % BLOCK);
        record.resize(record.len() + padding, (padding - 1) as u8);
        let context = self.cipher.encrypt(&mut record[BLOCK..]).ok()?;
        let DecryptionContext::Iv128(iv) = context else {
            return None;
        };
        record[..BLOCK].copy_from_slice(iv.as_ref());
        Some(())
    }
}

struct Opener {
    shape: &'static Shape,
    mac: hmac::Key,
    cipher: DecryptingKey,
}

impl Opener {
    fn new(shape: &'static Shape, mac: &[u8], key: &[u8]) -> Self {
        Self {
            shape,
            mac: hmac::Key::new(shape.mac, mac),
            cipher: DecryptingKey::cbc(shape.cipher_key(key)).expect("AES supports CBC"),
        }
    }

    /// Decrypts `record` in place and returns the plaintext length after the IV.
    ///
    /// Padding and MAC failures take the same path. The MAC always covers the same number of
    /// bytes for a given record length, so its duration does not follow the padding.
    fn open(&self, header: impl Fn(usize) -> [u8; 13], record: &mut [u8]) -> Option<usize> {
        let mac_length = self.shape.mac_length;
        if !record.len().is_multiple_of(BLOCK)
            || record.len() < self.shape.sealed_length(0)
            || record.len() > usize::from(u16::MAX)
        {
            return None;
        }
        let (iv, body) = record.split_at_mut(BLOCK);
        let iv = FixedLength::try_from(&*iv).ok()?;
        self.cipher
            .decrypt(body, DecryptionContext::Iv128(iv))
            .ok()?;
        let (padding, padded) = padding(body, mac_length);
        let end = body.len() - padding;
        let length = end - mac_length;
        let mut mac = hmac::Context::with_key(&self.mac);
        mac.update(&header(length));
        mac.update(&body[..length]);
        let expected = mac.sign();
        let mut filler = hmac::Context::with_key(&self.mac);
        filler.update(&body[length..body.len() - mac_length]);
        std::hint::black_box(filler.sign());
        let valid = padded & expected.as_ref().ct_eq(&body[length..end]);
        bool::from(valid).then_some(length)
    }
}

/// The number of padding bytes including the length byte, or one when the padding is wrong.
fn padding(body: &[u8], mac_length: usize) -> (usize, Choice) {
    let last = body[body.len() - 1];
    let claimed = u32::from(last) + 1;
    let room = (body.len() - mac_length) as u32;
    let mut valid = !room.ct_lt(&claimed);
    for (index, byte) in body.iter().rev().take(256).enumerate() {
        let outside = !(index as u32).ct_lt(&claimed);
        valid &= outside | byte.ct_eq(&last);
    }
    (u32::conditional_select(&1, &claimed, valid) as usize, valid)
}

/// Defines the suites for one of the two rustls crates in use.
macro_rules! suites {
    ($module:ident, $($path:ident)::+) => {
        pub(crate) mod $module {
            use std::sync::LazyLock;

            use $($path)::+ as tls;

            use tls::{
                CipherSuite, ConnectionTrafficSecrets, Error, SupportedCipherSuite,
                Tls12CipherSuite,
                crypto::{
                    CipherSuiteCommon, CryptoProvider, aws_lc_rs,
                    cipher::{
                        AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape,
                        MessageDecrypter, MessageEncrypter, OutboundOpaqueMessage,
                        OutboundPlainMessage, PrefixedPayload, Tls12AeadAlgorithm,
                        UnsupportedOperationError, make_tls12_aad,
                    },
                },
            };

            use super::{AES128_SHA1, AES128_SHA256, AES256_SHA1, BLOCK, Opener, Sealer, Shape};

            const MAX_FRAGMENT: usize = 16 * 1024;

            impl Tls12AeadAlgorithm for Shape {
                fn encrypter(
                    &self,
                    key: AeadKey,
                    iv: &[u8],
                    _: &[u8],
                ) -> Box<dyn MessageEncrypter> {
                    Box::new(Sealer::new(self.shared(), key.as_ref(), iv))
                }

                fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
                    Box::new(Opener::new(self.shared(), key.as_ref(), iv))
                }

                fn key_block_shape(&self) -> KeyBlockShape {
                    KeyBlockShape {
                        enc_key_len: self.mac_length,
                        fixed_iv_len: self.key_length,
                        explicit_nonce_len: 0,
                    }
                }

                fn extract_keys(
                    &self,
                    _: AeadKey,
                    _: &[u8],
                    _: &[u8],
                ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                    Err(UnsupportedOperationError)
                }
            }

            impl MessageEncrypter for Sealer {
                fn encrypt(
                    &mut self,
                    message: OutboundPlainMessage<'_>,
                    sequence: u64,
                ) -> Result<OutboundOpaqueMessage, Error> {
                    let length = message.payload.len();
                    let header = make_tls12_aad(sequence, message.typ, message.version, length);
                    let mut record = Vec::with_capacity(self.encrypted_payload_len(length));
                    record.resize(BLOCK, 0);
                    message.payload.copy_to_vec(&mut record);
                    self.seal(&header, &mut record).ok_or(Error::EncryptError)?;
                    let mut payload = PrefixedPayload::with_capacity(record.len());
                    payload.extend_from_slice(&record);
                    Ok(OutboundOpaqueMessage::new(
                        message.typ,
                        message.version,
                        payload,
                    ))
                }

                fn encrypted_payload_len(&self, length: usize) -> usize {
                    self.shape.sealed_length(length)
                }
            }

            impl MessageDecrypter for Opener {
                fn decrypt<'a>(
                    &mut self,
                    mut message: InboundOpaqueMessage<'a>,
                    sequence: u64,
                ) -> Result<InboundPlainMessage<'a>, Error> {
                    let (kind, version) = (message.typ, message.version);
                    let length = self
                        .open(
                            |length| make_tls12_aad(sequence, kind, version, length),
                            &mut message.payload,
                        )
                        .ok_or(Error::DecryptError)?;
                    if length > MAX_FRAGMENT {
                        return Err(Error::PeerSentOversizedRecord);
                    }
                    Ok(message.into_plain_message_range(BLOCK..BLOCK + length))
                }
            }

            static SUITES: LazyLock<Vec<SupportedCipherSuite>> = LazyLock::new(|| {
                use aws_lc_rs::cipher_suite::{
                    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 as ECDSA,
                    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as RSA,
                };
                // The handshake is that of the GCM suites: ECDHE and the SHA-256 PRF.
                [
                    (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, ECDSA, &AES128_SHA1),
                    (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, RSA, &AES128_SHA1),
                    (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, ECDSA, &AES256_SHA1),
                    (CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, RSA, &AES256_SHA1),
                    (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, ECDSA, &AES128_SHA256),
                    (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, RSA, &AES128_SHA256),
                ]
                .into_iter()
                .filter_map(|(suite, base, shape)| {
                    let SupportedCipherSuite::Tls12(base) = base else {
                        return None;
                    };
                    let suite = Box::leak(Box::new(Tls12CipherSuite {
                        common: CipherSuiteCommon {
                            suite,
                            hash_provider: base.common.hash_provider,
                            confidentiality_limit: u64::MAX,
                        },
                        prf_provider: base.prf_provider,
                        kx: base.kx,
                        sign: base.sign,
                        aead_alg: shape,
                    }));
                    Some(SupportedCipherSuite::Tls12(suite))
                })
                .collect()
            });

            /// Lets `provider` negotiate the first `count` suites.
            pub(crate) fn enable(provider: &mut CryptoProvider, count: usize) {
                provider.cipher_suites.extend_from_slice(&SUITES[..count]);
            }
        }
    };
}

suites!(plain, tokio_rustls::rustls);
suites!(shaped, rustls_shaped);

impl Shape {
    fn shared(&self) -> &'static Self {
        [&AES128_SHA1, &AES256_SHA1, &AES128_SHA256]
            .into_iter()
            .find(|shape| {
                (shape.mac_length, shape.key_length) == (self.mac_length, self.key_length)
            })
            .expect("every shape is one of the statics")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_and_reject_changes() {
        for shape in [&AES128_SHA1, &AES256_SHA1, &AES128_SHA256] {
            let (mac, key) = (vec![1; shape.mac_length], vec![2; shape.key_length]);
            let sealer = Sealer::new(shape, &mac, &key);
            let opener = Opener::new(shape, &mac, &key);
            let header = |length: usize| {
                let mut header = [7; 13];
                header[11..].copy_from_slice(&(length as u16).to_be_bytes());
                header
            };
            for length in [0, 1, 11, 12, 16, 27, 28, 255, 300, 16384] {
                let mut record = vec![0; BLOCK];
                record.resize(BLOCK + length, 0x5a);
                sealer.seal(&header(length), &mut record).unwrap();
                assert_eq!(record.len(), shape.sealed_length(length));
                let mut opened = record.clone();
                assert_eq!(opener.open(header, &mut opened), Some(length));
                assert!(
                    opened[BLOCK..BLOCK + length]
                        .iter()
                        .all(|byte| *byte == 0x5a)
                );
                for index in [0, BLOCK, record.len() - BLOCK - 1, record.len() - 1] {
                    let mut changed = record.clone();
                    changed[index] ^= 1;
                    assert_eq!(opener.open(header, &mut changed), None);
                }
                assert_eq!(opener.open(header, &mut record[..BLOCK]), None);
            }
        }
    }

    #[test]
    fn padding_up_to_256_bytes_is_accepted() {
        let mut body = vec![0; 320];
        body[64..].fill(255);
        let (length, valid) = padding(&body, 20);
        assert!(bool::from(valid));
        assert_eq!(length, 256);
        body[64] = 254;
        assert!(!bool::from(padding(&body, 20).1));
        assert!(!bool::from(padding(&[255; 64], 20).1));
    }
}
