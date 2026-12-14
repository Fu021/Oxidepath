use std::{io, ops::RangeInclusive};

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use serde::Deserialize;

use super::{invalid, range, text, timing};

pub(super) const DEFAULT_UDP_WINDOW: usize = 500;
const NONCE_LENGTH: usize = 12;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    #[serde(deserialize_with = "text")]
    header_protection_key: String,
    #[serde(deserialize_with = "text")]
    content_padding_addition: String,
    random_trailers: bool,
    disable_cookies: bool,
    #[serde(flatten)]
    timings: timing::Options,
}

impl Options {
    pub(super) fn has_settings(&self) -> bool {
        !self.header_protection_key.is_empty()
            || !self.content_padding_addition.is_empty()
            || self.random_trailers
            || self.disable_cookies
            || self.timings.configured()
    }

    pub(super) fn validate_config(&self) -> io::Result<()> {
        STANDARD
            .decode(&self.header_protection_key)
            .map(|_| ())
            .map_err(invalid)
    }

    pub(super) fn compile(&self, paddings: &[usize; 4]) -> io::Result<Profile> {
        let key = if self.header_protection_key.is_empty() {
            None
        } else {
            let bytes: [u8; 32] = STANDARD
                .decode(&self.header_protection_key)
                .map_err(invalid)?
                .try_into()
                .map_err(|_| invalid("AmneziaWG header protection requires a 32-byte key"))?;
            (bytes != [0; 32]).then_some(bytes)
        };
        if key.is_some() && paddings.iter().any(|padding| *padding < NONCE_LENGTH) {
            return Err(invalid(
                "AmneziaWG header protection requires at least 12 bytes of padding",
            ));
        }
        let addition = range(&self.content_padding_addition, 0)?;
        let content_padding =
            (*addition.end() != 0).then(|| *addition.start() as usize..=*addition.end() as usize);
        // BoringTun's own keepalive timer seals an empty payload internally.
        // Use the v3 timers when padding must be applied before encryption.
        let timings =
            (self.timings.configured() || content_padding.is_some() || self.random_trailers)
                .then(|| self.timings.compile())
                .transpose()?;
        Ok(Profile {
            key,
            content_padding,
            random_trailers: self.random_trailers,
            disable_cookies: self.disable_cookies,
            timings,
        })
    }
}

pub(super) struct Profile {
    key: Option<[u8; 32]>,
    content_padding: Option<RangeInclusive<usize>>,
    pub(super) random_trailers: bool,
    pub(super) disable_cookies: bool,
    pub(super) timings: Option<timing::Profile>,
}

impl Profile {
    pub(super) fn protected(&self) -> bool {
        self.key.is_some()
    }

    pub(super) fn cipher(&self, frame: &[u8]) -> Option<ChaCha20> {
        self.key
            .as_ref()
            .zip(frame.get(..NONCE_LENGTH))
            .map(|(key, nonce)| ChaCha20::new(key.into(), nonce.into()))
    }

    pub(super) fn content_padding(&self, size: usize, window: usize) -> Option<usize> {
        use ::rand::Rng;

        match &self.content_padding {
            Some(range) => Some(
                ::rand::rng()
                    .random_range(range.clone())
                    .min(window.saturating_sub(size)),
            ),
            None => self.trailer(size, window),
        }
    }

    pub(super) fn trailer(&self, size: usize, window: usize) -> Option<usize> {
        use ::rand::Rng;

        self.random_trailers.then(|| {
            let available = window.saturating_sub(size);
            if available == 0 {
                0
            } else {
                ::rand::rng().random_range(0..available)
            }
        })
    }
}

pub(super) fn crypt_len(index: usize, size: usize) -> usize {
    if index == 3 { 16 } else { size }
}

pub(super) fn unmask_type(mut bytes: [u8; 4], mask: [u8; 4]) -> u32 {
    for (target, value) in bytes.iter_mut().zip(mask) {
        *target ^= value;
    }
    u32::from_le_bytes(bytes)
}

pub(super) fn header_mask(cipher: &mut ChaCha20) -> [u8; 4] {
    let mut mask = [0; 4];
    cipher.apply_keystream(&mut mask);
    mask
}
