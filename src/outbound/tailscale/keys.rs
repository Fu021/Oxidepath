//! Key text forms from `types/key` and the NaCl box used by DERP and disco.
use std::fmt;

use poly1305::{Poly1305, universal_hash::KeyInit as _};
use rand::RngCore;
use salsa20::{
    XSalsa20,
    cipher::{KeyIvInit, StreamCipher, consts::U10},
    hsalsa,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) const NONCE: usize = 24;
pub(super) const TAG: usize = 16;

/// A Curve25519 private key; every Tailscale key kind uses the `privkey:` text form.
#[derive(Clone)]
pub(super) struct Private(pub [u8; 32]);

impl Private {
    pub(super) fn generate() -> Self {
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        // 与 Go 的 clamp 一致：生成时即修剪，便于原样写回状态文件。
        raw[0] &= 248;
        raw[31] = (raw[31] & 127) | 64;
        Self(raw)
    }

    pub(super) fn is_zero(&self) -> bool {
        self.0 == [0; 32]
    }

    pub(super) fn public(&self) -> Public {
        Public(PublicKey::from(&StaticSecret::from(self.0)).to_bytes())
    }

    pub(super) fn shared(&self, peer: &Public) -> [u8; 32] {
        StaticSecret::from(self.0)
            .diffie_hellman(&PublicKey::from(peer.0))
            .to_bytes()
    }

    pub(super) fn text(&self) -> String {
        format!("privkey:{}", hex::encode(self.0))
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        parse_hex(text, "privkey:").map(Self)
    }

    /// NaCl box sealed to `peer`: a random nonce followed by the box.
    pub(super) fn seal_to(&self, peer: &Public, message: &[u8]) -> Vec<u8> {
        Boxer::new(self, peer).seal(message)
    }
}

impl fmt::Debug for Private {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Private(..)")
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Public(pub [u8; 32]);

impl Public {
    pub(super) fn is_zero(&self) -> bool {
        self.0 == [0; 32]
    }

    pub(super) fn text(&self, prefix: &str) -> String {
        format!("{prefix}{}", hex::encode(self.0))
    }

    /// `[abcde]` short form used in logs.
    pub(super) fn short(&self) -> String {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(self.0);
        format!("[{}]", &encoded[..5])
    }
}

impl fmt::Debug for Public {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.short())
    }
}

fn parse_hex(text: &str, prefix: &str) -> Option<[u8; 32]> {
    let raw = hex::decode(text.strip_prefix(prefix)?).ok()?;
    raw.try_into().ok()
}

macro_rules! public_kind {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub(super) struct $name(pub Public);

        impl $name {
            pub(super) const PREFIX: &'static str = $prefix;

            pub(super) fn text(&self) -> String {
                self.0.text(Self::PREFIX)
            }

            pub(super) fn parse(text: &str) -> Option<Self> {
                parse_hex(text, Self::PREFIX).map(|raw| Self(Public(raw)))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.text())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
                let text = String::deserialize(input)?;
                if text.is_empty() {
                    return Ok(Self::default());
                }
                Self::parse(&text).ok_or_else(|| D::Error::custom(format!("invalid key {text:?}")))
            }
        }
    };
}

public_kind!(NodePublic, "nodekey:");
public_kind!(MachinePublic, "mkey:");
public_kind!(DiscoPublic, "discokey:");

/// Shared NaCl box state between two Curve25519 keys.
pub(super) struct Boxer([u8; 32]);

impl Boxer {
    pub(super) fn new(private: &Private, peer: &Public) -> Self {
        let shared = private.shared(peer);
        let key = hsalsa::<U10>(&shared.into(), &[0u8; 16].into());
        Self(key.into())
    }

    fn stream(&self, nonce: &[u8; NONCE]) -> (XSalsa20, [u8; 32]) {
        let mut cipher = XSalsa20::new(&self.0.into(), &(*nonce).into());
        let mut mac_key = [0u8; 32];
        cipher.apply_keystream(&mut mac_key);
        (cipher, mac_key)
    }

    pub(super) fn seal(&self, message: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE];
        rand::rng().fill_bytes(&mut nonce);
        self.seal_with(&nonce, message)
    }

    pub(super) fn seal_with(&self, nonce: &[u8; NONCE], message: &[u8]) -> Vec<u8> {
        let (mut cipher, mac_key) = self.stream(nonce);
        let mut out = Vec::with_capacity(NONCE + TAG + message.len());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&[0; TAG]);
        out.extend_from_slice(message);
        cipher.apply_keystream(&mut out[NONCE + TAG..]);
        let tag = Poly1305::new(&mac_key.into()).compute_unpadded(&out[NONCE + TAG..]);
        out[NONCE..NONCE + TAG].copy_from_slice(&tag);
        out
    }

    #[cfg(test)]
    pub(super) fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE + TAG {
            return None;
        }
        let nonce: [u8; NONCE] = sealed[..NONCE].try_into().unwrap();
        let (mut cipher, mac_key) = self.stream(&nonce);
        let body = &sealed[NONCE + TAG..];
        let tag = Poly1305::new(&mac_key.into()).compute_unpadded(body);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            tag.as_slice(),
            &sealed[NONCE..NONCE + TAG],
        )) {
            return None;
        }
        let mut plain = body.to_vec();
        cipher.apply_keystream(&mut plain);
        Some(plain)
    }
}

/// Ed25519 network-lock key; stored as `nlpriv:` with seed and public halves.
#[derive(Clone)]
pub(super) struct NetworkLock(pub [u8; 64]);

impl NetworkLock {
    pub(super) fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        Self(signing.to_keypair_bytes())
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        let raw = hex::decode(text.strip_prefix("nlpriv:")?).ok()?;
        Some(Self(raw.try_into().ok()?))
    }

    pub(super) fn text(&self) -> String {
        format!("nlpriv:{}", hex::encode(self.0))
    }

    pub(super) fn public_text(&self) -> String {
        format!("nlpub:{}", hex::encode(&self.0[32..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn box_matches_nacl_vector() {
        // NaCl crypto_box 标准测试向量（Bernstein，"Cryptography in NaCl"）。
        let alice = Private(
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let bob = Public(
            hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let nonce: [u8; NONCE] = hex::decode("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
            .unwrap()
            .try_into()
            .unwrap();
        let message = hex::decode(concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864",
            "5e0705"
        ))
        .unwrap();
        let sealed = Boxer::new(&alice, &bob).seal_with(&nonce, &message);
        assert_eq!(
            hex::encode(&sealed[NONCE..NONCE + TAG]),
            "f3ffc7703f9400e52a7dfb4b3d3305d9"
        );
        assert_eq!(
            hex::encode(&sealed[NONCE + TAG..NONCE + TAG + 8]),
            "8e993b9f48681273"
        );
        assert_eq!(
            Boxer::new(&alice, &bob).open(&sealed).as_deref(),
            Some(message.as_slice())
        );
    }

    #[test]
    fn key_text_round_trips() {
        let private = Private::generate();
        assert_eq!(Private::parse(&private.text()).unwrap().0, private.0);
        let node = NodePublic(private.public());
        assert!(node.text().starts_with("nodekey:"));
        assert_eq!(NodePublic::parse(&node.text()), Some(node));
    }
}
