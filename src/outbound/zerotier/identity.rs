//! ZeroTier node identities: address proof of work, key agreement and signatures.
use std::fmt;

use ed25519_dalek::{SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha384, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) const ADDRESS_SIZE: usize = 5;
pub(super) const PUBLIC_KEY_SIZE: usize = 64;
pub(super) const SIGNATURE_SIZE: usize = 96;
const HASH_MEMORY: usize = 2 * 1024 * 1024;
const HASH_THRESHOLD: u8 = 17;
pub(super) const INVALID: &str = "invalid ZeroTier identity";

/// A 40-bit node address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Address(pub(super) u64);

impl Address {
    pub(super) fn new(value: u64) -> Self {
        Self(value & 0xff_ffff_ffff)
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Self {
        Self(
            bytes
                .iter()
                .take(ADDRESS_SIZE)
                .fold(0, |v, b| v << 8 | u64::from(*b)),
        )
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        if text.len() != 10 {
            return None;
        }
        let address = Self(u64::from_str_radix(text, 16).ok()?);
        (text.bytes().all(|b| b.is_ascii_hexdigit()) && !address.reserved()).then_some(address)
    }

    pub(super) fn reserved(self) -> bool {
        self.0 == 0 || self.0 >> 32 == 0xff
    }

    pub(super) fn bytes(self) -> [u8; ADDRESS_SIZE] {
        let b = self.0.to_be_bytes();
        [b[3], b[4], b[5], b[6], b[7]]
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:010x}", self.0)
    }
}

#[derive(Clone)]
pub(crate) struct Identity {
    pub(super) address: Address,
    pub(super) public: [u8; PUBLIC_KEY_SIZE],
    private: Option<Box<[u8; 64]>>,
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.public == other.public
    }
}

impl Identity {
    pub(super) fn has_private(&self) -> bool {
        self.private.is_some()
    }

    /// Colon form `address:0:public[:private]`; a private half must reproduce both public keys.
    pub(super) fn parse(text: &str) -> Result<Self, &'static str> {
        let parts: Vec<&str> = text.trim().split(':').collect();
        if !(3..=4).contains(&parts.len()) || parts[1] != "0" {
            return Err(INVALID);
        }
        let address = Address::parse(parts[0]).ok_or(INVALID)?;
        let public: [u8; 64] = hex::decode(parts[2])
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(INVALID)?;
        let mut identity = Self {
            address,
            public,
            private: None,
        };
        if let Some(private) = parts.get(3) {
            let private: [u8; 64] = hex::decode(private)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or(INVALID)?;
            identity.private = Some(Box::new(private));
            identity.validate_private()?;
        }
        Ok(identity)
    }

    /// Binary form used in HELLO, worlds and WHOIS replies; returns the identity and bytes consumed.
    pub(super) fn parse_binary(data: &[u8]) -> Result<(Self, usize), &'static str> {
        const SIZE: usize = ADDRESS_SIZE + 1 + PUBLIC_KEY_SIZE + 1;
        if data.len() < SIZE || data[ADDRESS_SIZE] != 0 {
            return Err(INVALID);
        }
        let mut identity = Self {
            address: Address::from_bytes(&data[..ADDRESS_SIZE]),
            public: data[6..70].try_into().unwrap(),
            private: None,
        };
        let mut position = SIZE;
        match data[70] {
            0 => {}
            64 if data.len() >= SIZE + 64 => {
                identity.private = Some(Box::new(data[SIZE..SIZE + 64].try_into().unwrap()));
                position += 64;
                identity.validate_private()?;
            }
            _ => return Err(INVALID),
        }
        Ok((identity, position))
    }

    pub(super) fn generate() -> Self {
        let mut private = [0u8; 64];
        rand::fill(&mut private[..]);
        let signing = SigningKey::from_bytes(private[32..].try_into().unwrap());
        let mut public = [0u8; 64];
        public[32..].copy_from_slice(signing.verifying_key().as_bytes());
        loop {
            let secret = StaticSecret::from(<[u8; 32]>::try_from(&private[..32]).unwrap());
            public[..32].copy_from_slice(PublicKey::from(&secret).as_bytes());
            let digest = memory_hard_hash(&public);
            let address = Address::from_bytes(&digest[59..]);
            if digest[0] < HASH_THRESHOLD && !address.reserved() {
                return Self {
                    address,
                    public,
                    private: Some(Box::new(private)),
                };
            }
            // ECC::generateSatisfying 的推进方式：第二个 u64 加一、第三个减一（小端）。
            let second = u64::from_le_bytes(private[8..16].try_into().unwrap()).wrapping_add(1);
            let third = u64::from_le_bytes(private[16..24].try_into().unwrap()).wrapping_sub(1);
            private[8..16].copy_from_slice(&second.to_le_bytes());
            private[16..24].copy_from_slice(&third.to_le_bytes());
        }
    }

    pub(super) fn validate(&self) -> Result<(), &'static str> {
        if self.address.reserved() {
            return Err(INVALID);
        }
        let digest = memory_hard_hash(&self.public);
        if digest[0] >= HASH_THRESHOLD || digest[59..] != self.address.bytes() {
            return Err(INVALID);
        }
        self.validate_private()
    }

    fn validate_private(&self) -> Result<(), &'static str> {
        let Some(private) = &self.private else {
            return Ok(());
        };
        let secret = StaticSecret::from(<[u8; 32]>::try_from(&private[..32]).unwrap());
        let signing = SigningKey::from_bytes(private[32..].try_into().unwrap());
        if PublicKey::from(&secret).as_bytes() != &self.public[..32]
            || signing.verifying_key().as_bytes() != &self.public[32..]
        {
            return Err(INVALID);
        }
        Ok(())
    }

    pub(super) fn public_string(&self) -> String {
        format!("{}:0:{}", self.address, hex::encode(self.public))
    }

    pub(super) fn secret_string(&self) -> Option<String> {
        let private = self.private.as_ref()?;
        Some(format!(
            "{}:{}",
            self.public_string(),
            hex::encode(&private[..])
        ))
    }

    pub(super) fn append_binary(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.address.bytes());
        out.push(0);
        out.extend_from_slice(&self.public);
        out.push(0);
    }

    fn dh(&self, public: &[u8]) -> Option<[u8; 64]> {
        let private = self.private.as_ref()?;
        let secret = StaticSecret::from(<[u8; 32]>::try_from(&private[..32]).unwrap());
        let shared = secret.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(public).ok()?));
        shared
            .was_contributory()
            .then(|| Sha512::digest(shared.as_bytes()).into())
    }

    /// The 48-byte long-term key shared with `peer`.
    pub(super) fn agree(&self, peer: &Identity) -> Option<[u8; 48]> {
        self.dh(&peer.public[..32])
            .map(|d| d[..48].try_into().unwrap())
    }

    /// AES key for extended armor from the sender's ephemeral X25519 key.
    pub(super) fn agree_ephemeral(&self, public: &[u8]) -> Option<[u8; 32]> {
        self.dh(public).map(|d| d[..32].try_into().unwrap())
    }

    #[cfg(test)]
    pub(super) fn sign(&self, message: &[u8]) -> Option<[u8; SIGNATURE_SIZE]> {
        use ed25519_dalek::Signer as _;
        let private = self.private.as_ref()?;
        let digest = Sha512::digest(message);
        let signing = SigningKey::from_bytes(private[32..].try_into().unwrap());
        let mut signature = [0u8; SIGNATURE_SIZE];
        signature[..64].copy_from_slice(&signing.sign(&digest[..32]).to_bytes());
        signature[64..].copy_from_slice(&digest[..32]);
        Some(signature)
    }

    pub(super) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_with(&self.public, message, signature)
    }

    pub(super) fn public_key_hash(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        hasher.update(self.address.bytes());
        hasher.update(self.public);
        hasher.finalize().into()
    }
}

/// Ed25519 over the first half of SHA-512, with that half appended to the signature.
pub(super) fn verify_with(public: &[u8; 64], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_SIZE {
        return false;
    }
    let digest = Sha512::digest(message);
    if signature[64..] != digest[..32] {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(public[32..].try_into().unwrap()) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature[..64].try_into().unwrap());
    key.verify(&digest[..32], &signature).is_ok()
}

/// The memory-hard digest whose last five bytes are the address and first byte the work bound.
///
/// Memory and digest are held as little-endian words of the byte stream, and loops are
/// index-based with a hand-written Salsa20/20, so the 160 K keystream blocks per hash
/// stay fast in unoptimized builds.
fn memory_hard_hash(public: &[u8; 64]) -> [u8; 64] {
    let initial: [u8; 64] = Sha512::digest(public).into();
    let word =
        |i: usize| u32::from_le_bytes([initial[i], initial[i + 1], initial[i + 2], initial[i + 3]]);
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[5] = 0x3320_646e;
    state[10] = 0x7962_2d32;
    state[15] = 0x6b20_6574;
    for i in 0..4 {
        state[1 + i] = word(i * 4);
        state[11 + i] = word(16 + i * 4);
    }
    state[6] = word(32);
    state[7] = word(36);
    let mut digest = [0u32; 16];
    for (i, value) in digest.iter_mut().enumerate() {
        *value = word(i * 4);
    }
    let words = HASH_MEMORY / 4;
    let mut memory = vec![0u32; words];
    memory[..16].copy_from_slice(&salsa20_block(&state, 0));
    let mut block = 1;
    while block < words / 16 {
        let stream = salsa20_block(&state, block as u64);
        let base = block * 16;
        let mut k = 0;
        while k < 16 {
            memory[base + k] = memory[base + k - 16] ^ stream[k];
            k += 1;
        }
        block += 1;
    }
    let total = (HASH_MEMORY / 8) as u64;
    let big_endian = |first: u32, second: u32| {
        (u64::from(first.swap_bytes()) << 32) | u64::from(second.swap_bytes())
    };
    let mut counter = (HASH_MEMORY / 64) as u64;
    let mut i = 0;
    while i < words {
        let index1 = (big_endian(memory[i], memory[i + 1]) & 7) as usize * 2;
        let index2 = (big_endian(memory[i + 2], memory[i + 3]) % total) as usize * 2;
        let swapped = (memory[index2], memory[index2 + 1]);
        memory[index2] = digest[index1];
        memory[index2 + 1] = digest[index1 + 1];
        digest[index1] = swapped.0;
        digest[index1 + 1] = swapped.1;
        let stream = salsa20_block(&state, counter);
        let mut k = 0;
        while k < 16 {
            digest[k] ^= stream[k];
            k += 1;
        }
        counter += 1;
        i += 4;
    }
    let mut out = [0u8; 64];
    for (chunk, value) in out.chunks_exact_mut(4).zip(digest) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn salsa20_block(state: &[u32; 16], counter: u64) -> [u32; 16] {
    fn quarter(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
        x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
        x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
        x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
    }
    let mut input = *state;
    input[8] = counter as u32;
    input[9] = (counter >> 32) as u32;
    let mut x = input;
    for _ in 0..10 {
        quarter(&mut x, 0, 4, 8, 12);
        quarter(&mut x, 5, 9, 13, 1);
        quarter(&mut x, 10, 14, 2, 6);
        quarter(&mut x, 15, 3, 7, 11);
        quarter(&mut x, 0, 1, 2, 3);
        quarter(&mut x, 5, 6, 7, 4);
        quarter(&mut x, 10, 11, 8, 9);
        quarter(&mut x, 15, 12, 13, 14);
    }
    let mut i = 0;
    while i < 16 {
        x[i] = x[i].wrapping_add(input[i]);
        i += 1;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    // 官方 zerotier-idtool 生成的身份。
    const OFFICIAL: &str = "ce995ec362:0:0f1bc0a004435ad927c4e559f9a0e8cadc3137cb67b59190af427aaea9e09004058053aa08a4b15f263b557d673210286531b95e9253fc161976a8bf4ab07b51:231de77dd425860519b00a8e22a4ded13a7fb5db4595e56f4241e5ab9262cfb59760d8812b3cf974479f3e730fa29da7b51b698be1a5c2ac9afee3054fbdf92f";

    #[test]
    fn official_identity_validates_and_signs() {
        let identity = Identity::parse(OFFICIAL).unwrap();
        identity.validate().unwrap();
        assert_eq!(identity.secret_string().unwrap(), OFFICIAL);
        let signature = identity.sign(b"message").unwrap();
        assert!(identity.verify(b"message", &signature));
        assert!(!identity.verify(b"other", &signature));
    }

    #[test]
    fn generated_identity_round_trips() {
        let identity = Identity::generate();
        let parsed = Identity::parse(&identity.secret_string().unwrap()).unwrap();
        parsed.validate().unwrap();
        let peer = Identity::generate();
        assert_eq!(identity.agree(&peer), peer.agree(&identity));
    }
}
