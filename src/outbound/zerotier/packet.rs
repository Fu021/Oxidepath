//! ZeroTier packet layout, armor and fragmentation.
use aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, KeyIvInit as _, StreamCipher as _},
};
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey},
};
use hmac::{Hmac, Mac};
use poly1305::Poly1305;
use salsa20::{
    Salsa12,
    cipher::{KeyIvInit, StreamCipher},
};
use sha2::{Digest, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

use super::identity::{Address, Identity};

pub(super) const IV: usize = 0;
pub(super) const DESTINATION: usize = 8;
pub(super) const SOURCE: usize = 13;
pub(super) const FLAGS: usize = 18;
pub(super) const MAC: usize = 19;
pub(super) const VERB: usize = 27;
pub(super) const PAYLOAD: usize = 28;
pub(super) const MIN_SIZE: usize = PAYLOAD;
pub(super) const FRAGMENT_HEADER: usize = 16;
pub(super) const DEFAULT_PHYSICAL_MTU: usize = 1432;
pub(super) const MIN_PHYSICAL_MTU: i64 = 510;
pub(super) const MAX_PHYSICAL_MTU: i64 = 10324;
pub(super) const MAX_SIZE: usize = 7 * DEFAULT_PHYSICAL_MTU;
const FLAG_EXTENDED_ARMOR: u8 = 0x80;
pub(super) const FLAG_FRAGMENTED: u8 = 0x40;
const VERB_COMPRESSED: u8 = 0x80;
const FRAGMENT_INDICATOR: u8 = 0xff;

pub(super) const CIPHER_POLY1305_NONE: u8 = 0;
pub(super) const CIPHER_POLY1305_SALSA2012: u8 = 1;
pub(super) const CIPHER_AES_GMAC_SIV: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Verb {
    Nop = 0x00,
    Hello = 0x01,
    Error = 0x02,
    Ok = 0x03,
    Whois = 0x04,
    Rendezvous = 0x05,
    Frame = 0x06,
    ExtFrame = 0x07,
    Echo = 0x08,
    MulticastLike = 0x09,
    NetworkCredentials = 0x0a,
    NetworkConfigRequest = 0x0b,
    NetworkConfig = 0x0c,
    MulticastGather = 0x0d,
    MulticastFrame = 0x0e,
    PushDirectPaths = 0x10,
    Ack = 0x12,
    QosMeasurement = 0x13,
    UserMessage = 0x14,
    RemoteTrace = 0x15,
    PathNegotiation = 0x16,
}

impl Verb {
    pub(super) fn from_byte(value: u8) -> Option<Self> {
        use Verb::*;
        Some(match value & 0x1f {
            0x00 => Nop,
            0x01 => Hello,
            0x02 => Error,
            0x03 => Ok,
            0x04 => Whois,
            0x05 => Rendezvous,
            0x06 => Frame,
            0x07 => ExtFrame,
            0x08 => Echo,
            0x09 => MulticastLike,
            0x0a => NetworkCredentials,
            0x0b => NetworkConfigRequest,
            0x0c => NetworkConfig,
            0x0d => MulticastGather,
            0x0e => MulticastFrame,
            0x10 => PushDirectPaths,
            0x12 => Ack,
            0x13 => QosMeasurement,
            0x14 => UserMessage,
            0x15 => RemoteTrace,
            0x16 => PathNegotiation,
            _ => return None,
        })
    }
}

/// A whole (reassembled) packet.
#[derive(Clone)]
pub(super) struct Packet(pub(super) Vec<u8>);

impl Packet {
    pub(super) fn new(destination: Address, source: Address, verb: Verb) -> Self {
        let mut data = vec![0u8; MIN_SIZE];
        rand::fill(&mut data[IV..DESTINATION]);
        data[DESTINATION..SOURCE].copy_from_slice(&destination.bytes());
        data[SOURCE..FLAGS].copy_from_slice(&source.bytes());
        data[VERB] = verb as u8;
        Self(data)
    }

    pub(super) fn id(&self) -> u64 {
        u64::from_be_bytes(self.0[IV..DESTINATION].try_into().unwrap())
    }

    pub(super) fn destination(&self) -> Address {
        Address::from_bytes(&self.0[DESTINATION..SOURCE])
    }

    pub(super) fn source(&self) -> Address {
        Address::from_bytes(&self.0[SOURCE..FLAGS])
    }

    pub(super) fn cipher(&self) -> u8 {
        (self.0[FLAGS] & 0x38) >> 3
    }

    fn set_cipher(&mut self, cipher: u8) {
        self.0[FLAGS] = (self.0[FLAGS] & 0xc7) | ((cipher << 3) & 0x38);
    }

    pub(super) fn hops(&self) -> u8 {
        self.0[FLAGS] & 0x07
    }

    pub(super) fn verb(&self) -> Option<Verb> {
        Verb::from_byte(self.0[VERB])
    }

    pub(super) fn raw_verb(&self) -> u8 {
        self.0[VERB] & 0x1f
    }

    pub(super) fn payload(&self) -> &[u8] {
        &self.0[PAYLOAD..]
    }

    pub(super) fn push(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
    }

    pub(super) fn push_u16(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(super) fn push_u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(super) fn push_u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn mangled_key(&self, key: &[u8]) -> [u8; 32] {
        let mut out: [u8; 32] = key[..32].try_into().unwrap();
        for (i, byte) in self.0[..18].iter().enumerate() {
            out[i] ^= byte;
        }
        out[18] ^= self.0[FLAGS] & 0xf8;
        out[19] ^= self.0.len() as u8;
        out[20] ^= (self.0.len() >> 8) as u8;
        out
    }

    fn salsa_stream(&self, key: &[u8], length: usize) -> Vec<u8> {
        let key = self.mangled_key(key);
        let nonce: [u8; 8] = self.0[IV..DESTINATION].try_into().unwrap();
        let mut stream = vec![0u8; 64 + length];
        Salsa12::new(&key.into(), &nonce.into()).apply_keystream(&mut stream);
        stream
    }

    /// Salsa20/12 with a Poly1305 MAC, or MAC only when `encrypt` is false.
    pub(super) fn armor(&mut self, key: &[u8], encrypt: bool) {
        self.set_cipher(if encrypt {
            CIPHER_POLY1305_SALSA2012
        } else {
            CIPHER_POLY1305_NONE
        });
        let stream = self.salsa_stream(key, self.0.len() - VERB);
        if encrypt {
            for (byte, key) in self.0[VERB..].iter_mut().zip(&stream[64..]) {
                *byte ^= key;
            }
        }
        let tag = Poly1305::new(stream[..32].into()).compute_unpadded(&self.0[VERB..]);
        self.0[MAC..VERB].copy_from_slice(&tag[..8]);
    }

    pub(super) fn armor_aes(&mut self, keys: &GmacSiv) {
        self.set_cipher(CIPHER_AES_GMAC_SIV);
        let (head, payload) = self.0.split_at_mut(VERB);
        let iv: [u8; 8] = head[IV..DESTINATION].try_into().unwrap();
        let opaque = keys.seal(&iv, &head[DESTINATION..MAC], payload);
        head[IV..DESTINATION].copy_from_slice(&opaque[..8]);
        head[MAC..VERB].copy_from_slice(&opaque[8..]);
    }

    /// HELLO armor that also hides everything after the MAC from passive observers.
    pub(super) fn armor_extended(&mut self, key: &[u8], peer: &Identity) {
        self.0[FLAGS] |= FLAG_EXTENDED_ARMOR;
        self.armor(key, false);
        let mut ephemeral = [0u8; 32];
        rand::fill(&mut ephemeral);
        let secret = StaticSecret::from(ephemeral);
        let shared = secret.diffie_hellman(&PublicKey::from(
            <[u8; 32]>::try_from(&peer.public[..32]).unwrap(),
        ));
        let digest = Sha512::digest(shared.as_bytes());
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&self.0[..12]);
        ctr::Ctr128BE::<Aes256>::new(digest[..32].into(), &iv.into())
            .apply_keystream(&mut self.0[MAC..]);
        self.0
            .extend_from_slice(PublicKey::from(&secret).as_bytes());
    }

    /// Verifies and decrypts in place; `identity` opens extended armor addressed to it.
    pub(super) fn dearmor(
        &mut self,
        key: &[u8],
        aes: Option<&GmacSiv>,
        identity: Option<&Identity>,
    ) -> bool {
        let cipher = self.cipher();
        if self.0[FLAGS] & FLAG_EXTENDED_ARMOR != 0 && cipher == CIPHER_POLY1305_NONE {
            if self.0.len() < MIN_SIZE + 32 {
                return false;
            }
            let at = self.0.len() - 32;
            let Some(key) = identity.and_then(|id| id.agree_ephemeral(&self.0[at..])) else {
                return false;
            };
            let mut iv = [0u8; 16];
            iv[..12].copy_from_slice(&self.0[..12]);
            ctr::Ctr128BE::<Aes256>::new(&key.into(), &iv.into())
                .apply_keystream(&mut self.0[MAC..at]);
            self.0.truncate(at);
        }
        match cipher {
            CIPHER_AES_GMAC_SIV => {
                let owned;
                let keys = match aes {
                    Some(keys) => keys,
                    None => {
                        owned = GmacSiv::new(key);
                        &owned
                    }
                };
                let mut opaque = [0u8; 16];
                opaque[..8].copy_from_slice(&self.0[IV..DESTINATION]);
                opaque[8..].copy_from_slice(&self.0[MAC..VERB]);
                let flags = self.0[FLAGS];
                self.0[FLAGS] &= 0xf8;
                let (head, payload) = self.0.split_at_mut(VERB);
                let opened = keys.open(&opaque, &head[DESTINATION..MAC], payload);
                self.0[FLAGS] = flags;
                opened
            }
            CIPHER_POLY1305_NONE | CIPHER_POLY1305_SALSA2012 => {
                let stream = self.salsa_stream(key, self.0.len() - VERB);
                let tag = Poly1305::new(stream[..32].into()).compute_unpadded(&self.0[VERB..]);
                if tag[..8] != self.0[MAC..VERB] {
                    return false;
                }
                if cipher == CIPHER_POLY1305_SALSA2012 {
                    for (byte, key) in self.0[VERB..].iter_mut().zip(&stream[64..]) {
                        *byte ^= key;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Encrypts or decrypts one field with the unmangled key (HELLO moon list).
    pub(super) fn crypt_field(&mut self, key: &[u8], start: usize, length: usize) {
        let mut nonce: [u8; 8] = self.0[IV..DESTINATION].try_into().unwrap();
        nonce[7] &= 0xf8;
        let key: [u8; 32] = key[..32].try_into().unwrap();
        Salsa12::new(&key.into(), &nonce.into())
            .apply_keystream(&mut self.0[start..start + length]);
    }

    pub(super) fn uncompress(&mut self) -> bool {
        if self.0[VERB] & VERB_COMPRESSED == 0 {
            return true;
        }
        let Some(payload) = lz4_block_decompress(&self.0[PAYLOAD..], MAX_SIZE - PAYLOAD) else {
            return false;
        };
        self.0.truncate(PAYLOAD);
        self.0.extend_from_slice(&payload);
        self.0[VERB] &= !VERB_COMPRESSED;
        true
    }

    /// Splits for the wire: the head keeps the header, fragments carry the rest.
    pub(super) fn fragments(mut self, mtu: usize) -> Vec<Vec<u8>> {
        if self.0.len() <= mtu {
            return vec![self.0];
        }
        // FRAGMENTED 标志参与密钥混淆，必须在加密前由调用方设置。
        debug_assert!(self.0[FLAGS] & FLAG_FRAGMENTED != 0);
        let tail = self.0.split_off(mtu);
        let chunk = mtu - FRAGMENT_HEADER;
        let count = 1 + tail.len().div_ceil(chunk);
        let mut out = Vec::with_capacity(count);
        let id = self.0[IV..DESTINATION].to_vec();
        let destination = self.0[DESTINATION..SOURCE].to_vec();
        out.push(self.0);
        for (index, piece) in tail.chunks(chunk).enumerate() {
            let mut fragment = Vec::with_capacity(FRAGMENT_HEADER + piece.len());
            fragment.extend_from_slice(&id);
            fragment.extend_from_slice(&destination);
            fragment.push(FRAGMENT_INDICATOR);
            fragment.push(((count as u8) << 4) | (index as u8 + 1));
            fragment.push(0);
            fragment.extend_from_slice(piece);
            out.push(fragment);
        }
        out
    }
}

/// A received datagram: either a packet head or one fragment of a larger packet.
pub(super) enum Wire<'a> {
    Head {
        fragmented: bool,
        data: &'a [u8],
    },
    Fragment {
        id: u64,
        destination: Address,
        total: usize,
        number: usize,
        data: &'a [u8],
    },
}

pub(super) fn classify(data: &[u8]) -> Option<Wire<'_>> {
    if data.len() > FRAGMENT_HEADER && data[13] == FRAGMENT_INDICATOR {
        let total = (data[14] >> 4) as usize;
        let number = (data[14] & 0x0f) as usize;
        if total < 2 || number == 0 || number >= total {
            return None;
        }
        return Some(Wire::Fragment {
            id: u64::from_be_bytes(data[..8].try_into().unwrap()),
            destination: Address::from_bytes(&data[8..13]),
            total,
            number,
            data: &data[FRAGMENT_HEADER..],
        });
    }
    (data.len() >= MIN_SIZE && data.len() <= MAX_SIZE).then(|| Wire::Head {
        fragmented: data[FLAGS] & FLAG_FRAGMENTED != 0,
        data,
    })
}

/// AES-GMAC-SIV keys derived from a 48-byte peer key.
pub(super) struct GmacSiv {
    authentication: LessSafeKey,
    encryption: Aes256,
    stream: EncryptingKey,
}

impl GmacSiv {
    pub(super) fn new(key: &[u8]) -> Self {
        let derive = |label: u8| {
            let mut message = [0u8; 13];
            message[4..7].copy_from_slice(&[b'Z', b'T', label]);
            message[9..].copy_from_slice(&384u32.to_be_bytes());
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&key[..48]).unwrap();
            mac.update(&message);
            let out = mac.finalize().into_bytes();
            <[u8; 32]>::try_from(&out[..32]).unwrap()
        };
        let encryption_key = derive(b'1');
        // Prepare the per-peer keys once. Use the same runtime-dispatched AES backend
        // as the other tunnels for bulk data without requiring ARMv8 crypto extensions.
        let gcm = UnboundKey::new(&AES_256_GCM, &derive(b'0')).expect("256-bit authentication key");
        let ctr = UnboundCipherKey::new(&AES_256, &encryption_key).expect("256-bit encryption key");
        Self {
            authentication: LessSafeKey::new(gcm),
            encryption: Aes256::new(&encryption_key.into()),
            stream: EncryptingKey::ctr(ctr).expect("AES-256 supports CTR"),
        }
    }

    fn gmac(&self, iv: &[u8], aad: &[u8], plaintext: &[u8]) -> [u8; 8] {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(iv);
        let padded = aad.len().div_ceil(16) * 16;
        let mut input = vec![0u8; padded + plaintext.len()];
        input[..aad.len()].copy_from_slice(aad);
        input[padded..].copy_from_slice(plaintext);
        let tag = self
            .authentication
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&input),
                &mut [],
            )
            .expect("bounded ZeroTier frame");
        let tag = tag.as_ref();
        std::array::from_fn(|i| tag[i] ^ tag[8 + i])
    }

    fn ctr(&self, opaque: &[u8; 16], data: &mut [u8]) {
        let mut counter = *opaque;
        counter[12] &= 0x7f;
        self.stream
            .less_safe_encrypt(data, EncryptionContext::Iv128(counter.into()))
            .expect("bounded ZeroTier frame");
    }

    fn seal(&self, iv: &[u8; 8], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        let mut synthetic = [0u8; 16];
        synthetic[..8].copy_from_slice(iv);
        synthetic[8..].copy_from_slice(&self.gmac(iv, aad, data));
        let mut block = synthetic.into();
        self.encryption.encrypt_block(&mut block);
        let opaque: [u8; 16] = block.into();
        self.ctr(&opaque, data);
        opaque
    }

    fn open(&self, opaque: &[u8; 16], aad: &[u8], data: &mut [u8]) -> bool {
        let mut block = (*opaque).into();
        self.encryption.decrypt_block(&mut block);
        let synthetic: [u8; 16] = block.into();
        self.ctr(opaque, data);
        bool::from(self.gmac(&synthetic[..8], aad, data).ct_eq(&synthetic[8..]))
    }
}

/// LZ4 block format decoder bounded by `limit` output bytes.
fn lz4_block_decompress(input: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    let read_length = |i: &mut usize, mut length: usize| -> Option<usize> {
        if length == 15 {
            loop {
                let byte = *input.get(*i)?;
                *i += 1;
                length += byte as usize;
                if byte != 255 {
                    break;
                }
            }
        }
        Some(length)
    };
    loop {
        let token = *input.get(i)?;
        i += 1;
        let literals = read_length(&mut i, (token >> 4) as usize)?;
        out.extend_from_slice(input.get(i..i + literals)?);
        i += literals;
        if out.len() > limit {
            return None;
        }
        if i == input.len() {
            return (!out.is_empty()).then_some(out);
        }
        let offset = u16::from_le_bytes([*input.get(i)?, *input.get(i + 1)?]) as usize;
        i += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let length = read_length(&mut i, (token & 0x0f) as usize)? + 4;
        if out.len() + length > limit {
            return None;
        }
        let start = out.len() - offset;
        for k in 0..length {
            out.push(out[start + k]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armor_round_trips() {
        let key = [7u8; 48];
        let mut packet = Packet::new(Address::new(1), Address::new(2), Verb::Echo);
        packet.push(b"payload");
        let original = packet.0.clone();
        for encrypt in [false, true] {
            let mut sealed = Packet(original.clone());
            sealed.armor(&key, encrypt);
            assert!(sealed.dearmor(&key, None, None));
            assert_eq!(sealed.payload(), b"payload");
        }
        let aes = GmacSiv::new(&key);
        let mut sealed = Packet(original.clone());
        sealed.armor_aes(&aes);
        assert_ne!(sealed.payload(), b"payload");
        assert!(sealed.dearmor(&key, Some(&aes), None));
        assert_eq!(sealed.payload(), b"payload");
        sealed.0[30] ^= 1;
        sealed.armor_aes(&aes);
        sealed.0[29] ^= 1;
        assert!(!sealed.dearmor(&key, Some(&aes), None));
    }

    #[test]
    fn frame_matches_the_previous_packet_format() {
        // Fixed frame from the previous backend, crossing a block boundary.
        let key = [7u8; 48];
        let aes = GmacSiv::new(&key);
        let mut packet = Packet::new(Address::new(1), Address::new(2), Verb::Frame);
        packet.0[IV..DESTINATION].copy_from_slice(&17u64.to_be_bytes());
        let data: [u8; 17] = std::array::from_fn(|i| i as u8);
        packet.push(&data);
        packet.armor_aes(&aes);
        assert_eq!(
            hex::encode(&packet.0),
            "ef13f202625f9cd6000000000100000000021870ac1370b802eaf917b3f4d736c5610411f32ce59bd2b3995c8d"
        );
        assert!(packet.dearmor(&key, Some(&aes), None));
        assert_eq!(packet.payload(), data);
    }

    #[test]
    fn lz4_literals_and_matches() {
        // "abcabcabcabc"：3 个字面量后接偏移 3、长度 9 的匹配。
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x00];
        assert_eq!(lz4_block_decompress(&block[..6], 100), None);
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'!'];
        assert_eq!(lz4_block_decompress(&block, 100).unwrap(), b"abcabcabcabc!");
    }

    #[test]
    fn fragments_carry_the_tail() {
        let mut packet = Packet::new(Address::new(1), Address::new(2), Verb::Frame);
        packet.push(&[9u8; 3000]);
        packet.0[FLAGS] |= FLAG_FRAGMENTED;
        let pieces = packet.clone().fragments(1432);
        assert_eq!(pieces.len(), 3);
        assert!(pieces[0][FLAGS] & FLAG_FRAGMENTED != 0);
        let rebuilt: Vec<u8> = pieces[0]
            .iter()
            .chain(pieces[1..].iter().flat_map(|p| &p[FRAGMENT_HEADER..]))
            .copied()
            .collect();
        assert_eq!(rebuilt[PAYLOAD..], packet.0[PAYLOAD..]);
    }
}
