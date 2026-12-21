//! AEZ v5 with a 48-byte key, 16-byte nonce, 16-byte tag and no associated
//! data, as `aez-384` uses it through `Yawning/aez`.
//!
//! This follows that package's reference code path. AEZ enciphers the whole
//! message with the tag appended as zeros, so sealing is not detached.

use aes::{Block, hazmat::cipher_round};

type B = [u8; 16];

const ZERO: B = [0; 16];

pub(crate) struct Aez {
    i: [B; 2],
    j: [B; 3],
    l: [B; 8],
}

fn xor(a: &B, b: &[u8]) -> B {
    let mut out = *a;
    for (byte, other) in out.iter_mut().zip(b) {
        *byte ^= other;
    }
    out
}

fn xor_into(target: &mut [u8], b: &B) {
    for (byte, other) in target.iter_mut().zip(b) {
        *byte ^= other;
    }
}

fn double(block: &mut B) {
    let carry = block[0] >> 7;
    for index in 0..15 {
        block[index] = (block[index] << 1) | (block[index + 1] >> 7);
    }
    block[15] = (block[15] << 1) ^ (carry * 135);
}

fn multiply(mut x: usize, source: &B) -> B {
    let mut t = *source;
    let mut result = ZERO;
    while x != 0 {
        if x & 1 != 0 {
            result = xor(&result, &t);
        }
        double(&mut t);
        x >>= 1;
    }
    result
}

fn padded(source: &[u8]) -> B {
    let mut block = ZERO;
    block[..source.len()].copy_from_slice(source);
    block[source.len()] = 0x80;
    block
}

fn block(source: &[u8]) -> B {
    source[..16].try_into().expect("AEZ block")
}

impl Aez {
    pub(crate) fn new(key: &[u8; 48]) -> Self {
        let i0 = block(&key[..16]);
        let j0 = block(&key[16..32]);
        let mut l = [ZERO; 8];
        l[1] = block(&key[32..]);
        l[2] = multiply(2, &l[1]);
        l[3] = xor(&l[2], &l[1]);
        l[4] = multiply(2, &l[2]);
        l[5] = xor(&l[4], &l[1]);
        l[6] = multiply(2, &l[3]);
        l[7] = xor(&l[6], &l[1]);
        let j1 = multiply(2, &j0);
        Self {
            i: [i0, multiply(2, &i0)],
            j: [j0, j1, multiply(2, &j1)],
            l,
        }
    }

    fn rounds(&self, mut state: B, keys: &[&B]) -> B {
        let block = Block::from_mut_slice(&mut state);
        for key in keys {
            cipher_round(block, Block::from_slice(key.as_slice()));
        }
        state
    }

    /// Four AES rounds keyed J, I, L and zero over `j ^ i ^ l ^ source`.
    fn aes4(&self, j: &B, i: &B, l: &B, source: &[u8]) -> B {
        let state = xor(&xor(&xor(j, i), l), source);
        self.rounds(state, &[&self.j[0], &self.i[0], &self.l[1], &ZERO])
    }

    /// Ten AES rounds keyed I, J, L repeating, over `source ^ l`.
    fn aes10(&self, l: &B, source: &[u8]) -> B {
        let (i, j, k) = (&self.i[0], &self.j[0], &self.l[1]);
        self.rounds(xor(l, source), &[i, j, k, i, j, k, i, j, k, i])
    }

    fn hash(&self, nonce: &[u8], tau_bits: u32) -> B {
        let mut tau = ZERO;
        tau[12..].copy_from_slice(&tau_bits.to_be_bytes());
        let mut sum = self.aes4(&xor(&self.j[0], &self.j[1]), &self.i[1], &self.l[1], &tau);
        let mut i = self.i[1];
        let mut rest = nonce;
        let mut index = 1;
        while rest.len() >= 16 {
            sum = xor(
                &sum,
                &self.aes4(&self.j[2], &i, &self.l[index % 8], &rest[..16]),
            );
            rest = &rest[16..];
            if index % 8 == 0 {
                double(&mut i);
            }
            index += 1;
        }
        if !rest.is_empty() || nonce.is_empty() {
            sum = xor(
                &sum,
                &self.aes4(&self.j[2], &self.i[0], &self.l[0], &padded(rest)),
            );
        }
        sum
    }

    fn prf(&self, delta: &B) -> B {
        self.aes10(&self.l[3], delta)
    }

    fn encipher(&self, delta: &B, data: &mut [u8], decrypt: bool) {
        match data.len() {
            0 => {}
            1..32 => self.tiny(delta, data, decrypt),
            _ => self.core(delta, data, usize::from(decrypt)),
        }
    }

    fn core(&self, delta: &B, data: &mut [u8], d: usize) {
        let length = data.len();
        let fragment = length % 32;
        let initial = length - fragment - 32;
        let (mut x, mut y) = (ZERO, ZERO);

        let mut i = self.i[1];
        for (index, pair) in data[..initial].chunks_exact_mut(32).enumerate() {
            let index = index + 1;
            let tmp = self.aes4(&self.j[0], &i, &self.l[index % 8], &pair[16..]);
            xor_into(&mut pair[..16], &tmp);
            let tmp = self.aes4(&ZERO, &self.i[0], &self.l[0], &pair[..16]);
            xor_into(&mut pair[16..], &tmp);
            x = xor(&x, &pair[16..]);
            if index % 8 == 0 {
                double(&mut i);
            }
        }

        let tail = &data[initial..initial + fragment];
        if fragment >= 16 {
            x = xor(&x, &self.aes4(&ZERO, &self.i[1], &self.l[4], &tail[..16]));
            x = xor(
                &x,
                &self.aes4(&ZERO, &self.i[1], &self.l[5], &padded(&tail[16..])),
            );
        } else if fragment > 0 {
            x = xor(&x, &self.aes4(&ZERO, &self.i[1], &self.l[4], &padded(tail)));
        }

        let last = length - 32;
        let l = &self.l[(1 + d) % 8];
        let tmp = self.aes4(&ZERO, &self.i[1], l, &data[last + 16..]);
        let first = xor(&xor(&xor(&x, &data[last..last + 16]), delta), &tmp);
        data[last..last + 16].copy_from_slice(&first);
        let tmp = self.aes10(l, &first);
        xor_into(&mut data[last + 16..], &tmp);
        let s = xor(&first, &data[last + 16..]);

        let mut i = self.i[1];
        for (index, pair) in data[..initial].chunks_exact_mut(32).enumerate() {
            let index = index + 1;
            let tmp = self.aes4(&self.j[1], &i, &self.l[index % 8], &s);
            xor_into(&mut pair[..16], &tmp);
            xor_into(&mut pair[16..], &tmp);
            y = xor(&y, &pair[..16]);
            let tmp = self.aes4(&ZERO, &self.i[0], &self.l[0], &pair[16..]);
            xor_into(&mut pair[..16], &tmp);
            let tmp = self.aes4(&self.j[0], &i, &self.l[index % 8], &pair[..16]);
            xor_into(&mut pair[16..], &tmp);
            let (left, right) = pair.split_at_mut(16);
            left.swap_with_slice(right);
            if index % 8 == 0 {
                double(&mut i);
            }
        }

        let mut offset = initial;
        let mut remaining = fragment;
        let finish = |offset: usize, remaining: usize, l: &B, y: &mut B, data: &mut [u8]| {
            let mut tmp = self.aes10(l, &s);
            for (byte, source) in tmp.iter_mut().zip(&data[offset..offset + remaining]) {
                *byte ^= source;
            }
            data[offset..offset + remaining].copy_from_slice(&tmp[..remaining]);
            *y = xor(
                y,
                &self.aes4(&ZERO, &self.i[1], l, &padded(&tmp[..remaining])),
            );
        };
        if remaining >= 16 {
            let tmp = self.aes10(&self.l[4], &s);
            xor_into(&mut data[offset..offset + 16], &tmp);
            y = xor(
                &y,
                &self.aes4(&ZERO, &self.i[1], &self.l[4], &data[offset..offset + 16]),
            );
            offset += 16;
            remaining -= 16;
            finish(offset, remaining, &self.l[5], &mut y, data);
        } else if remaining > 0 {
            finish(offset, remaining, &self.l[4], &mut y, data);
        }

        let l = &self.l[(2 - d) % 8];
        let tmp = self.aes10(l, &data[last + 16..]);
        xor_into(&mut data[last..last + 16], &tmp);
        let tmp = self.aes4(&ZERO, &self.i[1], l, &data[last..last + 16]);
        let second = xor(&xor(&xor(&tmp, &data[last + 16..]), delta), &y);
        data[last + 16..].copy_from_slice(&second);
        let (left, right) = data[last..].split_at_mut(16);
        left.swap_with_slice(right);
    }

    fn tiny(&self, delta: &B, data: &mut [u8], decrypt: bool) {
        let n = data.len();
        let half = n.div_ceil(2);
        let (i, rounds) = match n {
            1 => (7, 24),
            2 => (7, 16),
            3..16 => (7, 10),
            _ => (6, 8),
        };
        let mut left = ZERO;
        let mut right = ZERO;
        left[..half].copy_from_slice(&data[..half]);
        right[..half].copy_from_slice(&data[n / 2..n / 2 + half]);
        let (mut mask, mut pad) = (0x00u8, 0x80u8);
        if n & 1 != 0 {
            for k in 0..n / 2 {
                right[k] = (right[k] << 4) | (right[k + 1] >> 4);
            }
            right[n / 2] <<= 4;
            pad = 0x08;
            mask = 0xf0;
        }
        let (mut j, step): (isize, isize) = if decrypt {
            if n < 16 {
                let mut buffer = ZERO;
                buffer[..n].copy_from_slice(data);
                buffer[0] |= 0x80;
                let tmp = self.aes4(&ZERO, &self.i[1], &self.l[3], &xor(delta, &buffer));
                left[0] ^= tmp[0] & 0x80;
            }
            (rounds - 1, -1)
        } else {
            (0, 1)
        };
        let round = |source: &B, counter: isize| {
            let mut buffer = ZERO;
            buffer[..half].copy_from_slice(&source[..half]);
            buffer[n / 2] = (buffer[n / 2] & mask) | pad;
            let mut buffer = xor(&buffer, delta);
            buffer[15] ^= counter as u8;
            self.aes4(&ZERO, &self.i[1], &self.l[i], &buffer)
        };
        for _ in 0..rounds / 2 {
            left = xor(&left, &round(&right, j));
            right = xor(&right, &round(&left, j + step));
            j += 2 * step;
        }
        let mut buffer = [0u8; 32];
        buffer[..n / 2].copy_from_slice(&right[..n / 2]);
        buffer[n / 2..n / 2 + half].copy_from_slice(&left[..half]);
        if n & 1 != 0 {
            for k in (n / 2 + 1..n).rev() {
                buffer[k] = (buffer[k] >> 4) | (buffer[k - 1] << 4);
            }
            buffer[n / 2] = (left[0] >> 4) | (right[n / 2] & 0xf0);
        }
        data.copy_from_slice(&buffer[..n]);
        if n < 16 && !decrypt {
            buffer[n..16].fill(0);
            buffer[0] |= 0x80;
            let tmp = self.aes4(&ZERO, &self.i[1], &self.l[3], &xor(delta, &buffer[..16]));
            data[0] ^= tmp[0] & 0x80;
        }
    }

    /// Encrypts `data` and returns the 16 bytes that follow it on the wire.
    pub(crate) fn seal(&self, nonce: &[u8], data: &mut [u8]) -> [u8; 16] {
        let delta = self.hash(nonce, 128);
        if data.is_empty() {
            return self.prf(&delta);
        }
        let length = data.len();
        let mut buffer = Vec::with_capacity(length + 16);
        buffer.extend_from_slice(data);
        buffer.extend_from_slice(&ZERO);
        self.encipher(&delta, &mut buffer, false);
        data.copy_from_slice(&buffer[..length]);
        block(&buffer[length..])
    }

    /// Decrypts a ciphertext followed by its 16 trailing bytes in place.
    pub(crate) fn open(&self, nonce: &[u8], data: &mut [u8]) -> bool {
        let delta = self.hash(nonce, 128);
        if data.len() == 16 {
            let expected = self.prf(&delta);
            return bool::from(subtle::ConstantTimeEq::ct_eq(expected.as_slice(), &*data));
        }
        self.encipher(&delta, data, true);
        let tail = data.len() - 16;
        data[tail..].iter().fold(0u8, |sum, byte| sum | byte) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::Aez;

    fn pattern(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 7) as u8).wrapping_add(seed))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Produced by `Yawning/aez` `New(key).Seal(nil, nonce, message, nil)`.
    const VECTORS: &[(usize, &str)] = &[
        (0, "e75d93704d1188aceeae929e1c85b920"),
        (1, "0badf1ada77bd900ab969292d9fde6e371"),
        (2, "6f0001f169e3b94efb9b7673238bea0c4c83"),
        (3, "151bd165ebaf7da350ed65600afba80cd9ceab"),
        (
            15,
            "2df705f14edb94968d7843daa07f3e848da65042b7c9e68af859b2278e782a",
        ),
        (
            16,
            "e3d2025e927b5bbffd449efd0fb7e2a8967be3371a75a94e671ad3ca1a4815f4",
        ),
        (
            17,
            "94785eb4e9eea39ed8dbaa4b21db06bf868845e1f3cd072ea67439544151af1b53",
        ),
        (
            33,
            "0fc9852a5b86e12b11469308c15bc2491d5d54745a60d30349ccc35b50022b61e8aade2ca147e60c2a1ec0fab2262a049a",
        ),
        (
            65,
            "d6c283cea4e87ce298efb6db1c475adf7e291980bed398184d6862b88dfa4be9e8c9cbb971bfd42c642f9f675208f8c511f14aca872c1521c51683b985225c565e614a212064bc5cee8f44436946754cdb",
        ),
        (
            100,
            "405dcd4e489d4da0af1aeb9b67e117e7e8f6f198d9351a75250fddc1e27c241ddc8c3cef1f4a22a311ca4178f911d69c4030012bae6f25893ff6ecbce7f034786bf3a3d9076f123f19fc247bad65edadc3575585d3a9a0295b416e69c037ee44b3c47ae19bad3d7918ccec259208ec0c4563f38b",
        ),
    ];

    #[test]
    fn matches_reference_and_round_trips() {
        let key: [u8; 48] = pattern(48, 3).try_into().unwrap();
        let nonce = pattern(16, 9);
        let aez = Aez::new(&key);
        for &(length, expected) in VECTORS {
            let mut data = pattern(length, 1);
            let tag = aez.seal(&nonce, &mut data);
            data.extend_from_slice(&tag);
            assert_eq!(hex(&data), expected, "length {length}");
            let mut tampered = data.clone();
            assert!(aez.open(&nonce, &mut data), "length {length}");
            assert_eq!(data[..length], pattern(length, 1)[..]);
            tampered[0] ^= 1;
            assert!(!aez.open(&nonce, &mut tampered), "length {length}");
        }
    }
}
