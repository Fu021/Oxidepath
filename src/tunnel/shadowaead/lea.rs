//! The LEA block cipher (KS X 3246), encryption only, for `lea-*-gcm`.

use aes::cipher::{
    Block, BlockBackend, BlockCipher, BlockClosure, BlockEncrypt, BlockSizeUser, Key, KeyInit,
    KeySizeUser, ParBlocksSizeUser,
    consts::{U1, U16, U24, U32},
    inout::InOut,
};

const DELTA: [u32; 8] = [
    0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec, 0x715ea49e, 0xc785da0a, 0xe04ef22a, 0xe5c40957,
];
const SHIFTS: [u32; 6] = [1, 3, 6, 11, 13, 17];

#[derive(Clone)]
struct RoundKeys {
    keys: [[u32; 6]; 32],
    rounds: usize,
}

impl RoundKeys {
    fn new(key: &[u8]) -> Self {
        let mut t = [0u32; 8];
        for (word, chunk) in t.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("LEA key word"));
        }
        let mut keys = [[0u32; 6]; 32];
        let rounds = match key.len() {
            16 => 24,
            24 => 28,
            _ => 32,
        };
        for (round, round_key) in keys[..rounds].iter_mut().enumerate() {
            let shift = round as u32;
            match key.len() {
                16 => {
                    let delta = DELTA[round % 4];
                    for k in 0..4 {
                        t[k] = t[k]
                            .wrapping_add(delta.rotate_left(shift + k as u32))
                            .rotate_left(SHIFTS[k]);
                    }
                    *round_key = [t[0], t[1], t[2], t[1], t[3], t[1]];
                }
                24 => {
                    let delta = DELTA[round % 6];
                    for k in 0..6 {
                        t[k] = t[k]
                            .wrapping_add(delta.rotate_left(shift + k as u32))
                            .rotate_left(SHIFTS[k]);
                    }
                    round_key.copy_from_slice(&t[..6]);
                }
                _ => {
                    let delta = DELTA[round % 8];
                    for k in 0..6 {
                        let index = (6 * round + k) % 8;
                        t[index] = t[index]
                            .wrapping_add(delta.rotate_left(shift + k as u32))
                            .rotate_left(SHIFTS[k]);
                        round_key[k] = t[index];
                    }
                }
            }
        }
        Self { keys, rounds }
    }

    fn encrypt(&self, block: &mut [u8]) {
        let mut x = [0u32; 4];
        for (word, chunk) in x.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("LEA block word"));
        }
        for k in &self.keys[..self.rounds] {
            x = [
                (x[0] ^ k[0]).wrapping_add(x[1] ^ k[1]).rotate_left(9),
                (x[1] ^ k[2]).wrapping_add(x[2] ^ k[3]).rotate_right(5),
                (x[2] ^ k[4]).wrapping_add(x[3] ^ k[5]).rotate_right(3),
                x[0],
            ];
        }
        for (chunk, word) in block.chunks_exact_mut(4).zip(x) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }
}

struct Backend<'a>(&'a RoundKeys);

impl BlockSizeUser for Backend<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Backend<'_> {
    type ParBlocksSize = U1;
}

impl BlockBackend for Backend<'_> {
    fn proc_block(&mut self, mut block: InOut<'_, '_, Block<Self>>) {
        let mut state = block.clone_in();
        self.0.encrypt(&mut state);
        *block.get_out() = state;
    }
}

macro_rules! lea {
    ($name:ident, $size:ty) => {
        #[derive(Clone)]
        pub(crate) struct $name(RoundKeys);

        impl KeySizeUser for $name {
            type KeySize = $size;
        }

        impl KeyInit for $name {
            fn new(key: &Key<Self>) -> Self {
                Self(RoundKeys::new(key))
            }
        }

        impl BlockSizeUser for $name {
            type BlockSize = U16;
        }

        impl BlockCipher for $name {}

        impl BlockEncrypt for $name {
            fn encrypt_with_backend(&self, f: impl BlockClosure<BlockSize = U16>) {
                f.call(&mut Backend(&self.0));
            }
        }
    };
}

lea!(Lea128, U16);
lea!(Lea192, U24);
lea!(Lea256, U32);

#[cfg(test)]
mod tests {
    use aes_gcm::{AesGcm, aead::Aead, aead::KeyInit, aead::consts::U12};

    use super::{Lea128, Lea192, Lea256};

    fn pattern(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 7) as u8).wrapping_add(seed))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn seal<C>(key_len: usize) -> String
    where
        AesGcm<C, U12>: KeyInit + Aead,
    {
        let gcm = AesGcm::<C, U12>::new_from_slice(&pattern(key_len, 5)).unwrap();
        let sealed = gcm
            .encrypt(pattern(12, 2).as_slice().into(), pattern(37, 1).as_slice())
            .unwrap();
        assert_eq!(
            gcm.decrypt(pattern(12, 2).as_slice().into(), sealed.as_slice())
                .unwrap(),
            pattern(37, 1)
        );
        hex(&sealed)
    }

    // Produced by `cipher.NewGCM` over `go-krypto` `lea.NewCipher`.
    #[test]
    fn gcm_matches_reference() {
        assert_eq!(
            seal::<Lea128>(16),
            "7d7b39140280891eaac2a0034319e1c564e62284e8a231c4899586843b1bfca1ca83295ff2da6e3f1a263b4d30d278174762997b74"
        );
        assert_eq!(
            seal::<Lea192>(24),
            "d9e490c02a795fc0a09c483a7a35c59aa78e17e56a3f904f4daef286a4563ea22a5310ee5110b245e5f7f27e53658799cf82b77228"
        );
        assert_eq!(
            seal::<Lea256>(32),
            "a3d2f65a796e3d5e9f7c4aaf4a8ddd0052245e4544c97c8ffad0df14399cf8c633494260b1701b2f02285f65015b1835b0963d9d83"
        );
    }
}
