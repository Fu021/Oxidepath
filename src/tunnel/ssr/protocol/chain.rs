use super::{Hash, invalid_data, random_bytes, rc4_for, verify};
use crate::tunnel::ssr::cipher::Rc4;
use std::io;

pub(super) struct XorShift(u64, u64);

impl XorShift {
    pub(super) fn new(seed: &[u8]) -> Self {
        Self(
            u64::from_le_bytes(seed[..8].try_into().expect("first seed")),
            u64::from_le_bytes(seed[8..16].try_into().expect("second seed")),
        )
    }

    pub(super) fn modulo(&mut self, modulus: usize) -> usize {
        (self.next() % modulus as u64) as usize
    }

    fn for_length(hash: &[u8], size: usize) -> Self {
        let mut state = Self::new(hash);
        state.0 = (state.0 & !0xffff) | size as u64;
        for _ in 0..4 {
            state.next();
        }
        state
    }

    fn next(&mut self) -> u64 {
        let (mut first, second) = (self.0, self.1);
        self.0 = second;
        first ^= first << 23;
        self.1 = first ^ second ^ (first >> 17) ^ (second >> 26);
        self.1.wrapping_add(second)
    }
}

pub(super) struct Padding {
    tables: Option<[Vec<usize>; 2]>,
    overhead: usize,
}

impl Padding {
    pub(super) fn new(variant_b: bool, key: &[u8], overhead: u16) -> Self {
        let tables = variant_b.then(|| {
            let mut generator = XorShift::new(key);
            [8, 16].map(|limit| {
                let count = generator.modulo(limit) + limit / 2;
                let mut values: Vec<_> = (0..count)
                    .map(|_| generator.modulo(2340) % 2040 % 1440)
                    .collect();
                values.sort_unstable();
                values
            })
        });
        Self {
            tables,
            overhead: usize::from(overhead),
        }
    }

    fn layout(&self, hash: &[u8], size: usize) -> (usize, usize) {
        if size > 1440 || (size == 1440 && self.tables.is_some()) {
            return (0, 0);
        }
        let mut generator = XorShift::for_length(hash, size);
        let padding = self.length(size, &mut generator);
        let position = if size > 0 && padding > 0 {
            (generator.next() % 8_589_934_609 % padding as u64) as usize
        } else {
            0
        };
        (padding, position)
    }

    fn length(&self, size: usize, generator: &mut XorShift) -> usize {
        if let Some([first, second]) = &self.tables {
            let wanted = size + self.overhead;
            let index = first.partition_point(|value| *value < wanted);
            if let Some(value) = first.get(index + generator.modulo(first.len())) {
                return value - wanted;
            }
            let index = second.partition_point(|value| *value < wanted);
            let offset = generator.modulo(second.len());
            if let Some(value) = second.get(index + offset) {
                return value - wanted;
            }
            if offset < second.len() - 1 {
                return 0;
            }
        }
        generator.modulo(match size {
            1301.. => 31,
            901..=1300 => 127,
            401..=900 => 521,
            _ => 1021,
        })
    }
}

struct Direction {
    hash: Vec<u8>,
    sequence: u32,
    cipher: Rc4,
}

impl Direction {
    fn tag(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        Hash::Md5.mac(&[key, &self.sequence.to_le_bytes()].concat(), data)
    }

    fn length_mask(&self) -> u16 {
        u16::from_le_bytes([self.hash[14], self.hash[15]])
    }
}

pub(in crate::tunnel::ssr) struct Chain {
    key: Vec<u8>,
    padding: Padding,
    send: Direction,
    receive: Direction,
}

impl Chain {
    pub(super) fn new(key: Vec<u8>, send: Vec<u8>, receive: Vec<u8>, padding: Padding) -> Self {
        let encrypt = rc4_for(&key, &send);
        let decrypt = rc4_for(&key, &send);
        Self {
            key,
            padding,
            send: Direction {
                hash: send,
                sequence: 1,
                cipher: encrypt,
            },
            receive: Direction {
                hash: receive,
                sequence: 1,
                cipher: decrypt,
            },
        }
    }

    pub(super) fn encode(&mut self, data: &[u8], output: &mut Vec<u8>) {
        let begin = output.len();
        let (padding, position) = self.padding.layout(&self.send.hash, data.len());
        output.extend_from_slice(&(data.len() as u16 ^ self.send.length_mask()).to_le_bytes());
        random_bytes(output, position);
        let start = output.len();
        output.extend_from_slice(data);
        self.send.cipher.apply(&mut output[start..]);
        random_bytes(output, padding - position);
        self.send.hash = self.send.tag(&self.key, &output[begin..]);
        self.send.sequence = self.send.sequence.wrapping_add(1);
        output.extend_from_slice(&self.send.hash[..2]);
    }

    pub(super) fn decode(&mut self, input: &mut [u8], output: &mut Vec<u8>) -> io::Result<usize> {
        if input.len() < 4 {
            return Ok(0);
        }
        let size =
            usize::from(u16::from_le_bytes([input[0], input[1]]) ^ self.receive.length_mask());
        let (padding, position) = self.padding.layout(&self.receive.hash, size);
        let length = size + padding;
        if length >= 4096 {
            return Err(invalid_data("invalid SSR chain frame length"));
        }
        let Some(frame) = input.get_mut(..length + 4) else {
            return Ok(0);
        };
        let hash = self.receive.tag(&self.key, &frame[..length + 2]);
        verify(&hash[..2], &frame[length + 2..])?;
        let data = &mut frame[2 + position..2 + position + size];
        self.receive.cipher.apply(data);
        let data = if self.receive.sequence == 1 {
            // The first server frame prefixes the peer's MSS.
            data.get(2..)
                .ok_or_else(|| invalid_data("missing SSR server MSS"))?
        } else {
            data
        };
        output.extend_from_slice(data);
        self.receive.hash = hash;
        self.receive.sequence = self.receive.sequence.wrapping_add(1);
        Ok(length + 4)
    }
}
