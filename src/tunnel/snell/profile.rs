use blake2::{Blake2b, Digest, digest::consts::U32};

const GAMMA: u64 = 0x9e3779b97f4a7c15;
const DOMAIN: u64 = 0xd6e8feb86659fd93;
const ADD: u64 = 0xa0761d6478bd642f;
const COEF_B: u64 = 0x589965cc75374cc3;
const ADD_B: u64 = 0x33a213ec50ffe2e9;
const COEF_A: u64 = 0xe7037ed1a0b428db;
const ADD_A: u64 = 0x8f3907f7b2b80c35;
const HANDSHAKE: u32 = 0x7053;
const MIX_HANDSHAKE: u32 = 0x51a7;
const CHUNK_DOMAIN: u32 = 0xf17c;
const EXTRA: usize = 0x02da;
const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];
const ROTATE: [[u8; 16]; 8] = [
    [0; 16],
    [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128],
    [3, 5, 9, 17, 33, 65, 129, 6, 10, 18, 34, 66, 130, 12, 24, 36],
    [
        7, 11, 19, 35, 67, 131, 13, 25, 49, 97, 193, 14, 28, 56, 112, 224,
    ],
    [
        15, 23, 39, 71, 135, 27, 51, 99, 195, 29, 57, 113, 225, 60, 120, 240,
    ],
    [
        248, 244, 236, 220, 188, 124, 242, 230, 206, 158, 62, 241, 227, 199, 143, 31,
    ],
    [
        252, 250, 246, 238, 222, 190, 126, 249, 245, 237, 221, 189, 125, 243, 231, 219,
    ],
    [
        254, 253, 251, 247, 239, 223, 191, 127, 254, 253, 251, 247, 239, 223, 191, 127,
    ],
];

fn mix(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d049bb133111eb);
    value ^ (value >> 31)
}

fn fold(namespace: u64, label: u32, first: u64, second: u64) -> u32 {
    let value = namespace
        ^ second.wrapping_mul(COEF_B).wrapping_add(ADD_B)
        ^ u64::from(label).wrapping_mul(GAMMA)
        ^ first.wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let value = mix(value);
    (value ^ (value >> 32)) as u32
}

fn pick(raw: u32, low: usize, high: usize) -> usize {
    low + raw as usize % (high - low + 1)
}

struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

impl Namespaces {
    fn new(secret: &[u8]) -> Self {
        let words: Vec<u64> = secret
            .chunks_exact(8)
            .map(|word| u64::from_le_bytes(word.try_into().unwrap()))
            .collect();
        let derive = |label: u64, seed: u64| {
            mix(label.wrapping_mul(DOMAIN)
                ^ seed.wrapping_add(ADD)
                ^ words[0]
                ^ words[1].wrapping_add(GAMMA)
                ^ words[2].rotate_left(17)
                ^ words[3].rotate_right(11))
        };
        Self {
            profile: derive(5, 0xb46c2e7d9a1538f1),
            prefix: derive(0, 0x5d9217c083e64ab9),
            motif: derive(2, 0xa71f0c54d8396e2b),
            salt: derive(3, 0x3e8a91b52740f6cd),
            mix: derive(16, 0xc9f4260b7d1e835a),
            chunk: derive(21, 0x62d0b5e19c4a783f),
            write: derive(28, 0x917b3c48e6a205d4),
        }
    }

    fn namespace(&self, label: u32) -> u64 {
        match label {
            0 | 1 | 14 | 15 | 33 | 34 => self.prefix,
            2 => self.motif,
            3 | 16..=20 => self.mix,
            21..=26 | 38 | 39 => self.chunk,
            28..=32 | 35..=37 => self.write,
            _ => self.profile,
        }
    }

    fn prf(&self, label: u32, first: u32, second: u32) -> u32 {
        fold(
            self.namespace(label),
            label,
            u64::from(first),
            u64::from(second),
        )
    }

    fn static_value(&self, label: u32, domain: u32) -> u32 {
        self.prf(label, 0, domain)
    }

    fn bytes(&self, label: u32, first: u32, output: &mut [u8]) {
        let mut seed = self.namespace(label)
            ^ u64::from(first)
                .wrapping_mul(DOMAIN)
                .wrapping_add(0xb57de1f3f82cb33f)
            ^ u64::from(label).wrapping_mul(0xa24baed4963ee407)
            ^ (output.len() as u64)
                .wrapping_mul(0x165667b19e3779f9)
                .wrapping_add(0x0d4cd3e7b14a36d7);
        for chunk in output.chunks_mut(8) {
            seed = seed.wrapping_add(GAMMA);
            chunk.copy_from_slice(&mix(seed).to_le_bytes()[..chunk.len()]);
        }
    }
}

pub(super) struct Profile {
    ns: Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: usize,
    bit_max: usize,
    prefix_min: usize,
    prefix_max: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset: usize,
    mix_block: usize,
    chunk_policy: u32,
    chunk_initial: usize,
    chunk_first: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    idle_reset: u64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_sequence: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    generators: [usize; 6],
    pub salt_length: usize,
    salt_stride: usize,
    salt_rounds: u32,
}

impl Profile {
    pub fn new(psk: &[u8]) -> Self {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(PROFILE_SEED);
        hasher.update(psk);
        let ns = Namespaces::new(&hasher.finalize());
        let range = |label, domain, low, high| pick(ns.static_value(label, domain), low, high);
        let pad_min = range(7, 0, 0x18, 0xa0);
        let pad_max = (pad_min + range(8, 0, 0xa0, 0x3c0)).min(EXTRA);
        let handshake_min = range(14, HANDSHAKE, 0x10, 0x60);
        let handshake_max = (handshake_min + range(15, HANDSHAKE, 0x10, 0xa0)).min(0x80);
        let salt_length = 16
            + range(
                33,
                HANDSHAKE,
                handshake_min.min(handshake_max),
                handshake_max,
            );
        let prefix_min = range(14, 0, 8, 0x50);
        let prefix_max = (prefix_min + range(15, 0, 0x10, 0xa0)).min(0x80);
        let chunk_initial = range(22, 0, 0x200, 0x5b4).clamp(0x60, 0x5b4);
        let chunk_first = range(22, CHUNK_DOMAIN, 0x100, 0x300)
            .min(chunk_initial.min(0x300))
            .max(0x100);
        let chunk_max = range(23, 0, 0x2000, 0x3fff).max(chunk_initial);
        Self {
            generator: ns.static_value(6, 0) & 3,
            pad_min,
            pad_max,
            pad_count: range(9, 0, 2, 8) as u32,
            pad_interval: range(10, 0, 2, 11) as u32,
            small_limit: range(11, 0, 0x60, 0x300),
            bit_min: range(12, 0, 0x18, 0x29),
            bit_max: range(13, 0, 0x3a, 0x4c),
            prefix_min: prefix_min.min(prefix_max),
            prefix_max,
            mix_mode: ns.static_value(16, 0) % 3,
            mix_rounds: range(17, 0, 1, 3) as u32,
            mix_stride: range(18, 0, 2, 13),
            mix_offset: range(19, 0, 0, 15),
            mix_block: range(20, 0, 8, 0x40),
            chunk_policy: ns.static_value(21, 0) % 3,
            chunk_initial,
            chunk_first,
            chunk_max,
            chunk_step: range(24, 0, 0x400, 0x1000).min(0xb68),
            chunk_jitter: range(25, 0, 0x10, 0xc0).min(0xb6),
            idle_reset: range(27, 0, 0x0c, 0x5a) as u64,
            write_policy: ns.static_value(28, 0) % 3,
            write_first: range(29, 0, 4, 8) as u32,
            chunk_buckets: std::array::from_fn(|index| range(26, index as u32, 0x1000, chunk_max)),
            write_buckets: std::array::from_fn(|index| range(30, index as u32, 0x140, 0x5b4)),
            write_sequence: std::array::from_fn(|index| range(31, index as u32, 0x168, 0x5b4)),
            write_jitter: range(32, 0, 8, 0x60),
            write_jitter_pct: range(28, 0x504c, 8, 0x30),
            generators: [
                range(6, 1, 0x18, 0x80),
                range(6, 2, 0x10, 0x60),
                range(6, 3, 0x10, 0x60),
                range(6, 4, 0, 9),
                range(6, 5, 1, 8),
                range(6, 6, 7, 0x17),
            ],
            salt_length,
            salt_stride: range(18, MIX_HANDSHAKE, 0x11, 0xfb),
            salt_rounds: range(17, MIX_HANDSHAKE, 1, 4) as u32,
            ns,
        }
    }

    pub fn prefix_length(&self, seq: u32) -> usize {
        pick(self.ns.prf(33, seq, 0), self.prefix_min, self.prefix_max)
    }

    pub fn chunk_limit(&self, seq: u32, size: &mut usize, idle: bool) -> usize {
        if *size == 0 || idle {
            *size = self.chunk_initial;
        }
        let mut limit = match self.chunk_policy {
            1 => self.chunk_buckets[self.ns.prf(38, seq, *size as u32) as usize % 8],
            2 => {
                let jitter =
                    self.ns.prf(39, seq, *size as u32) as usize % (self.chunk_jitter * 2 + 1);
                size.saturating_add(jitter)
                    .saturating_sub(self.chunk_jitter)
            }
            _ => *size,
        }
        .clamp(0x40, self.chunk_max);
        if seq == 0 {
            limit = limit.min(self.chunk_first);
        }
        *size = (*size + self.chunk_step).min(self.chunk_max);
        limit
    }

    pub fn idle_reset(&self) -> u64 {
        self.idle_reset
    }

    pub fn padding_length(&self, seq: u32, payload: usize, prefix: usize, first: bool) -> usize {
        let mut padding = if seq < self.pad_count
            || payload > 0 && payload <= self.small_limit
            || seq.is_multiple_of(self.pad_interval)
        {
            pick(
                self.ns.prf(34, seq, payload as u32),
                self.pad_min,
                self.pad_max,
            )
        } else {
            0
        };
        let salt = if first { self.salt_length } else { 0 };
        let frame = salt + prefix + 23 + padding + payload + if payload > 0 { 16 } else { 0 };
        let target = self.write_target(seq, frame);
        if target > frame {
            padding += (target - frame).min(EXTRA);
        }
        if first {
            let threshold = ((payload + if payload == 0 { 0x27 } else { 0x37 }) * 25)
                .div_ceil(75)
                .max(0xc0);
            let overhead = self.salt_length - 16 + prefix + padding;
            if overhead < threshold {
                let desired = threshold
                    .saturating_sub(self.salt_length - 16 + prefix)
                    .min(self.pad_max + EXTRA);
                if desired <= 0xfffe {
                    padding = desired;
                }
            }
        }
        padding.min(0xffff)
    }

    fn write_target(&self, seq: u32, frame: usize) -> usize {
        if frame > 0x5b3 {
            return frame.min(0xffff);
        }
        let mut target = if seq < self.write_first {
            self.write_sequence[seq as usize]
        } else {
            self.write_buckets[self.ns.prf(35, seq, frame as u32) as usize % 8]
        };
        if self.write_policy == 2 {
            let jitter = self.ns.prf(36, seq, 0) as usize % (self.write_jitter * 2 + 1);
            target = target
                .saturating_add(jitter)
                .saturating_sub(self.write_jitter)
                .max(1);
        }
        let spread = (frame * self.write_jitter_pct / 100).min(EXTRA);
        if self.ns.prf(35, seq, spread as u32) & 1 == 0 {
            target = (target + spread).min(0xffff);
        } else if target > spread / 2 {
            target -= spread / 2;
        }
        while frame > target {
            let next = self.write_buckets[self.ns.prf(37, seq, target as u32) as usize % 8];
            target = if next <= target {
                (target + self.pad_max).min(0xffff)
            } else {
                next
            };
            if target == 0xffff {
                break;
            }
        }
        target
    }

    pub fn padding(&self, seq: u32, output: &mut [u8]) {
        self.ns.bytes(0, seq, output);
        let [g1, g2, g3, g4, g5, g6] = self.generators;
        let mut motif = [0; 32];
        if self.generator == 3 {
            self.ns.bytes(2, seq, &mut motif);
        }
        let bits = pick(self.ns.prf(1, seq, 0), self.bit_min, self.bit_max) * 8;
        let rotate = if bits <= 0x31 {
            1
        } else if bits <= 0x2ed {
            (bits + 0x32) / 100
        } else {
            7
        };
        for (index, value) in output.iter_mut().enumerate() {
            let original = *value;
            *value = match self.generator {
                0 => {
                    let raw = original.wrapping_add(index as u8);
                    ROTATE[rotate.max(1)][usize::from((raw ^ original) & 0xf)]
                        .rotate_left(u32::from((raw ^ (original >> 4)) & 7))
                }
                1 => {
                    let bucket = usize::from(original) % (g1 + g2 + g3);
                    if bucket < g1 {
                        pick(u32::from(original.wrapping_add(index as u8)), 0x20, 0x7e) as u8
                    } else if bucket < g1 + g2 {
                        pick(u32::from(original ^ index as u8), 0x80, 0xbf) as u8
                    } else {
                        pick(
                            u32::from(original.wrapping_add((index * 7) as u8)),
                            0xc0,
                            0xff,
                        ) as u8
                    }
                }
                2 => {
                    (((usize::from(original) + ((index & 3) << 4) + 0x30) & 0xf0)
                        | ((usize::from(original & 0xf) + g4 + (index & 1)) % 10))
                        as u8
                }
                _ => {
                    let block = index % g6.max(5);
                    if block < g6.max(5) - 3 {
                        ((g5 + 3) * index) as u8 ^ motif[index % (g5 * 4)]
                    } else if block < g6.max(5) - 1 {
                        0x30 | (original % 10)
                    } else {
                        original
                    }
                }
            };
        }
    }

    fn permutation(&self) -> Vec<usize> {
        let mut permutation: Vec<usize> = (0..self.salt_length).collect();
        for round in 0..self.salt_rounds {
            for index in 0..self.salt_length {
                let value = (index as u64).wrapping_mul(COEF_B).wrapping_add(ADD_B)
                    ^ (self.ns.salt ^ 0xdaa66d2c7ddf743f)
                    ^ u64::from(MIX_HANDSHAKE + round)
                        .wrapping_mul(COEF_A)
                        .wrapping_add(ADD_A);
                let value = mix(value);
                let random = (value ^ (value >> 32)) as u32;
                let other = index + random as usize % (self.salt_length - index);
                permutation.swap(index, other);
            }
        }
        permutation
    }

    fn salt_mask(&self, index: usize) -> u8 {
        (index as u8).wrapping_mul(self.salt_stride as u8)
            ^ fold(self.ns.salt, 2, u64::from(MIX_HANDSHAKE), index as u64) as u8
    }

    pub fn read_salt(&self, block: &[u8]) -> [u8; 16] {
        let permutation = self.permutation();
        std::array::from_fn(|index| self.salt_mask(index) ^ block[permutation[index]])
    }

    pub fn write_salt(&self, salt: &[u8], block: &mut [u8]) {
        let permutation = self.permutation();
        for index in 0..16 {
            block[permutation[index]] = self.salt_mask(index) ^ salt[index];
        }
    }

    pub fn mix_payload(&self, seq: u32, padding: &mut [u8], payload: &mut [u8]) {
        let length = padding.len().min(payload.len());
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 | 2 => {
                    let stride = self.mix_stride + (round % 3) as usize;
                    let offset = if self.mix_mode == 0 {
                        self.mix_offset % stride
                    } else {
                        (self.ns.prf(3, seq, round) as u64 + self.mix_offset as u64) as usize
                            % stride
                    };
                    for index in (offset..length).step_by(stride) {
                        std::mem::swap(&mut padding[index], &mut payload[index]);
                    }
                }
                _ => {
                    let mut offset = (round as usize & 1) * self.mix_block;
                    while offset + self.mix_block <= length {
                        for index in offset..offset + self.mix_block {
                            std::mem::swap(&mut padding[index], &mut payload[index]);
                        }
                        offset += self.mix_block * 2;
                    }
                }
            }
        }
    }
}
