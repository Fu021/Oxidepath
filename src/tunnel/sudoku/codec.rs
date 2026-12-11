//! Byte codecs under the Sudoku record layer: the pure puzzle encoding (always used
//! uplink) and the bandwidth-saving packed 6-bit encoding (optional downlink).

use std::{io, sync::Arc};

use super::table::{Direction, Table};

const PROB_ONE: u64 = 1 << 32;
const PROTECTED_PREFIX: usize = 14;

/// The wyrand generator mihomo uses for puzzle choice and padding.
pub(super) struct WyRand(u64);

impl WyRand {
    pub fn seeded() -> Self {
        Self(rand::random())
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0xa076_1d64_78bd_642f);
        let product = u128::from(self.0) * u128::from(self.0 ^ 0xe703_7ed1_a0b4_28db);
        (product >> 64) as u64 ^ product as u64
    }

    fn next_u32(&mut self) -> u32 {
        (self.next() >> 32) as u32
    }

    fn below(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        scale(self.next_u32(), n)
    }

    /// `pickPaddingThreshold`: a per-connection padding probability scaled to 2^32.
    fn threshold(&mut self, minimum: u8, maximum: u8) -> u64 {
        let minimum = u64::from(minimum.min(100)) * PROB_ONE / 100;
        let maximum = u64::from(maximum.min(100)) * PROB_ONE / 100;
        if maximum <= minimum {
            return minimum;
        }
        minimum + ((u64::from(self.next_u32()) * (maximum - minimum)) >> 32)
    }
}

fn scale(value: u32, n: usize) -> usize {
    ((u64::from(value) * n as u64) >> 32) as usize
}

/// Bytes `(*Table).pickPuzzle` reorders by one of the 24 hint permutations.
fn permutations() -> [[u8; 4]; 24] {
    let mut out = [[0; 4]; 24];
    let mut n = 0;
    for a in 0..4u8 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    if a != b && a != c && a != d && b != c && b != d && c != d {
                        out[n] = [a, b, c, d];
                        n += 1;
                    }
                }
            }
        }
    }
    out
}

pub(super) enum Encoder {
    Pure(Pure),
    Packed(Packed),
}

impl Encoder {
    pub fn pure(table: Arc<Table>, uplink: bool, padding: (u8, u8)) -> Self {
        let mut rng = WyRand::seeded();
        let threshold = rng.threshold(padding.0, padding.1);
        Self::Pure(Pure {
            table,
            uplink,
            rng,
            threshold,
            order: permutations(),
        })
    }

    pub fn packed(table: Arc<Table>, padding: (u8, u8)) -> Self {
        let mut rng = WyRand::seeded();
        let threshold = rng.threshold(padding.0, padding.1);
        let layout = &table.downlink().layout;
        let marker = layout.pad_marker;
        let mut pool: Vec<u8> = layout
            .padding
            .iter()
            .copied()
            .filter(|&b| b != marker)
            .collect();
        if pool.is_empty() {
            pool.push(marker);
        }
        Self::Packed(Packed {
            table,
            rng,
            threshold,
            pool,
            bits: 0,
            count: 0,
        })
    }

    pub fn encode(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        if plain.is_empty() {
            return;
        }
        match self {
            Self::Pure(pure) => pure.encode(plain, out),
            Self::Packed(packed) => packed.encode(plain, out),
        }
    }
}

pub(super) struct Pure {
    table: Arc<Table>,
    uplink: bool,
    rng: WyRand,
    threshold: u64,
    order: [[u8; 4]; 24],
}

impl Pure {
    fn direction(&self) -> &Direction {
        if self.uplink {
            &self.table.uplink
        } else {
            self.table.downlink()
        }
    }

    fn encode(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let threshold = self.threshold;
        for &byte in plain {
            let draw = self.rng.next();
            let direction = if self.uplink {
                &self.table.uplink
            } else {
                self.table.downlink()
            };
            let puzzles = &direction.puzzles[usize::from(byte)];
            let puzzle = puzzles[scale((draw >> 32) as u32, puzzles.len())].to_le_bytes();
            let order = self.order[scale(draw as u32, 24)];
            let hints = order.map(|slot| puzzle[usize::from(slot)]);
            if threshold == 0 {
                out.extend_from_slice(&hints);
                continue;
            }
            let pool = &direction.layout.padding;
            // A padding byte may precede each hint, and one more the whole group.
            let slot = |out: &mut Vec<u8>, rng: &mut WyRand| {
                let draw = rng.next();
                if u64::from(draw as u32) < threshold {
                    out.push(pool[scale((draw >> 32) as u32, pool.len())]);
                }
            };
            slot(out, &mut self.rng);
            for hint in hints {
                slot(out, &mut self.rng);
                out.push(hint);
            }
        }
        if threshold != 0 {
            let draw = self.rng.next();
            if u64::from(draw as u32) < threshold {
                let pool = &self.direction().layout.padding;
                out.push(pool[scale((draw >> 32) as u32, pool.len())]);
            }
        }
    }
}

pub(super) struct Packed {
    table: Arc<Table>,
    rng: WyRand,
    threshold: u64,
    pool: Vec<u8>,
    bits: u64,
    count: u32,
}

impl Packed {
    fn padding(&mut self, out: &mut Vec<u8>) {
        if self.threshold != 0 && u64::from(self.rng.next_u32()) < self.threshold {
            out.push(self.pool[scale(self.rng.next_u32(), self.pool.len())]);
        }
    }

    fn group(&mut self, out: &mut Vec<u8>, group: u8) {
        self.padding(out);
        out.push(self.table.downlink().layout.encode_group[usize::from(group & 0x3f)]);
    }

    fn push(&mut self, out: &mut Vec<u8>, byte: u8) {
        self.bits = self.bits << 8 | u64::from(byte);
        self.count += 8;
        while self.count >= 6 {
            self.count -= 6;
            let group = (self.bits >> self.count) as u8;
            self.bits &= (1 << self.count) - 1;
            self.group(out, group);
        }
    }

    fn forced_padding(&mut self, out: &mut Vec<u8>) {
        let index = self.rng.below(self.pool.len());
        out.push(self.pool[index]);
    }

    fn encode(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        // The first bytes of every write are interleaved with padding.
        let limit = plain.len().min(PROTECTED_PREFIX);
        let mut padded = 0;
        while padded < 1 + self.rng.below(2) {
            self.forced_padding(out);
            padded += 1;
        }
        let mut gap = 1 + self.rng.below(2);
        let mut run = 0;
        for &byte in &plain[..limit] {
            self.push(out, byte);
            run += 1;
            if run >= gap {
                self.forced_padding(out);
                run = 0;
                gap = 1 + self.rng.below(2);
            }
        }
        for &byte in &plain[limit..] {
            self.push(out, byte);
        }
        if self.count > 0 {
            let group = (self.bits << (6 - self.count)) as u8;
            self.bits = 0;
            self.count = 0;
            self.group(out, group);
            out.push(self.table.downlink().layout.pad_marker);
        }
        self.padding(out);
    }
}

pub(super) enum Decoder {
    Pure {
        table: Arc<Table>,
        uplink: bool,
        hints: Vec<u8>,
    },
    Packed {
        table: Arc<Table>,
        bits: u64,
        count: u32,
    },
}

impl Decoder {
    pub fn pure(table: Arc<Table>, uplink: bool) -> Self {
        Self::Pure {
            table,
            uplink,
            hints: Vec::with_capacity(4),
        }
    }

    pub fn packed(table: Arc<Table>) -> Self {
        Self::Packed {
            table,
            bits: 0,
            count: 0,
        }
    }

    pub fn decode(&mut self, wire: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Pure {
                table,
                uplink,
                hints,
            } => {
                let direction = if *uplink {
                    &table.uplink
                } else {
                    table.downlink()
                };
                for &byte in wire {
                    let Some(hint) = direction.layout.hint(byte) else {
                        continue;
                    };
                    hints.push(hint);
                    if hints.len() == 4 {
                        let group = [hints[0], hints[1], hints[2], hints[3]];
                        hints.clear();
                        out.push(direction.decode(group).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "INVALID_SUDOKU_MAP_MISS")
                        })?);
                    }
                }
            }
            Self::Packed { table, bits, count } => {
                let layout = &table.downlink().layout;
                for &byte in wire {
                    let group = layout.decode_group[usize::from(byte)];
                    if group >= 64 {
                        if byte == layout.pad_marker {
                            *bits = 0;
                            *count = 0;
                        }
                        continue;
                    }
                    *bits = *bits << 6 | u64::from(group);
                    *count += 6;
                    if *count >= 8 {
                        *count -= 8;
                        out.push((*bits >> *count) as u8);
                        *bits &= (1 << *count) - 1;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(mode: &str, pattern: &str, packed: bool, padding: (u8, u8)) {
        let table = Table::new("codec-key", mode, pattern).unwrap();
        let plain: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let (mut encoder, mut decoder) = if packed {
            (
                Encoder::packed(Arc::clone(&table), padding),
                Decoder::packed(Arc::clone(&table)),
            )
        } else {
            (
                Encoder::pure(Arc::clone(&table), true, padding),
                Decoder::pure(Arc::clone(&table), true),
            )
        };
        let mut decoded = Vec::new();
        for chunk in plain.chunks(77) {
            let mut wire = Vec::new();
            encoder.encode(chunk, &mut wire);
            if mode == "prefer_ascii" {
                assert!(
                    wire.iter()
                        .all(|&b| b == b'\n' || (0x20..0x7f).contains(&b))
                );
            }
            for piece in wire.chunks(5) {
                decoder.decode(piece, &mut decoded).unwrap();
            }
        }
        assert_eq!(decoded, plain);
    }

    #[test]
    fn codecs_round_trip() {
        for mode in ["prefer_entropy", "prefer_ascii"] {
            for packed in [false, true] {
                round_trip(mode, "", packed, (0, 0));
                round_trip(mode, "", packed, (10, 30));
                round_trip(mode, "", packed, (100, 100));
            }
        }
        round_trip("prefer_entropy", "xpxvvpvv", false, (10, 30));
        round_trip("prefer_entropy", "xpxvvpvv", true, (10, 30));
    }
}
