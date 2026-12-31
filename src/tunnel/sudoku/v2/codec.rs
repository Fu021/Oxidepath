//! v2 的握手使用四个提示表示一个字节，数据面每五个字节承载四个符号。
//! 两种表示与 v1 共用 288 个解及唯一解题目，不为每个用户复制题库。

use std::{io, sync::LazyLock};

use hmac::{Hmac, Mac};
use rand::{Rng, seq::SliceRandom};
use sha2::Sha256;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use super::{super::table::PUZZLES, invalid};

pub(super) type Key = [u8; 32];
const GRIDS: usize = 288;
const OMIT: u16 = 256;
const EPOCH: usize = 1 << 14;

pub(super) fn mac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// 协议规定先取每个计数器对应的 8 个大端整数，再按拒绝采样打乱字节表。
struct Draw {
    key: Key,
    counter: u64,
    block: Key,
    pos: usize,
}
impl Draw {
    fn new(key: &Key, label: &str) -> Self {
        Self {
            key: mac(key, &[label.as_bytes()]),
            counter: 0,
            block: [0; 32],
            pos: 32,
        }
    }

    fn below(&mut self, n: u32) -> usize {
        let limit = u32::MAX - (u32::MAX % n);
        loop {
            if self.pos == 32 {
                self.block = mac(&self.key, &[&self.counter.to_be_bytes()]);
                self.counter += 1;
                self.pos = 0;
            }
            let value = u32::from_be_bytes(self.block[self.pos..self.pos + 4].try_into().unwrap());
            self.pos += 4;
            if n.is_power_of_two() || value < limit {
                return (value % n) as usize;
            }
        }
    }

    fn permutation(mut self) -> [u16; GRIDS] {
        let mut grids = std::array::from_fn(|i| i as u16);
        for i in (1..GRIDS).rev() {
            grids.swap(i, self.below(i as u32 + 1));
        }
        grids
    }
}

/// 16.16 填充比例。强制对齐插入的填充同样抵扣后续的预算。
struct Padding {
    due: i64,
    previous: i64,
    interval: i64,
}
impl Padding {
    fn new(rate: f64) -> Self {
        let rate = (rate * 65536.0).round() as i64;
        let interval = if rate == 0 {
            0
        } else {
            ((1i64 << 32) + rate - 1) / rate
        };
        let previous = i64::from(rand::random::<u16>()) + 1;
        Self {
            due: previous * interval,
            previous,
            interval,
        }
    }
    fn add(&mut self) -> bool {
        if self.interval == 0 {
            return false;
        }
        if self.due <= 0 {
            self.spent();
            true
        } else {
            self.due -= 1i64 << 32;
            false
        }
    }
    fn spent(&mut self) {
        if self.interval == 0 {
            return;
        }
        let next = i64::from(rand::random::<u16>()) + 1;
        self.due = (self.due + (65536 + next - self.previous) * self.interval)
            .min((65536 + next) * self.interval);
        self.previous = next;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Layout {
    Dense,
    LowEntropy,
}

impl Layout {
    pub(crate) fn parse(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "ascii" | "prefer_ascii" => Ok(Self::Dense),
            "entropy" | "prefer_entropy" => Ok(Self::LowEntropy),
            _ => Err(invalid("sudoku v2 takes prefer_ascii or prefer_entropy")),
        }
    }

    fn detect(first: u8) -> Self {
        if matches!(first, 0x20..=0x7f | b'\n') {
            Self::Dense
        } else {
            Self::LowEntropy
        }
    }

    fn hint(self, cell: u8, value: u8) -> u8 {
        match self {
            Self::Dense if cell == 15 && value == 3 => b'\n',
            Self::Dense => 0x40 | (value << 4) | cell,
            Self::LowEntropy => (value << 5) | cell,
        }
    }
    fn filler(self) -> u8 {
        let x = rand::random::<u8>();
        match self {
            Self::Dense => 0x20 | (x & 31),
            Self::LowEntropy => (if x & 8 == 0 { 0x10 } else { 0x80 }) | (x & 7),
        }
    }
    fn read_hint(self, b: u8) -> io::Result<Option<usize>> {
        let value = match self {
            Self::Dense => match b {
                b'\n' => return Ok(Some(63)),
                0x20..=0x3f => return Ok(None),
                0x40..=0x7f => (b >> 4) & 3,
                _ => return Err(invalid("malformed sudoku v2 hint")),
            },
            Self::LowEntropy if b & 0x90 == 0 => b >> 5,
            Self::LowEntropy if matches!(b & 0xf8, 0x10 | 0x80) => return Ok(None),
            _ => return Err(invalid("malformed sudoku v2 hint")),
        };
        Ok(Some(usize::from((b & 15) * 4 + value)))
    }
}

/// 每个提示对应五个机器字，四次相交得到唯一的解。
static HINTS: LazyLock<[[u64; 5]; 64]> = LazyLock::new(|| {
    let mut sets = [[0; 5]; 64];
    for (index, puzzle) in PUZZLES.iter().enumerate() {
        for (cell, &v) in puzzle.grid.iter().enumerate() {
            sets[cell * 4 + usize::from(v - 1)][index / 64] |= 1 << (index % 64);
        }
    }
    sets
});

pub(super) struct Ascii {
    grids: [u16; GRIDS],
    bytes: [u16; GRIDS],
}
impl Ascii {
    pub(super) fn new(server_key: &Key, up: bool) -> Self {
        let grids = Draw::new(
            server_key,
            if up {
                "tsudoku ascii up"
            } else {
                "tsudoku ascii down"
            },
        )
        .permutation();
        let mut bytes = [OMIT; GRIDS];
        for (b, &g) in grids[..256].iter().enumerate() {
            bytes[g as usize] = b as u16;
        }
        Self { grids, bytes }
    }

    pub(super) fn encode(&self, layout: Layout, rate: f64, input: &[u8]) -> Vec<u8> {
        let mut rng = rand::rng();
        let mut padding = Padding::new(rate);
        let mut wire = Vec::with_capacity(input.len() * 4);
        for &byte in input {
            let puzzle = &PUZZLES[self.grids[byte as usize] as usize];
            let mut positions = puzzle.positions[rng.random_range(0..puzzle.positions.len())];
            positions.shuffle(&mut rng);
            for cell in positions {
                while padding.add() {
                    wire.push(layout.filler());
                }
                let hint = layout.hint(cell, puzzle.grid[cell as usize] - 1);
                if wire.is_empty() && Layout::detect(hint) != layout {
                    wire.push(layout.filler());
                }
                wire.push(hint);
            }
        }
        wire
    }

    /// 消费到最后一个提示为止，预读到的首个数据帧仍留在输入流。
    pub(super) async fn read<R: AsyncBufRead + Unpin>(
        &self,
        reader: &mut R,
        layout: Layout,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let mut done = 0;
        let mut hints = 0;
        let mut candidates = [!0u64; 5];
        let mut budget = dst.len() * 8 + 64;
        while done < dst.len() {
            let data = reader.fill_buf().await?;
            if data.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut used = 0;
            for &b in data {
                if budget == 0 {
                    return Err(invalid("sudoku v2 handshake too long"));
                }
                budget -= 1;
                used += 1;
                let Some(hint) = layout.read_hint(b)? else {
                    continue;
                };
                for (word, mask) in candidates.iter_mut().zip(HINTS[hint]) {
                    *word &= mask;
                }
                hints += 1;
                if hints != 4 {
                    continue;
                }
                let mut valid = candidates.iter().enumerate().filter(|&(_, w)| *w != 0);
                let Some((i, word)) = valid.next() else {
                    return Err(invalid("invalid sudoku v2 puzzle"));
                };
                if !word.is_power_of_two() || valid.next().is_some() {
                    return Err(invalid("ambiguous sudoku v2 puzzle"));
                }
                let grid = i * 64 + word.trailing_zeros() as usize;
                dst[done] = u8::try_from(self.bytes[grid])
                    .map_err(|_| invalid("unassigned sudoku v2 grid"))?;
                done += 1;
                hints = 0;
                candidates.fill(!0);
                if done == dst.len() {
                    break;
                }
            }
            reader.consume(used);
        }
        Ok(())
    }

    pub(super) async fn detect(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Layout> {
        Ok(Layout::detect(
            *reader
                .fill_buf()
                .await?
                .first()
                .ok_or(io::ErrorKind::UnexpectedEof)?,
        ))
    }
}

/// 协议的 32 组投影位置，按字典序排列。每一组都可以唯一确定 288 个解。
const POSITIONS: [[usize; 5]; 32] = [
    [0, 1, 4, 10, 15],
    [0, 1, 4, 11, 14],
    [0, 1, 5, 10, 15],
    [0, 1, 5, 11, 14],
    [0, 4, 5, 10, 15],
    [0, 4, 5, 11, 14],
    [0, 5, 10, 11, 14],
    [0, 5, 10, 11, 15],
    [0, 5, 10, 14, 15],
    [0, 5, 11, 14, 15],
    [1, 4, 5, 10, 15],
    [1, 4, 5, 11, 14],
    [1, 4, 10, 11, 14],
    [1, 4, 10, 11, 15],
    [1, 4, 10, 14, 15],
    [1, 4, 11, 14, 15],
    [2, 3, 6, 8, 13],
    [2, 3, 6, 9, 12],
    [2, 3, 7, 8, 13],
    [2, 3, 7, 9, 12],
    [2, 6, 7, 8, 13],
    [2, 6, 7, 9, 12],
    [2, 7, 8, 9, 12],
    [2, 7, 8, 9, 13],
    [2, 7, 8, 12, 13],
    [2, 7, 9, 12, 13],
    [3, 6, 7, 8, 13],
    [3, 6, 7, 9, 12],
    [3, 6, 8, 9, 12],
    [3, 6, 8, 9, 13],
    [3, 6, 8, 12, 13],
    [3, 6, 9, 12, 13],
];

struct Projection {
    dense: [u16; GRIDS],
    dense_grid: [u16; 1024],
    spare: Vec<u16>,
    ranks: [u16; GRIDS],
    ranked: [u16; GRIDS],
}
static PROJECTIONS: LazyLock<Vec<Projection>> = LazyLock::new(|| {
    POSITIONS
        .iter()
        .map(|positions| {
            let mut dense = [0; GRIDS];
            let mut dense_grid = [GRIDS as u16; 1024];
            for (g, puzzle) in PUZZLES.iter().enumerate() {
                let symbol = positions
                    .iter()
                    .rev()
                    .fold(0u16, |s, &pos| (s << 2) | u16::from(puzzle.grid[pos] - 1));
                dense[g] = symbol;
                dense_grid[symbol as usize] = g as u16;
            }
            let mut ranks = [0; GRIDS];
            let mut ranked = [0; GRIDS];
            let mut spare = Vec::with_capacity(1024 - GRIDS);
            let mut rank = 0;
            for (symbol, &g) in dense_grid.iter().enumerate() {
                if g == GRIDS as u16 {
                    spare.push(symbol as u16);
                } else {
                    ranks[g as usize] = rank;
                    ranked[rank as usize] = g;
                    rank += 1;
                }
            }
            debug_assert_eq!(rank as usize, GRIDS);
            Projection {
                dense,
                dense_grid,
                spare,
                ranks,
                ranked,
            }
        })
        .collect()
});

struct Alphabet {
    codes: [u8; 93],
    digits: [u8; 256],
}
static ALPHABET: LazyLock<Alphabet> = LazyLock::new(|| {
    let mut table = Alphabet {
        codes: [0; 93],
        digits: [u8::MAX; 256],
    };
    let mut next = 0;
    for b in 0..=u8::MAX {
        if b & 0x90 == 0 || matches!(b & 0xf8, 0x10 | 0x80) || (0x30..=0x3c).contains(&b) {
            table.codes[next] = b;
            table.digits[b as usize] = next as u8;
            next += 1;
        }
    }
    debug_assert_eq!(next, 93);
    table
});

impl Layout {
    fn pack(self, group: [u16; 4], out: &mut Vec<u8>) {
        match self {
            Self::Dense => {
                let value = group
                    .iter()
                    .rev()
                    .fold(0u64, |n, &symbol| n << 10 | u64::from(symbol));
                out.extend_from_slice(&value.to_le_bytes()[..5]);
            }
            Self::LowEntropy => {
                let mut value = group
                    .iter()
                    .fold(0u64, |n, &rank| n * 288 + u64::from(rank));
                let mut encoded = [0; 5];
                for b in encoded.iter_mut().rev() {
                    *b = ALPHABET.codes[(value % 93) as usize];
                    value /= 93;
                }
                out.extend_from_slice(&encoded);
            }
        }
    }

    fn unpack(self, data: &[u8; 5]) -> io::Result<[u16; 4]> {
        match self {
            Self::Dense => {
                let mut value = [0; 8];
                value[..5].copy_from_slice(data);
                let value = u64::from_le_bytes(value);
                Ok(std::array::from_fn(|i| ((value >> (10 * i)) & 1023) as u16))
            }
            Self::LowEntropy => {
                let mut value = 0u64;
                for &b in data {
                    let digit = ALPHABET.digits[b as usize];
                    if digit == u8::MAX {
                        return Err(invalid("invalid sudoku v2 alphabet byte"));
                    }
                    value = value * 93 + u64::from(digit);
                }
                if value >= 288u64.pow(4) {
                    return Err(invalid("invalid sudoku v2 group"));
                }
                let mut decoded = [0; 4];
                for rank in decoded.iter_mut().rev() {
                    *rank = (value % 288) as u16;
                    value /= 288;
                }
                Ok(decoded)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Direction {
    Up,
    Down,
}

impl Direction {
    fn template(self, draw: &mut Draw) -> usize {
        let up = draw.below(32);
        let down = (up + 1 + draw.below(31)) % 32;
        match self {
            Self::Up => up,
            Self::Down => down,
        }
    }
}

struct Mapping {
    layout: Layout,
    grid: [u16; GRIDS],
    bytes: [u16; GRIDS + 1],
}

impl Mapping {
    fn new(key: &Key, direction: Direction, layout: Layout, kind: &str) -> Self {
        let label = match direction {
            Direction::Up => "up",
            Direction::Down => "down",
        };
        let grid = Draw::new(key, &format!("tsudoku {kind} {label}")).permutation();
        let mut bytes = [OMIT; GRIDS + 1];
        for (i, &g) in grid[..256].iter().enumerate() {
            bytes[g as usize] = i as u16;
        }
        Self {
            layout,
            grid,
            bytes,
        }
    }
    fn encode(&self, table: &Projection, b: usize) -> u16 {
        let g = self.grid[b] as usize;
        match self.layout {
            Layout::Dense => table.dense[g],
            Layout::LowEntropy => table.ranks[g],
        }
    }
    fn decode(&self, table: &Projection, symbol: u16) -> u16 {
        let g = match self.layout {
            Layout::Dense => table.dense_grid[symbol as usize],
            Layout::LowEntropy => table.ranked[symbol as usize],
        };
        self.bytes[g as usize]
    }
    fn filler(&self, table: &Projection) -> u16 {
        let spare = if self.layout == Layout::Dense {
            table.spare.len()
        } else {
            0
        };
        let i = rand::rng().random_range(0..spare + 32);
        if i < spare {
            table.spare[i]
        } else {
            self.encode(table, 256 + i - spare)
        }
    }
}

/// 流的每个方向单独维护模板位置。填充和最后的对齐符号也参与轮换。
pub(super) struct Packed {
    map: Mapping,
    direction: Direction,
    draw: Draw,
    template: usize,
    left: usize,
    padding: Padding,
}
impl Packed {
    pub(super) fn new(
        up_key: &Key,
        key: &Key,
        direction: Direction,
        layout: Layout,
        rate: f64,
    ) -> Self {
        let mut draw = Draw::new(up_key, "tsudoku packed templates");
        Self {
            map: Mapping::new(key, direction, layout, "packed"),
            direction,
            template: direction.template(&mut draw),
            draw,
            left: EPOCH,
            padding: Padding::new(rate),
        }
    }
    fn advance(&mut self) {
        self.left -= 4;
        if self.left == 0 {
            self.template = self.direction.template(&mut self.draw);
            self.left = EPOCH;
        }
    }
    pub(super) fn encode(&mut self, mut data: &[u8], blur: bool, out: &mut Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let mut tail = if blur { rand::random::<u8>() } else { 0 };
        out.reserve(data.len() * 5 / 4 + 330);
        while !data.is_empty() || tail > 0 {
            let table = &PROJECTIONS[self.template];
            let group = if self.padding.interval == 0 && data.len() >= 4 {
                let four = data.first_chunk::<4>().unwrap();
                data = &data[4..];
                four.map(|b| self.map.encode(table, b as usize))
            } else {
                std::array::from_fn(|_| {
                    if data.is_empty() {
                        tail = tail.saturating_sub(1);
                        self.padding.spent();
                    } else if !self.padding.add() {
                        let value = data[0];
                        data = &data[1..];
                        return self.map.encode(table, value as usize);
                    }
                    self.map.filler(table)
                })
            };
            self.map.layout.pack(group, out);
            self.advance();
        }
    }
    pub(super) fn decode(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let (groups, extra) = data.as_chunks::<5>();
        if !extra.is_empty() {
            return Err(invalid("partial sudoku v2 group"));
        }
        out.reserve(groups.len() * 4);
        for group in groups {
            let table = &PROJECTIONS[self.template];
            for symbol in self.map.layout.unpack(group)? {
                let b = self.map.decode(table, symbol);
                if b != OMIT {
                    out.push(b as u8);
                }
            }
            self.advance();
        }
        Ok(())
    }
}

/// 数据报首个符号选择该包余下部分的模板，丢包和乱序都不影响后续解码。
pub(super) struct Packets {
    map: Mapping,
    base: usize,
    select: [u8; 256],
    padding: Padding,
}
impl Packets {
    pub(super) fn new(
        up_key: &Key,
        key: &Key,
        direction: Direction,
        layout: Layout,
        rate: f64,
    ) -> Self {
        let mut draw = Draw::new(up_key, "tsudoku datagram templates");
        Self {
            map: Mapping::new(key, direction, layout, "datagram"),
            base: direction.template(&mut draw),
            select: std::array::from_fn(|_| direction.template(&mut draw) as u8),
            padding: Padding::new(rate),
        }
    }
    pub(super) fn encode(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        let selector = rand::random::<u8>() as usize;
        let table = &PROJECTIONS[self.select[selector] as usize];
        let mut group = [0; 4];
        group[0] = self.map.encode(&PROJECTIONS[self.base], selector);
        let mut offset = 1;
        loop {
            for symbol in &mut group[offset..] {
                if data.is_empty() {
                    self.padding.spent();
                } else if !self.padding.add() {
                    *symbol = self.map.encode(table, data[0] as usize);
                    data = &data[1..];
                    continue;
                }
                *symbol = self.map.filler(table);
            }
            self.map.layout.pack(group, out);
            if data.is_empty() {
                return;
            }
            offset = 0;
        }
    }
    pub(super) fn decode(&self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let (groups, extra) = data.as_chunks::<5>();
        if !extra.is_empty() || groups.is_empty() {
            return Err(invalid("invalid sudoku v2 datagram length"));
        }
        let first = self.map.layout.unpack(&groups[0])?;
        let selector = self.map.decode(&PROJECTIONS[self.base], first[0]);
        if selector == OMIT {
            return Err(invalid("invalid sudoku v2 datagram selector"));
        }
        let table = &PROJECTIONS[self.select[selector as usize] as usize];
        let mut decode = |symbols: &[u16]| {
            for &s in symbols {
                let b = self.map.decode(table, s);
                if b != OMIT {
                    out.push(b as u8);
                }
            }
        };
        decode(&first[1..]);
        for group in &groups[1..] {
            decode(&self.map.layout.unpack(group)?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn both_layouts_round_trip_and_leave_the_next_message() {
        let data: Vec<_> = (0..=255u8).collect();
        let ascii = Ascii::new(&[1; 32], true);
        for layout in [Layout::Dense, Layout::LowEntropy] {
            for rate in [0., 0.125, 1.] {
                let mut wire = ascii.encode(layout, rate, &data);
                wire.extend_from_slice(b"tail");
                let mut input = wire.as_slice();
                assert_eq!(Ascii::detect(&mut input).await.unwrap(), layout);
                let mut result = vec![0; data.len()];
                ascii.read(&mut input, layout, &mut result).await.unwrap();
                assert_eq!(result, data);
                assert_eq!(input, b"tail");
            }
        }
    }
    #[test]
    fn epochs_and_reordered_packets() {
        let data: Vec<_> = (0..=255u8).cycle().take(EPOCH * 3 + 15).collect();
        for layout in [Layout::Dense, Layout::LowEntropy] {
            for dir in [Direction::Up, Direction::Down] {
                let mut enc = Packed::new(&[4; 32], &[8; 32], dir, layout, 0.05);
                let mut dec = Packed::new(&[4; 32], &[8; 32], dir, layout, 0.);
                let mut wire = Vec::new();
                for chunk in data.chunks(1001) {
                    enc.encode(chunk, true, &mut wire);
                }
                let mut result = Vec::new();
                for chunk in wire.chunks(5 * 777) {
                    dec.decode(chunk, &mut result).unwrap();
                }
                assert_eq!(result, data);
                let mut enc = Packets::new(&[4; 32], &[8; 32], dir, layout, 1.);
                let dec = Packets::new(&[4; 32], &[8; 32], dir, layout, 0.);
                let mut first = Vec::new();
                let mut second = Vec::new();
                enc.encode(&data[..27], &mut first);
                enc.encode(&data[27..952], &mut second);
                result.clear();
                dec.decode(&second, &mut result).unwrap();
                dec.decode(&first, &mut result).unwrap();
                assert_eq!(&result[..925], &data[27..952]);
                assert_eq!(&result[925..], &data[..27]);
            }
        }
    }
}
