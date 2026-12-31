//! Sudoku obfuscation tables: each plaintext byte maps to 4×4 Sudoku puzzles whose four
//! hints are spread over wire bytes by a byte layout.

use std::{
    io,
    sync::{Arc, LazyLock},
};

use aws_lc_rs::digest::{SHA256, digest};

use super::go_rand::GoRand;

const GRIDS: usize = 288;
/// A hint-class wire byte that no encoder emits; its set is empty so decoding fails.
const POISON_HINT: u8 = 64;
const NOT_HINT: u8 = 0x80;

type Grid = [u8; 16];

fn all_grids() -> Vec<Grid> {
    fn backtrack(grid: &mut Grid, index: usize, grids: &mut Vec<Grid>) {
        if index == 16 {
            grids.push(*grid);
            return;
        }
        let (row, col) = (index / 4, index % 4);
        let (box_row, box_col) = ((row / 2) * 2, (col / 2) * 2);
        for number in 1..=4 {
            let clash = (0..4).any(|i| grid[row * 4 + i] == number || grid[i * 4 + col] == number)
                || (0..2).any(|r| (0..2).any(|c| grid[(box_row + r) * 4 + box_col + c] == number));
            if !clash {
                grid[index] = number;
                backtrack(grid, index + 1, grids);
                grid[index] = 0;
            }
        }
    }
    let mut grids = Vec::with_capacity(GRIDS);
    backtrack(&mut [0; 16], 0, &mut grids);
    grids
}

pub(super) struct Puzzles {
    pub(super) grid: Grid,
    pub(super) positions: Vec<[u8; 4]>,
}

// Clue uniqueness depends on the Sudoku solutions alone. Key shuffling and
// wire layouts only determine which byte and hint encoding a solution uses.
pub(super) static PUZZLES: LazyLock<Vec<Puzzles>> = LazyLock::new(|| {
    const EMPTY: usize = GRIDS;
    const AMBIGUOUS: usize = GRIDS + 1;

    let mut puzzles: Vec<_> = all_grids()
        .into_iter()
        .map(|grid| Puzzles {
            grid,
            positions: Vec::new(),
        })
        .collect();
    for a in 0..16u8 {
        for b in a + 1..16 {
            for c in b + 1..16 {
                for d in c + 1..16 {
                    let positions = [a, b, c, d];
                    let mut owners = [EMPTY; 256];
                    for (index, puzzle) in puzzles.iter().enumerate() {
                        let [w, x, y, z] = positions.map(|pos| puzzle.grid[usize::from(pos)] - 1);
                        let owner = &mut owners[usize::from((w << 6) | (x << 4) | (y << 2) | z)];
                        *owner = if *owner == EMPTY { index } else { AMBIGUOUS };
                    }
                    for index in owners {
                        if let Some(puzzle) = puzzles.get_mut(index) {
                            puzzle.positions.push(positions);
                        }
                    }
                }
            }
        }
    }
    puzzles
});

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Token {
    Ascii,
    Entropy,
}

/// `ParseASCIIMode`: symmetric or `up_<token>_down_<token>`.
fn parse_mode(mode: &str) -> io::Result<(Token, Token)> {
    let raw = mode.trim().to_ascii_lowercase();
    let token = |value: &str| match value.trim() {
        "ascii" | "prefer_ascii" => Some(Token::Ascii),
        "entropy" | "prefer_entropy" | "" => Some(Token::Entropy),
        _ => None,
    };
    match raw.as_str() {
        "" | "entropy" | "prefer_entropy" => return Ok((Token::Entropy, Token::Entropy)),
        "ascii" | "prefer_ascii" => return Ok((Token::Ascii, Token::Ascii)),
        _ => {}
    }
    raw.strip_prefix("up_")
        .and_then(|rest| rest.split_once("_down_"))
        .and_then(|(up, down)| Some((token(up)?, token(down)?)))
        .ok_or_else(|| invalid(format!("invalid ascii mode: {mode}")))
}

fn canonical(up: Token, down: Token) -> String {
    let name = |token| match token {
        Token::Ascii => "ascii",
        Token::Entropy => "entropy",
    };
    match (up, down) {
        (Token::Ascii, Token::Ascii) => "prefer_ascii".into(),
        (Token::Entropy, Token::Entropy) => "prefer_entropy".into(),
        _ => format!("up_{}_down_{}", name(up), name(down)),
    }
}

/// `NormalizeTableType`.
pub(crate) fn normalize_table_type(mode: &str) -> io::Result<()> {
    parse_mode(mode).map(|_| ()).map_err(|_| {
        invalid(
            "table-type must be prefer_ascii, prefer_entropy, up_ascii_down_entropy, or up_entropy_down_ascii",
        )
    })
}

pub(crate) struct Layout {
    pub ascii: bool,
    pub pad_marker: u8,
    pub padding: Vec<u8>,
    hint_index: [u8; 256],
    encode_hint: [[u8; 16]; 4],
    pub encode_group: [u8; 64],
    /// 0..63 for packed groups, 0xff for padding or invalid bytes.
    pub decode_group: [u8; 256],
}

impl Layout {
    fn blank(ascii: bool, pad_marker: u8, padding: Vec<u8>) -> Self {
        Self {
            ascii,
            pad_marker,
            padding,
            hint_index: [NOT_HINT; 256],
            encode_hint: [[0; 16]; 4],
            encode_group: [0; 64],
            decode_group: [0xff; 256],
        }
    }

    fn index_hints(&mut self, aliases: impl IntoIterator<Item = u8>) {
        for byte in aliases {
            self.hint_index[usize::from(byte)] = POISON_HINT;
        }
        for (value, row) in self.encode_hint.iter().enumerate() {
            for (position, &byte) in row.iter().enumerate() {
                self.hint_index[usize::from(byte)] = (position << 2 | value) as u8;
            }
        }
    }

    fn ascii() -> Self {
        let mut layout = Self::blank(true, 0x3f, (0x20..0x40).collect());
        let printable = |byte: u8| if byte == 0x7f { b'\n' } else { byte };
        for value in 0..4u8 {
            for position in 0..16u8 {
                layout.encode_hint[usize::from(value)][usize::from(position)] =
                    printable(0x40 | value << 4 | position);
            }
        }
        for group in 0..64u8 {
            layout.encode_group[usize::from(group)] = printable(0x40 | group);
        }
        // Every byte with bit 6 set is hint-class on the wire.
        let aliases = (0..=255u8).filter(|byte| byte & 0x40 != 0);
        for byte in aliases.clone() {
            layout.decode_group[usize::from(byte)] = byte & 0x3f;
        }
        layout.decode_group[usize::from(b'\n')] = 0x3f;
        layout.index_hints(aliases);
        layout
    }

    fn entropy() -> Self {
        let padding = (0..8u8).flat_map(|i| [0x80 + i, 0x10 + i]).collect();
        let mut layout = Self::blank(false, 0x80, padding);
        for value in 0..4u8 {
            for position in 0..16u8 {
                layout.encode_hint[usize::from(value)][usize::from(position)] =
                    value << 5 | position;
            }
        }
        for group in 0..64u8 {
            layout.encode_group[usize::from(group)] = (group & 0x30) << 1 | group & 0x0f;
        }
        for byte in (0..=255u8).filter(|byte| byte & 0x90 == 0) {
            layout.decode_group[usize::from(byte)] = (byte >> 1) & 0x30 | byte & 0x0f;
        }
        layout.index_hints([]);
        layout
    }

    fn custom(pattern: &str) -> io::Result<Self> {
        let cleaned = pattern.trim().replace(' ', "").to_ascii_lowercase();
        if cleaned.len() != 8 {
            return Err(invalid(format!(
                "custom table must have 8 symbols, got {}",
                cleaned.len()
            )));
        }
        let (mut x, mut p, mut v) = (Vec::new(), Vec::new(), Vec::new());
        for (index, symbol) in cleaned.char_indices() {
            let bit = 7 - index as u8;
            match symbol {
                'x' => x.push(bit),
                'p' => p.push(bit),
                'v' => v.push(bit),
                _ => return Err(invalid(format!("invalid char {symbol:?} in custom table"))),
            }
        }
        if x.len() != 2 || p.len() != 2 || v.len() != 4 {
            return Err(invalid("custom table must contain exactly 2 x, 2 p, 4 v"));
        }
        let x_mask = x.iter().fold(0u8, |mask, bit| mask | 1 << bit);
        let encode = |value: u8, position: u8, drop: Option<usize>| {
            let mut out = x_mask;
            if let Some(drop) = drop {
                out &= !(1 << x[drop]);
            }
            if value & 2 != 0 {
                out |= 1 << p[0];
            }
            if value & 1 != 0 {
                out |= 1 << p[1];
            }
            for (i, bit) in v.iter().enumerate() {
                if (position >> (3 - i)) & 1 == 1 {
                    out |= 1 << bit;
                }
            }
            out
        };
        let mut padding = Vec::new();
        for drop in 0..x.len() {
            for value in 0..4 {
                for position in 0..16 {
                    let byte = encode(value, position, Some(drop));
                    if byte.count_ones() >= 5 && !padding.contains(&byte) {
                        padding.push(byte);
                    }
                }
            }
        }
        padding.sort_unstable();
        let Some(&pad_marker) = padding.first() else {
            return Err(invalid("custom table produced empty padding pool"));
        };
        let mut layout = Self::blank(false, pad_marker, padding);
        for value in 0..4u8 {
            for position in 0..16u8 {
                layout.encode_hint[usize::from(value)][usize::from(position)] =
                    encode(value, position, None);
            }
        }
        for group in 0..64u8 {
            layout.encode_group[usize::from(group)] = encode(group >> 4 & 3, group & 0x0f, None);
        }
        for byte in (0..=255u8).filter(|byte| byte & x_mask == x_mask) {
            let mut value = 0;
            if byte & 1 << p[0] != 0 {
                value |= 2;
            }
            if byte & 1 << p[1] != 0 {
                value |= 1;
            }
            let mut position = 0;
            for (i, bit) in v.iter().enumerate() {
                if byte & 1 << bit != 0 {
                    position |= 1 << (3 - i);
                }
            }
            layout.decode_group[usize::from(byte)] = value << 4 | position;
        }
        layout.index_hints([]);
        Ok(layout)
    }

    /// The hint index of a wire byte, or `None` for padding.
    pub fn hint(&self, byte: u8) -> Option<u8> {
        let index = self.hint_index[usize::from(byte)];
        (index != NOT_HINT).then_some(index)
    }
}

pub(crate) struct Direction {
    pub layout: Layout,
    /// Little-endian packed hint bytes of every unique puzzle for each plaintext byte.
    pub puzzles: Vec<Vec<u32>>,
    hint_sets: Box<[[u64; 5]; 128]>,
}

impl Direction {
    fn new(key: &str, layout: Layout) -> Self {
        let mut grids: Vec<_> = PUZZLES.iter().collect();
        let sum = digest(&SHA256, key.as_bytes());
        let seed = i64::from_be_bytes(sum.as_ref()[..8].try_into().expect("8 bytes"));
        GoRand::new(seed).shuffle(&mut grids);

        let mut hint_sets = Box::new([[0u64; 5]; 128]);
        for (rank, puzzle) in grids.iter().enumerate() {
            for (position, &value) in puzzle.grid.iter().enumerate() {
                hint_sets[position << 2 | usize::from(value - 1)][rank >> 6] |= 1 << (rank & 63);
            }
        }
        let puzzles = grids[..256]
            .iter()
            .map(|puzzle| {
                let wire: [u8; 16] = std::array::from_fn(|pos| {
                    layout.encode_hint[usize::from(puzzle.grid[pos] - 1)][pos]
                });
                puzzle
                    .positions
                    .iter()
                    .map(|positions| {
                        u32::from_le_bytes(positions.map(|pos| wire[usize::from(pos)]))
                    })
                    .collect()
            })
            .collect();
        Self {
            layout,
            puzzles,
            hint_sets,
        }
    }

    /// The plaintext byte whose puzzle is exactly these four hint indexes.
    pub fn decode(&self, hints: [u8; 4]) -> Option<u8> {
        let sets = hints.map(|hint| &self.hint_sets[usize::from(hint & 127)]);
        let mut found = None;
        let [first, second, third, fourth] = sets;
        for (word, shared) in (first.iter().zip(second).zip(third).zip(fourth))
            .map(|(((a, b), c), d)| a & b & c & d)
            .enumerate()
        {
            if shared == 0 {
                continue;
            }
            if shared & (shared - 1) != 0 || found.is_some() || word == 4 {
                return None;
            }
            found = Some(word * 64 + shared.trailing_zeros() as usize);
        }
        found.map(|rank| rank as u8)
    }
}

/// One configured table: the uplink direction and, for directional modes, the downlink.
pub(crate) struct Table {
    pub uplink: Direction,
    downlink: Option<Direction>,
    pub hint: u32,
}

impl Table {
    pub fn new(key: &str, mode: &str, pattern: &str) -> io::Result<Arc<Self>> {
        let (up, down) = parse_mode(mode)?;
        let pattern_for = |token| if token == Token::Entropy { pattern } else { "" };
        let (up_pattern, down_pattern) = (pattern_for(up), pattern_for(down));
        let fingerprint = [
            "sudoku-table-hint",
            key,
            &canonical(up, down),
            &up_pattern.trim().to_ascii_lowercase(),
            &down_pattern.trim().to_ascii_lowercase(),
        ]
        .join("\0");
        let sum = digest(&SHA256, fingerprint.as_bytes());
        let hint = u32::from_be_bytes(sum.as_ref()[..4].try_into().expect("4 bytes"));
        let layout = |token, pattern: &str| match token {
            Token::Ascii => Ok(Layout::ascii()),
            Token::Entropy if !pattern.trim().is_empty() => Layout::custom(pattern),
            Token::Entropy => Ok(Layout::entropy()),
        };
        let uplink = Direction::new(key, layout(up, up_pattern)?);
        let downlink = if up == down {
            None
        } else {
            Some(Direction::new(key, layout(down, down_pattern)?))
        };
        Ok(Arc::new(Self {
            uplink,
            downlink,
            hint,
        }))
    }

    /// The server-to-client direction; the uplink itself for symmetric modes.
    pub fn downlink(&self) -> &Direction {
        self.downlink.as_ref().unwrap_or(&self.uplink)
    }
}

/// `NewTablesWithCustomPatterns`: `custom-tables` overrides `custom-table`.
pub(crate) fn tables(
    key: &str,
    mode: &str,
    custom_table: &str,
    custom_tables: &[String],
) -> io::Result<Vec<Arc<Table>>> {
    parse_mode(mode)?;
    let patterns: Vec<&str> = if !custom_tables.is_empty() {
        custom_tables.iter().map(String::as_str).collect()
    } else if !custom_table.trim().is_empty() {
        vec![custom_table]
    } else {
        vec![""]
    };
    patterns
        .into_iter()
        .map(|pattern| Table::new(key, mode, pattern.trim()))
        .collect()
}

/// Server tables also accept the default layout when custom rotation is configured.
pub(crate) fn server_tables(
    key: &str,
    mode: &str,
    custom_table: &str,
    custom_tables: &[String],
) -> io::Result<Vec<Arc<Table>>> {
    let (up, _) = parse_mode(mode)?;
    let mut patterns: Vec<String> = if !custom_tables.is_empty() {
        custom_tables.to_vec()
    } else if !custom_table.trim().is_empty() {
        vec![custom_table.to_owned()]
    } else {
        vec![String::new()]
    };
    if up == Token::Entropy && !patterns[0].trim().is_empty() {
        patterns.insert(0, String::new());
    }
    tables(key, mode, "", &patterns)
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Digests produced by mihomo's own table code for the same inputs.
    #[test]
    fn tables_match_reference() {
        let cases = [
            (
                "fixture-key",
                "prefer_entropy",
                "",
                571541442,
                ["cdd0615af7e6b3b9de0120cb9ac993470cc71df11c47d7fc4a19b1509624673a"; 2],
            ),
            (
                "fixture-key",
                "prefer_ascii",
                "",
                3278767807,
                ["83415f74b0ada1c4ee90023037ff6c2af596b6826eb7496646a5cf9a4bfca891"; 2],
            ),
            (
                "another",
                "up_ascii_down_entropy",
                "xpxvvpvv",
                3234791204,
                [
                    "692c7a1383641d3db6780cfffbd4a079b279f024eebb9d78921c250cd3691121",
                    "58bba32e6e55acd887f38f1dfd9af8423b048f5e9f36e1d00e94cd67f2007a10",
                ],
            ),
            (
                "another",
                "prefer_entropy",
                "vxpvxvvp",
                981604396,
                ["0c42196edc77fbd2b388a149bf2406bd5f216096c5362ad9073b748d3b8eaaab"; 2],
            ),
        ];
        for (key, mode, pattern, hint, digests) in cases {
            let table = Table::new(key, mode, pattern).unwrap();
            assert_eq!(table.hint, hint);
            for (direction, expected) in [&table.uplink, table.downlink()].into_iter().zip(digests)
            {
                let bytes: Vec<u8> = direction
                    .puzzles
                    .iter()
                    .flatten()
                    .flat_map(|puzzle| puzzle.to_le_bytes())
                    .collect();
                let actual: String = digest(&SHA256, &bytes)
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                assert_eq!(actual, expected, "{key} {mode} {pattern}");
            }
        }
    }

    #[test]
    fn every_puzzle_decodes_to_its_byte() {
        for mode in ["prefer_entropy", "prefer_ascii"] {
            let table = Table::new("fixture-key", mode, "").unwrap();
            let direction = &table.uplink;
            assert_eq!(all_grids().len(), GRIDS);
            for (byte, puzzles) in direction.puzzles.iter().enumerate() {
                assert!(!puzzles.is_empty());
                for puzzle in puzzles {
                    let hints = puzzle
                        .to_le_bytes()
                        .map(|wire| direction.layout.hint(wire).unwrap());
                    assert_eq!(direction.decode(hints), Some(byte as u8));
                }
            }
        }
    }
}
