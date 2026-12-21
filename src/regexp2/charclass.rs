//! Character sets, ported from regexp2 `syntax/charclass.go`. The ECMAScript and RE2
//! variants are omitted: those options can only be set at the top level and the
//! reference never sets them.

use super::unicode_tables::{LOWER, TABLES};

pub(super) const MAX_RUNE: u32 = 0x10FFFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cat {
    Space,
    Word,
    Table(&'static str, &'static [(u32, u32)]),
}

#[derive(Clone, Copy, Debug)]
struct Category {
    negate: bool,
    cat: Cat,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CharSet {
    ranges: Vec<(u32, u32)>,
    categories: Vec<Category>,
    sub: Option<Box<CharSet>>,
    pub(super) negate: bool,
    anything: bool,
}

fn table(name: &str) -> Option<&'static [(u32, u32)]> {
    TABLES
        .binary_search_by(|(entry, _)| (*entry).cmp(name))
        .ok()
        .map(|index| TABLES[index].1)
}

fn in_table(ranges: &[(u32, u32)], ch: u32) -> bool {
    ranges
        .binary_search_by(|&(first, last)| {
            if last < ch {
                std::cmp::Ordering::Less
            } else if first > ch {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

pub(super) fn is_valid_category(name: &str) -> bool {
    table(name).is_some()
}

/// `unicode.ToLower`.
pub(super) fn to_lower(ch: u32) -> u32 {
    LOWER
        .binary_search_by_key(&ch, |&(from, _)| from)
        .map_or(ch, |index| LOWER[index].1)
}

/// `unicode.IsSpace`.
fn is_space(ch: u32) -> bool {
    if ch <= 0xFF {
        return matches!(ch, 0x09..=0x0D | 0x20 | 0x85 | 0xA0);
    }
    in_table(table("White_Space").unwrap_or_default(), ch)
}

/// `IsWordChar`: letters, non-spacing marks, decimal digits, connector punctuation and
/// the zero-width joiners.
pub(super) fn is_word_char(ch: u32) -> bool {
    ["L", "Mn", "Nd", "Pc"]
        .iter()
        .any(|name| in_table(table(name).unwrap_or_default(), ch))
        || ch == 0x200D
        || ch == 0x200C
}

impl CharSet {
    pub(super) fn any() -> Self {
        Self {
            ranges: vec![(0, MAX_RUNE)],
            ..Self::default()
        }
    }

    fn category(negate_set: bool, negate_cat: bool, cat: Cat) -> Self {
        Self {
            negate: negate_set,
            categories: vec![Category {
                negate: negate_cat,
                cat,
            }],
            ..Self::default()
        }
    }

    pub(super) fn word(negate: bool) -> Self {
        Self::category(negate, false, Cat::Word)
    }

    pub(super) fn space(negate: bool) -> Self {
        Self::category(negate, false, Cat::Space)
    }

    pub(super) fn digit(negate: bool) -> Self {
        Self::category(false, negate, Self::named("Nd"))
    }

    fn named(name: &str) -> Cat {
        let (name, ranges) = TABLES[TABLES
            .binary_search_by(|(entry, _)| (*entry).cmp(name))
            .expect("known Unicode category")];
        Cat::Table(name, ranges)
    }

    pub(super) fn char_in(&self, ch: u32) -> bool {
        let mut value = self
            .ranges
            .iter()
            .any(|&(first, last)| first <= ch && ch <= last);
        if !value {
            for category in &self.categories {
                let hit = match category.cat {
                    Cat::Space => is_space(ch),
                    Cat::Word => is_word_char(ch),
                    Cat::Table(_, ranges) => in_table(ranges, ch),
                };
                if hit {
                    value = !category.negate;
                    break;
                } else if category.negate {
                    value = true;
                    break;
                }
            }
        }
        if self.negate {
            value = !value;
        }
        if value && let Some(sub) = &self.sub {
            value = !sub.char_in(ch);
        }
        value
    }

    pub(super) fn singleton_char(&self) -> u32 {
        self.ranges[0].0
    }

    fn single_range(&self) -> bool {
        self.categories.is_empty()
            && self.ranges.len() == 1
            && self.sub.is_none()
            && self.ranges[0].0 == self.ranges[0].1
    }

    pub(super) fn is_singleton(&self) -> bool {
        !self.negate && self.single_range()
    }

    pub(super) fn is_singleton_inverse(&self) -> bool {
        self.negate && self.single_range()
    }

    pub(super) fn is_mergeable(&self) -> bool {
        !self.negate && self.sub.is_none()
    }

    pub(super) fn add_digit(&mut self, negate: bool) {
        self.add_categories(&[Category {
            cat: Self::named("Nd"),
            negate,
        }]);
    }

    pub(super) fn add_char(&mut self, ch: u32) {
        self.add_range(ch, ch);
    }

    pub(super) fn add_space(&mut self, negate: bool) {
        self.add_categories(&[Category {
            cat: Cat::Space,
            negate,
        }]);
    }

    pub(super) fn add_word(&mut self, negate: bool) {
        self.add_categories(&[Category {
            cat: Cat::Word,
            negate,
        }]);
    }

    pub(super) fn add_set(&mut self, set: &CharSet) {
        if self.anything {
            return;
        }
        if set.anything {
            self.make_anything();
            return;
        }
        self.ranges.extend_from_slice(&set.ranges);
        self.add_categories(&set.categories);
        self.canonicalize();
    }

    fn make_anything(&mut self) {
        self.anything = true;
        self.categories.clear();
        self.ranges = vec![(0, MAX_RUNE)];
    }

    fn add_categories(&mut self, categories: &[Category]) {
        if self.anything {
            return;
        }
        for category in categories {
            match self
                .categories
                .iter()
                .find(|existing| existing.cat == category.cat)
            {
                Some(existing) if existing.negate != category.negate => {
                    self.make_anything();
                    return;
                }
                Some(_) => {}
                None => self.categories.push(*category),
            }
        }
    }

    pub(super) fn add_category(&mut self, name: &str, negate: bool, case_insensitive: bool) {
        if case_insensitive && matches!(name, "Ll" | "Lu" | "Lt") {
            self.add_categories(&[
                Category {
                    cat: Self::named("Ll"),
                    negate,
                },
                Category {
                    cat: Self::named("Lu"),
                    negate,
                },
                Category {
                    cat: Self::named("Lt"),
                    negate,
                },
            ]);
        }
        self.add_categories(&[Category {
            cat: Self::named(name),
            negate,
        }]);
    }

    pub(super) fn add_subtraction(&mut self, sub: CharSet) {
        self.sub = Some(Box::new(sub));
    }

    pub(super) fn add_range(&mut self, min: u32, max: u32) {
        self.ranges.push((min, max));
        self.canonicalize();
    }

    fn canonicalize(&mut self) {
        if self.ranges.len() <= 1 {
            return;
        }
        self.ranges.sort_by_key(|&(first, _)| first);
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.ranges.len());
        for &(first, last) in &self.ranges {
            match merged.last_mut() {
                Some(previous) if previous.1 == MAX_RUNE || first <= previous.1 + 1 => {
                    previous.1 = previous.1.max(last);
                }
                _ => merged.push((first, last)),
            }
        }
        self.ranges = merged;
    }

    pub(super) fn add_lowercase(&mut self) {
        if self.anything {
            return;
        }
        let mut to_add = Vec::new();
        for range in &mut self.ranges {
            if range.0 == range.1 {
                let lower = to_lower(range.0);
                *range = (lower, lower);
            } else {
                to_add.push(*range);
            }
        }
        for (first, last) in to_add {
            self.add_lowercase_range(first, last);
        }
        self.canonicalize();
    }

    fn add_lowercase_range(&mut self, min: u32, max: u32) {
        let start = LC_TABLE.partition_point(|entry| entry.max < min);
        for entry in &LC_TABLE[start..] {
            if entry.min > max {
                return;
            }
            let mut low = entry.min.max(min);
            let mut high = entry.max.min(max);
            match entry.op {
                LcOp::Set(value) => {
                    low = value;
                    high = value;
                }
                LcOp::Add(offset) => {
                    low = low.wrapping_add_signed(offset);
                    high = high.wrapping_add_signed(offset);
                }
                LcOp::Bor => {
                    low |= 1;
                    high |= 1;
                }
                LcOp::Bad => {
                    low += low & 1;
                    high += high & 1;
                }
            }
            if low < min || high > max {
                self.add_range(low, high);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum LcOp {
    Set(u32),
    Add(i32),
    Bor,
    Bad,
}

struct LcMap {
    min: u32,
    max: u32,
    op: LcOp,
}

const fn lc(min: u32, max: u32, op: LcOp) -> LcMap {
    LcMap { min, max, op }
}

use LcOp::{Add, Bad, Bor, Set};

#[rustfmt::skip]
static LC_TABLE: &[LcMap] = &[
    lc(0x0041, 0x005A, Add(32)), lc(0x00C0, 0x00DE, Add(32)), lc(0x0100, 0x012E, Bor),
    lc(0x0130, 0x0130, Set(0x0069)), lc(0x0132, 0x0136, Bor), lc(0x0139, 0x0147, Bad),
    lc(0x014A, 0x0176, Bor), lc(0x0178, 0x0178, Set(0x00FF)), lc(0x0179, 0x017D, Bad),
    lc(0x0181, 0x0181, Set(0x0253)), lc(0x0182, 0x0184, Bor), lc(0x0186, 0x0186, Set(0x0254)),
    lc(0x0187, 0x0187, Set(0x0188)), lc(0x0189, 0x018A, Add(205)), lc(0x018B, 0x018B, Set(0x018C)),
    lc(0x018E, 0x018E, Set(0x01DD)), lc(0x018F, 0x018F, Set(0x0259)), lc(0x0190, 0x0190, Set(0x025B)),
    lc(0x0191, 0x0191, Set(0x0192)), lc(0x0193, 0x0193, Set(0x0260)), lc(0x0194, 0x0194, Set(0x0263)),
    lc(0x0196, 0x0196, Set(0x0269)), lc(0x0197, 0x0197, Set(0x0268)), lc(0x0198, 0x0198, Set(0x0199)),
    lc(0x019C, 0x019C, Set(0x026F)), lc(0x019D, 0x019D, Set(0x0272)), lc(0x019F, 0x019F, Set(0x0275)),
    lc(0x01A0, 0x01A4, Bor), lc(0x01A7, 0x01A7, Set(0x01A8)), lc(0x01A9, 0x01A9, Set(0x0283)),
    lc(0x01AC, 0x01AC, Set(0x01AD)), lc(0x01AE, 0x01AE, Set(0x0288)), lc(0x01AF, 0x01AF, Set(0x01B0)),
    lc(0x01B1, 0x01B2, Add(217)), lc(0x01B3, 0x01B5, Bad), lc(0x01B7, 0x01B7, Set(0x0292)),
    lc(0x01B8, 0x01B8, Set(0x01B9)), lc(0x01BC, 0x01BC, Set(0x01BD)), lc(0x01C4, 0x01C5, Set(0x01C6)),
    lc(0x01C7, 0x01C8, Set(0x01C9)), lc(0x01CA, 0x01CB, Set(0x01CC)), lc(0x01CD, 0x01DB, Bad),
    lc(0x01DE, 0x01EE, Bor), lc(0x01F1, 0x01F2, Set(0x01F3)), lc(0x01F4, 0x01F4, Set(0x01F5)),
    lc(0x01FA, 0x0216, Bor), lc(0x0386, 0x0386, Set(0x03AC)), lc(0x0388, 0x038A, Add(37)),
    lc(0x038C, 0x038C, Set(0x03CC)), lc(0x038E, 0x038F, Add(63)), lc(0x0391, 0x03AB, Add(32)),
    lc(0x03E2, 0x03EE, Bor), lc(0x0401, 0x040F, Add(80)), lc(0x0410, 0x042F, Add(32)),
    lc(0x0460, 0x0480, Bor), lc(0x0490, 0x04BE, Bor), lc(0x04C1, 0x04C3, Bad),
    lc(0x04C7, 0x04C7, Set(0x04C8)), lc(0x04CB, 0x04CB, Set(0x04CC)), lc(0x04D0, 0x04EA, Bor),
    lc(0x04EE, 0x04F4, Bor), lc(0x04F8, 0x04F8, Set(0x04F9)), lc(0x0531, 0x0556, Add(48)),
    lc(0x10A0, 0x10C5, Add(48)), lc(0x1E00, 0x1EF8, Bor), lc(0x1F08, 0x1F0F, Add(-8)),
    lc(0x1F18, 0x1F1F, Add(-8)), lc(0x1F28, 0x1F2F, Add(-8)), lc(0x1F38, 0x1F3F, Add(-8)),
    lc(0x1F48, 0x1F4D, Add(-8)), lc(0x1F59, 0x1F59, Set(0x1F51)), lc(0x1F5B, 0x1F5B, Set(0x1F53)),
    lc(0x1F5D, 0x1F5D, Set(0x1F55)), lc(0x1F5F, 0x1F5F, Set(0x1F57)), lc(0x1F68, 0x1F6F, Add(-8)),
    lc(0x1F88, 0x1F8F, Add(-8)), lc(0x1F98, 0x1F9F, Add(-8)), lc(0x1FA8, 0x1FAF, Add(-8)),
    lc(0x1FB8, 0x1FB9, Add(-8)), lc(0x1FBA, 0x1FBB, Add(-74)), lc(0x1FBC, 0x1FBC, Set(0x1FB3)),
    lc(0x1FC8, 0x1FCB, Add(-86)), lc(0x1FCC, 0x1FCC, Set(0x1FC3)), lc(0x1FD8, 0x1FD9, Add(-8)),
    lc(0x1FDA, 0x1FDB, Add(-100)), lc(0x1FE8, 0x1FE9, Add(-8)), lc(0x1FEA, 0x1FEB, Add(-112)),
    lc(0x1FEC, 0x1FEC, Set(0x1FE5)), lc(0x1FF8, 0x1FF9, Add(-128)), lc(0x1FFA, 0x1FFB, Add(-126)),
    lc(0x1FFC, 0x1FFC, Set(0x1FF3)), lc(0x2160, 0x216F, Add(16)), lc(0x24B6, 0x24D0, Add(26)),
    lc(0xFF21, 0xFF3A, Add(32)),
];
