//! Go `regexp` (RE2 syntax), as the reference uses it for `override-expr`, GeoSite regex
//! domains and Hysteria2 Realm names.
//!
//! The parser is ported from Go 1.26 `regexp/syntax` with the `Perl` flags used by
//! `regexp.Compile`, so the accepted syntax and every character class (ASCII `\d`, `\w`,
//! `\s`, `\b`; Unicode 15.0.0 categories and scripts; simple case folding) follow Go. The
//! parsed tree is then written out as a fully expanded pattern for the `regex` crate, which
//! shares Go's leftmost-first semantics. `ReplaceAllString` and `Expand` are ported on top.

mod tables;

use std::fmt;

use crate::regexp2::unicode_tables::TABLES;

const MAX_RUNE: u32 = 0x10FFFF;
const MIN_FOLD: u32 = 0x0041;
const MAX_FOLD: u32 = 0x1E943;
const MAX_SIZE: i64 = (128 << 20) / 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error {
    code: &'static str,
    expr: String,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "error parsing regexp: {}: `{}`",
            self.code, self.expr
        )
    }
}

impl std::error::Error for Error {}

const INVALID_CHAR_RANGE: &str = "invalid character class range";
const INVALID_ESCAPE: &str = "invalid escape sequence";
const INVALID_NAMED_CAPTURE: &str = "invalid named capture";
const INVALID_PERL_OP: &str = "invalid or unsupported Perl syntax";
const INVALID_REPEAT_OP: &str = "invalid nested repetition operator";
const INVALID_REPEAT_SIZE: &str = "invalid repeat count";
const MISSING_BRACKET: &str = "missing closing ]";
const MISSING_PAREN: &str = "missing closing )";
const MISSING_REPEAT_ARGUMENT: &str = "missing argument to repetition operator";
const TRAILING_BACKSLASH: &str = "trailing backslash at end of expression";
const UNEXPECTED_PAREN: &str = "unexpected )";
const LARGE: &str = "expression too large";

fn error(code: &'static str, expr: &[char]) -> Error {
    Error {
        code,
        expr: expr.iter().collect(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Flags {
    fold: bool,
    dot_nl: bool,
    one_line: bool,
    non_greedy: bool,
}

const PERL: Flags = Flags {
    fold: false,
    dot_nl: false,
    one_line: true,
    non_greedy: false,
};

type Class = Vec<(u32, u32)>;

#[derive(Debug)]
enum Node {
    Empty,
    Literal(u32, bool),
    Class(Class),
    AnyNotNl,
    Any,
    BeginLine,
    EndLine,
    BeginText,
    EndText,
    WordBoundary,
    NoWordBoundary,
    Capture(Box<Node>),
    Concat(Vec<Node>),
    Alternate(Vec<Node>),
    /// `counted` marks `{n,m}`, the only form Go limits to 1000 nested copies.
    Repeat {
        min: i32,
        max: i32,
        greedy: bool,
        counted: bool,
        sub: Box<Node>,
    },
}

fn simple_fold(ch: u32) -> u32 {
    tables::SIMPLE_FOLD
        .binary_search_by_key(&ch, |&(from, _)| from)
        .map_or(ch, |index| tables::SIMPLE_FOLD[index].1)
}

fn min_fold_rune(ch: u32) -> u32 {
    if !(MIN_FOLD..=MAX_FOLD).contains(&ch) {
        return ch;
    }
    let mut least = ch;
    let mut next = simple_fold(ch);
    while next != ch {
        least = least.min(next);
        next = simple_fold(next);
    }
    least
}

fn add_folded(class: &mut Class, lo: u32, hi: u32) {
    if (lo <= MIN_FOLD && hi >= MAX_FOLD) || hi < MIN_FOLD || lo > MAX_FOLD {
        class.push((lo, hi));
        return;
    }
    let (mut lo, mut hi) = (lo, hi);
    if lo < MIN_FOLD {
        class.push((lo, MIN_FOLD - 1));
        lo = MIN_FOLD;
    }
    if hi > MAX_FOLD {
        class.push((MAX_FOLD + 1, hi));
        hi = MAX_FOLD;
    }
    for ch in lo..=hi {
        class.push((ch, ch));
        let mut next = simple_fold(ch);
        while next != ch {
            class.push((next, next));
            next = simple_fold(next);
        }
    }
}

fn clean(mut class: Class) -> Class {
    class.sort_unstable_by(|left, right| left.0.cmp(&right.0).then(right.1.cmp(&left.1)));
    let mut merged: Class = Vec::with_capacity(class.len());
    for (lo, hi) in class {
        match merged.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

fn negate(class: &[(u32, u32)]) -> Class {
    let mut out = Vec::new();
    let mut next = 0;
    for &(lo, hi) in class {
        if lo > next {
            out.push((next, lo - 1));
        }
        next = hi + 1;
    }
    if next <= MAX_RUNE {
        out.push((next, MAX_RUNE));
    }
    out
}

/// `appendGroup`: a Perl or POSIX group, folded under `(?i)` before any negation.
fn add_group(class: &mut Class, ranges: &[(u32, u32)], negated: bool, fold: bool) {
    let mut group = Vec::new();
    for &(lo, hi) in ranges {
        if fold {
            add_folded(&mut group, lo, hi);
        } else {
            group.push((lo, hi));
        }
    }
    let group = clean(group);
    class.extend(if negated { negate(&group) } else { group });
}

fn perl_group(name: char) -> Option<(&'static [(u32, u32)], bool)> {
    const DIGIT: &[(u32, u32)] = &[(0x30, 0x39)];
    const SPACE: &[(u32, u32)] = &[(0x9, 0xA), (0xC, 0xD), (0x20, 0x20)];
    const WORD: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)];
    Some(match name {
        'd' => (DIGIT, false),
        'D' => (DIGIT, true),
        's' => (SPACE, false),
        'S' => (SPACE, true),
        'w' => (WORD, false),
        'W' => (WORD, true),
        _ => return None,
    })
}

fn posix_group(name: &str) -> Option<(&'static [(u32, u32)], bool)> {
    const ALNUM: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5A), (0x61, 0x7A)];
    const ALPHA: &[(u32, u32)] = &[(0x41, 0x5A), (0x61, 0x7A)];
    const ASCII: &[(u32, u32)] = &[(0x0, 0x7F)];
    const BLANK: &[(u32, u32)] = &[(0x9, 0x9), (0x20, 0x20)];
    const CNTRL: &[(u32, u32)] = &[(0x0, 0x1F), (0x7F, 0x7F)];
    const DIGIT: &[(u32, u32)] = &[(0x30, 0x39)];
    const GRAPH: &[(u32, u32)] = &[(0x21, 0x7E)];
    const LOWER: &[(u32, u32)] = &[(0x61, 0x7A)];
    const PRINT: &[(u32, u32)] = &[(0x20, 0x7E)];
    const PUNCT: &[(u32, u32)] = &[(0x21, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)];
    const SPACE: &[(u32, u32)] = &[(0x9, 0xD), (0x20, 0x20)];
    const UPPER: &[(u32, u32)] = &[(0x41, 0x5A)];
    const WORD: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)];
    const XDIGIT: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x46), (0x61, 0x66)];
    let (negated, name) = match name.strip_prefix('^') {
        Some(name) => (true, name),
        None => (false, name),
    };
    let ranges = match name {
        "alnum" => ALNUM,
        "alpha" => ALPHA,
        "ascii" => ASCII,
        "blank" => BLANK,
        "cntrl" => CNTRL,
        "digit" => DIGIT,
        "graph" => GRAPH,
        "lower" => LOWER,
        "print" => PRINT,
        "punct" => PUNCT,
        "space" => SPACE,
        "upper" => UPPER,
        "word" => WORD,
        "xdigit" => XDIGIT,
        _ => return None,
    };
    Some((ranges, negated))
}

/// `canonicalName`: a leading uppercase letter, then lowercase, without `_`, `-` or spaces.
fn canonical_name(name: &str) -> String {
    let mut out = String::new();
    let mut first = true;
    for ch in name.chars() {
        match ch {
            '_' | '-' | ' ' => {}
            _ if first => {
                out.push(ch.to_ascii_uppercase());
                first = false;
            }
            _ => out.push(ch.to_ascii_lowercase()),
        }
    }
    out
}

fn table(name: &str) -> Option<&'static [(u32, u32)]> {
    TABLES
        .binary_search_by(|(entry, _)| (*entry).cmp(name))
        .ok()
        .map(|index| TABLES[index].1)
}

fn fold_table(
    list: &'static [(&'static str, &'static [(u32, u32)])],
    name: &str,
) -> Option<&'static [(u32, u32)]> {
    list.iter()
        .find(|(entry, _)| *entry == name)
        .map(|(_, ranges)| *ranges)
}

/// `unicodeTable`: the ranges, the additional folded ranges, and whether to invert.
fn unicode_table(name: &str) -> Option<(Class, Option<Class>, bool)> {
    const ANY: &[(u32, u32)] = &[(0, MAX_RUNE)];
    const ASCII_FOLD: &[(u32, u32)] = &[(0, 0x7F), (0x17F, 0x17F), (0x212A, 0x212A)];
    let name = canonical_name(name);
    let category = |name: &str| {
        let ranges = table(name)?.to_vec();
        let fold = fold_table(tables::FOLD_CATEGORY, name).map(<[_]>::to_vec);
        Some((ranges, fold, false))
    };
    match name.as_str() {
        "Any" => return Some((ANY.to_vec(), Some(ANY.to_vec()), false)),
        "Assigned" => {
            let unassigned = table("Cn")?.to_vec();
            return Some((unassigned.clone(), Some(unassigned), true));
        }
        "Ascii" => return Some((vec![(0, 0x7F)], Some(ASCII_FOLD.to_vec()), false)),
        "Lc" => return category("LC"),
        _ => {}
    }
    if tables::CATEGORIES.contains(&name.as_str()) {
        return category(&name);
    }
    if tables::SCRIPTS.contains(&name.as_str()) {
        let ranges = table(&name)?.to_vec();
        let fold = fold_table(tables::FOLD_SCRIPT, &name).map(<[_]>::to_vec);
        return Some((ranges, fold, false));
    }
    tables::ALIASES
        .iter()
        .find(|(alias, _)| canonical_name(alias) == name)
        .and_then(|(_, actual)| category(actual))
}

fn is_alnum(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
}

fn unhex(ch: char) -> Option<u32> {
    ch.to_digit(16)
}

struct Frame {
    items: Vec<Node>,
    alternatives: Vec<Node>,
    /// Whether the group captures, as opposed to `(?:` or `(?flags:`.
    capture: bool,
    flags: Flags,
}

struct Parser<'a> {
    whole: &'a [char],
    flags: Flags,
    frames: Vec<Frame>,
    items: Vec<Node>,
    alternatives: Vec<Node>,
    names: Vec<Option<String>>,
}

fn concat(mut items: Vec<Node>) -> Node {
    match items.len() {
        0 => Node::Empty,
        1 => items.pop().expect("one item"),
        _ => Node::Concat(items),
    }
}

impl Parser<'_> {
    fn push(&mut self, node: Node) {
        self.items.push(node);
    }

    fn literal(&mut self, ch: u32) {
        let fold = self.flags.fold;
        self.push(Node::Literal(
            if fold { min_fold_rune(ch) } else { ch },
            fold,
        ));
    }

    fn finish_alternation(&mut self) -> Node {
        let last = concat(std::mem::take(&mut self.items));
        let mut alternatives = std::mem::take(&mut self.alternatives);
        if alternatives.is_empty() {
            return last;
        }
        alternatives.push(last);
        Node::Alternate(alternatives)
    }

    fn open(&mut self, capture: Option<Option<String>>) {
        let is_capture = capture.is_some();
        if let Some(name) = capture {
            self.names.push(name);
        }
        self.frames.push(Frame {
            items: std::mem::take(&mut self.items),
            alternatives: std::mem::take(&mut self.alternatives),
            capture: is_capture,
            flags: self.flags,
        });
    }

    fn close(&mut self) -> Result<(), Error> {
        let Some(frame) = self.frames.pop() else {
            return Err(error(UNEXPECTED_PAREN, self.whole));
        };
        let body = self.finish_alternation();
        self.items = frame.items;
        self.alternatives = frame.alternatives;
        self.flags = frame.flags;
        self.push(if frame.capture {
            Node::Capture(Box::new(body))
        } else {
            body
        });
        Ok(())
    }

    fn repeat(
        &mut self,
        min: i32,
        max: i32,
        counted: bool,
        greedy: bool,
        text: &[char],
    ) -> Result<(), Error> {
        // A repetition of the start of a group or alternative has nothing to repeat.
        let Some(sub) = self.items.pop() else {
            return Err(error(MISSING_REPEAT_ARGUMENT, text));
        };
        let node = Node::Repeat {
            min,
            max,
            greedy,
            counted,
            sub: Box::new(sub),
        };
        if counted && (min >= 2 || max >= 2) && !repeat_is_valid(&node, 1000) {
            return Err(error(INVALID_REPEAT_SIZE, text));
        }
        self.push(node);
        Ok(())
    }

    fn perl_flags(&mut self, t: &[char]) -> Result<usize, Error> {
        let starts_with_p = t.len() > 4 && t[2] == 'P' && t[3] == '<';
        let starts_with_name = t.len() > 3 && t[2] == '<';
        if starts_with_p || starts_with_name {
            let start = if starts_with_p { 4 } else { 3 };
            let Some(end) = t.iter().position(|&ch| ch == '>') else {
                return Err(error(INVALID_NAMED_CAPTURE, t));
            };
            let name = &t[start..end];
            if name.is_empty() || !name.iter().all(|&ch| ch == '_' || is_alnum(ch)) {
                return Err(error(INVALID_NAMED_CAPTURE, &t[..=end]));
            }
            self.open(Some(Some(name.iter().collect())));
            return Ok(end + 1);
        }
        let mut flags = self.flags;
        let mut negative = false;
        let mut saw_flag = false;
        let mut index = 2;
        while index < t.len() {
            let ch = t[index];
            index += 1;
            let set = !negative;
            match ch {
                'i' => {
                    flags.fold = set;
                    saw_flag = true;
                }
                'm' => {
                    flags.one_line = !set;
                    saw_flag = true;
                }
                's' => {
                    flags.dot_nl = set;
                    saw_flag = true;
                }
                'U' => {
                    flags.non_greedy = set;
                    saw_flag = true;
                }
                '-' if !negative => {
                    negative = true;
                    saw_flag = false;
                }
                ':' | ')' if !negative || saw_flag => {
                    if ch == ':' {
                        self.open(None);
                    }
                    self.flags = flags;
                    return Ok(index);
                }
                _ => break,
            }
        }
        Err(error(INVALID_PERL_OP, &t[..index]))
    }

    /// `parseEscape`: a single escaped character.
    fn escape(&self, s: &[char]) -> Result<(u32, usize), Error> {
        let Some(&ch) = s.get(1) else {
            return Err(error(TRAILING_BACKSLASH, &[]));
        };
        let mut used = 2;
        let invalid = |used: usize| -> Result<(u32, usize), Error> {
            Err(error(INVALID_ESCAPE, &s[..used.min(s.len())]))
        };
        match ch {
            '1'..='7' if !matches!(s.get(2), Some('0'..='7')) => {}
            '0'..='7' => {
                let mut value = ch as u32 - '0' as u32;
                for _ in 1..3 {
                    match s.get(used) {
                        Some(&digit @ '0'..='7') => {
                            value = value * 8 + (digit as u32 - '0' as u32);
                            used += 1;
                        }
                        _ => break,
                    }
                }
                return Ok((value, used));
            }
            'x' => {
                let Some(&next) = s.get(2) else {
                    return invalid(used);
                };
                used = 3;
                if next == '{' {
                    let mut value: u32 = 0;
                    let mut digits = 0;
                    loop {
                        let Some(&ch) = s.get(used) else {
                            return invalid(used);
                        };
                        used += 1;
                        if ch == '}' {
                            break;
                        }
                        let Some(digit) = unhex(ch) else {
                            return invalid(used);
                        };
                        value = value * 16 + digit;
                        if value > MAX_RUNE {
                            return invalid(used);
                        }
                        digits += 1;
                    }
                    if digits == 0 {
                        return invalid(used);
                    }
                    return Ok((value, used));
                }
                let high = unhex(next);
                let low = s.get(3).copied().and_then(unhex);
                used = 4.min(s.len());
                if let (Some(high), Some(low)) = (high, low) {
                    return Ok((high * 16 + low, used));
                }
            }
            'a' => return Ok((0x7, used)),
            'f' => return Ok((0xC, used)),
            'n' => return Ok((0xA, used)),
            'r' => return Ok((0xD, used)),
            't' => return Ok((0x9, used)),
            'v' => return Ok((0xB, used)),
            _ if ch.is_ascii() && !is_alnum(ch) => return Ok((ch as u32, used)),
            _ => {}
        }
        invalid(used)
    }

    /// `parseUnicodeClass`: `\pN`, `\p{Name}` or the negated forms, if `s` starts with one.
    fn unicode_class(&self, s: &[char], class: &mut Class) -> Result<Option<usize>, Error> {
        if s.len() < 2 || s[0] != '\\' || !matches!(s[1], 'p' | 'P') {
            return Ok(None);
        }
        let mut negated = s[1] == 'P';
        let (name, used): (String, usize) = match s.get(2) {
            Some('{') => {
                let Some(end) = s.iter().position(|&ch| ch == '}') else {
                    return Err(error(INVALID_CHAR_RANGE, s));
                };
                (s[3..end].iter().collect(), end + 1)
            }
            Some(&ch) => (ch.to_string(), 3),
            None => (String::new(), 2),
        };
        let name = match name.strip_prefix('^') {
            Some(name) => {
                negated = !negated;
                name.to_owned()
            }
            None => name,
        };
        let Some((ranges, fold, inverted)) = unicode_table(&name) else {
            return Err(error(INVALID_CHAR_RANGE, &s[..used]));
        };
        let negated = negated != inverted;
        let ranges = match fold {
            Some(fold) if self.flags.fold => clean(ranges.into_iter().chain(fold).collect()),
            _ => ranges,
        };
        class.extend(if negated { negate(&ranges) } else { ranges });
        Ok(Some(used))
    }

    fn perl_class(&self, s: &[char], class: &mut Class) -> Option<usize> {
        if s.len() < 2 || s[0] != '\\' {
            return None;
        }
        let (ranges, negated) = perl_group(s[1])?;
        add_group(class, ranges, negated, self.flags.fold);
        Some(2)
    }

    fn class(&mut self, s: &[char]) -> Result<usize, Error> {
        let mut index = 1;
        let mut negated = false;
        if s.get(1) == Some(&'^') {
            negated = true;
            index = 2;
        }
        let mut class = Vec::new();
        let mut first = true;
        while s.get(index) != Some(&']') || first {
            first = false;
            let t = &s[index..];
            if t.len() > 2 && t[0] == '[' && t[1] == ':' {
                let rest = &t[2..];
                if let Some(end) = rest.windows(2).position(|pair| pair == [':', ']']) {
                    let name: String = rest[..end].iter().collect();
                    let Some((ranges, negated)) = posix_group(&name) else {
                        return Err(error(INVALID_CHAR_RANGE, &t[..end + 4]));
                    };
                    add_group(&mut class, ranges, negated, self.flags.fold);
                    index += end + 4;
                    continue;
                }
            }
            if let Some(used) = self.unicode_class(t, &mut class)? {
                index += used;
                continue;
            }
            if let Some(used) = self.perl_class(t, &mut class) {
                index += used;
                continue;
            }
            let (lo, used) = self.class_char(t, s)?;
            let mut hi = lo;
            let mut end = index + used;
            if s.len() >= end + 2 && s[end] == '-' && s[end + 1] != ']' {
                let (high, used) = self.class_char(&s[end + 1..], s)?;
                hi = high;
                end += 1 + used;
                if hi < lo {
                    return Err(error(INVALID_CHAR_RANGE, &s[index..end]));
                }
            }
            if self.flags.fold {
                add_folded(&mut class, lo, hi);
            } else {
                class.push((lo, hi));
            }
            index = end;
        }
        let class = clean(class);
        self.push(Node::Class(if negated { negate(&class) } else { class }));
        Ok(index + 1)
    }

    fn class_char(&self, t: &[char], whole: &[char]) -> Result<(u32, usize), Error> {
        match t.first() {
            None => Err(error(MISSING_BRACKET, whole)),
            Some('\\') => self.escape(t),
            Some(&ch) => Ok((ch as u32, 1)),
        }
    }
}

/// `parseRepeat`: `{n}`, `{n,}` or `{n,m}`; `None` when `{` is a literal.
fn parse_repeat(s: &[char]) -> Option<(i32, i32, usize)> {
    fn int(s: &[char], index: &mut usize) -> Option<i32> {
        let start = *index;
        if !matches!(s.get(start), Some('0'..='9')) {
            return None;
        }
        if s.get(start) == Some(&'0') && matches!(s.get(start + 1), Some('0'..='9')) {
            return None;
        }
        while matches!(s.get(*index), Some('0'..='9')) {
            *index += 1;
        }
        let mut value: i32 = 0;
        for &ch in &s[start..*index] {
            if value >= 100_000_000 {
                return Some(-1);
            }
            value = value * 10 + (ch as i32 - '0' as i32);
        }
        Some(value)
    }
    let mut index = 1;
    let mut min = int(s, &mut index)?;
    let max;
    match s.get(index)? {
        ',' => {
            index += 1;
            if *s.get(index)? == '}' {
                max = -1;
            } else {
                max = int(s, &mut index)?;
                if max < 0 {
                    min = -1;
                }
            }
        }
        _ => max = min,
    }
    (*s.get(index)? == '}').then_some((min, max, index + 1))
}

fn repeat_is_valid(node: &Node, mut limit: i32) -> bool {
    match node {
        Node::Repeat {
            max,
            min,
            counted,
            sub,
            ..
        } => {
            if *counted {
                if *max == 0 {
                    return true;
                }
                let count = if *max < 0 { *min } else { *max };
                if count > limit {
                    return false;
                }
                if count > 0 {
                    limit /= count;
                }
            }
            repeat_is_valid(sub, limit)
        }
        Node::Capture(sub) => repeat_is_valid(sub, limit),
        Node::Concat(subs) | Node::Alternate(subs) => {
            subs.iter().all(|sub| repeat_is_valid(sub, limit))
        }
        _ => true,
    }
}

/// `calcSize`: the compiled program size Go limits to `maxSize` instructions.
fn size(node: &Node) -> i64 {
    let size = match node {
        Node::Capture(sub) => 2 + size(sub),
        Node::Concat(subs) => subs.iter().map(size).sum(),
        Node::Alternate(subs) => subs.iter().map(size).sum::<i64>() + subs.len() as i64 - 1,
        Node::Repeat {
            min,
            max,
            counted,
            sub,
            ..
        } => {
            let sub = size(sub);
            match (*counted, *min, *max) {
                (false, 0, -1) => 2 + sub,
                (false, _, _) => 1 + sub,
                (true, 0, -1) => 2 + sub,
                (true, min, -1) => 1 + i64::from(min) * sub,
                (true, min, max) => i64::from(max) * sub + i64::from(max - min),
            }
        }
        _ => 1,
    };
    size.max(1)
}

fn parse(pattern: &str) -> Result<(Node, Vec<Option<String>>), Error> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut parser = Parser {
        whole: &chars,
        flags: PERL,
        frames: Vec::new(),
        items: Vec::new(),
        alternatives: Vec::new(),
        names: vec![None],
    };
    let mut index = 0;
    let mut last_repeat: Option<usize> = None;
    while index < chars.len() {
        let t = &chars[index..];
        let mut repeat = None;
        match t[0] {
            '(' if t.get(1) == Some(&'?') => index += parser.perl_flags(t)?,
            '(' => {
                parser.open(Some(None));
                index += 1;
            }
            '|' => {
                let alternative = concat(std::mem::take(&mut parser.items));
                parser.alternatives.push(alternative);
                index += 1;
            }
            ')' => {
                parser.close()?;
                index += 1;
            }
            '^' => {
                parser.push(if parser.flags.one_line {
                    Node::BeginText
                } else {
                    Node::BeginLine
                });
                index += 1;
            }
            '$' => {
                parser.push(if parser.flags.one_line {
                    Node::EndText
                } else {
                    Node::EndLine
                });
                index += 1;
            }
            '.' => {
                parser.push(if parser.flags.dot_nl {
                    Node::Any
                } else {
                    Node::AnyNotNl
                });
                index += 1;
            }
            '[' => index += parser.class(t)?,
            '*' | '+' | '?' | '{' => {
                let (min, max, counted, mut used) = if t[0] == '{' {
                    match parse_repeat(t) {
                        Some((min, max, used)) => {
                            if !(0..=1000).contains(&min) || max > 1000 || (max >= 0 && min > max) {
                                return Err(error(INVALID_REPEAT_SIZE, &t[..used]));
                            }
                            (min, max, true, used)
                        }
                        None => {
                            parser.literal('{' as u32);
                            index += 1;
                            last_repeat = None;
                            continue;
                        }
                    }
                } else {
                    let (min, max) = match t[0] {
                        '*' => (0, -1),
                        '+' => (1, -1),
                        _ => (0, 1),
                    };
                    (min, max, false, 1)
                };
                let mut greedy = !parser.flags.non_greedy;
                if t.get(used) == Some(&'?') {
                    used += 1;
                    greedy = !greedy;
                }
                if let Some(start) = last_repeat {
                    return Err(error(INVALID_REPEAT_OP, &chars[start..index + used]));
                }
                parser.repeat(min, max, counted, greedy, &t[..used])?;
                repeat = Some(index);
                index += used;
            }
            '\\' => {
                let handled = match t.get(1) {
                    Some('A') => Some(Node::BeginText),
                    Some('b') => Some(Node::WordBoundary),
                    Some('B') => Some(Node::NoWordBoundary),
                    Some('z') => Some(Node::EndText),
                    Some('C') => return Err(error(INVALID_ESCAPE, &t[..2])),
                    _ => None,
                };
                if let Some(node) = handled {
                    parser.push(node);
                    index += 2;
                } else if t.get(1) == Some(&'Q') {
                    let rest = &t[2..];
                    let end = rest.windows(2).position(|pair| pair == ['\\', 'E']);
                    let literal = &rest[..end.unwrap_or(rest.len())];
                    for &ch in literal {
                        parser.literal(ch as u32);
                    }
                    index += 2 + end.map_or(rest.len(), |end| end + 2);
                } else {
                    let mut class = Vec::new();
                    if let Some(used) = parser.unicode_class(t, &mut class)? {
                        parser.push(Node::Class(clean(class)));
                        index += used;
                    } else if let Some(used) = parser.perl_class(t, &mut class) {
                        parser.push(Node::Class(clean(class)));
                        index += used;
                    } else {
                        let (ch, used) = parser.escape(t)?;
                        parser.literal(ch);
                        index += used;
                    }
                }
            }
            ch => {
                parser.literal(ch as u32);
                index += 1;
            }
        }
        last_repeat = repeat;
    }
    if !parser.frames.is_empty() {
        return Err(error(MISSING_PAREN, &chars));
    }
    let root = parser.finish_alternation();
    if size(&root) > MAX_SIZE {
        return Err(error(LARGE, &chars));
    }
    Ok((root, parser.names))
}

fn push_char(out: &mut String, ch: u32) {
    use fmt::Write as _;
    let _ = write!(out, "\\x{{{ch:X}}}");
}

/// A class without surrogates, which `regex` cannot express and text never contains.
fn write_class(out: &mut String, class: &[(u32, u32)]) {
    let ranges = class
        .iter()
        .flat_map(|&(lo, hi)| {
            [(lo, hi.min(0xD7FF)), (lo.max(0xE000), hi)]
                .into_iter()
                .filter(|(lo, hi)| lo <= hi)
        })
        .collect::<Vec<_>>();
    if ranges.is_empty() {
        out.push_str("(?-u:\\b)(?-u:\\B)");
        return;
    }
    out.push('[');
    for (lo, hi) in ranges {
        push_char(out, lo);
        if hi != lo {
            out.push('-');
            push_char(out, hi);
        }
    }
    out.push(']');
}

fn write(out: &mut String, node: &Node) {
    match node {
        Node::Empty => out.push_str("(?:)"),
        Node::Literal(ch, fold) => {
            if *fold {
                let mut class = Vec::new();
                add_folded(&mut class, *ch, *ch);
                write_class(out, &clean(class));
            } else {
                write_class(out, &[(*ch, *ch)]);
            }
        }
        Node::Class(class) => write_class(out, class),
        Node::AnyNotNl => out.push_str("(?-s:.)"),
        Node::Any => out.push_str("(?s:.)"),
        Node::BeginLine => out.push_str("(?m:^)"),
        Node::EndLine => out.push_str("(?m:$)"),
        Node::BeginText => out.push_str("\\A"),
        Node::EndText => out.push_str("\\z"),
        Node::WordBoundary => out.push_str("(?-u:\\b)"),
        Node::NoWordBoundary => out.push_str("(?-u:\\B)"),
        Node::Capture(sub) => {
            out.push('(');
            write(out, sub);
            out.push(')');
        }
        Node::Concat(subs) => subs.iter().for_each(|sub| write(out, sub)),
        Node::Alternate(subs) => {
            out.push_str("(?:");
            for (index, sub) in subs.iter().enumerate() {
                if index > 0 {
                    out.push('|');
                }
                write(out, sub);
            }
            out.push(')');
        }
        Node::Repeat {
            min,
            max,
            greedy,
            sub,
            ..
        } => {
            out.push_str("(?:");
            write(out, sub);
            out.push(')');
            match (*min, *max) {
                (0, -1) => out.push('*'),
                (1, -1) => out.push('+'),
                (0, 1) => out.push('?'),
                (min, -1) => out.push_str(&format!("{{{min},}}")),
                (min, max) => out.push_str(&format!("{{{min},{max}}}")),
            }
            if !greedy {
                out.push('?');
            }
        }
    }
}

pub(crate) struct Regex {
    regex: regex::Regex,
    names: Vec<Option<String>>,
    pattern: String,
}

/// Patterns that are only tested together, sharing one compiled program and one matching cache.
#[derive(Default)]
pub(crate) struct Set(Option<regex::RegexSet>);

impl Set {
    pub(crate) fn new(patterns: &[&str]) -> Result<Self, Error> {
        if patterns.is_empty() {
            return Ok(Self(None));
        }
        let translated = patterns
            .iter()
            .map(|pattern| {
                let mut translated = String::new();
                write(&mut translated, &parse(pattern)?.0);
                Ok(translated)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        regex::RegexSetBuilder::new(translated)
            .nest_limit(u32::MAX)
            .size_limit(1 << 30)
            .dfa_size_limit(SET_CACHE_SIZE)
            .build()
            .map(|set| Self(Some(set)))
            .map_err(|_| Error {
                code: LARGE,
                expr: patterns[0].to_owned(),
            })
    }

    pub(crate) fn is_match(&self, text: &str) -> bool {
        self.0.as_ref().is_some_and(|set| set.is_match(text))
    }
}

/// The lazy DFA cache that each matching thread may keep for a [`Set`].
const SET_CACHE_SIZE: usize = 256 * 1024;

impl Regex {
    pub(crate) fn new(pattern: &str) -> Result<Self, Error> {
        let (root, names) = parse(pattern)?;
        let mut translated = String::new();
        write(&mut translated, &root);
        let regex = regex::RegexBuilder::new(&translated)
            .nest_limit(u32::MAX)
            .size_limit(1 << 30)
            .build()
            .map_err(|_| Error {
                code: LARGE,
                expr: pattern.to_owned(),
            })?;
        Ok(Self {
            regex,
            names,
            pattern: pattern.to_owned(),
        })
    }

    pub(crate) fn is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }

    /// `ReplaceAllString`: an empty match right after a previous match is not replaced.
    pub(crate) fn replace_all(&self, text: &str, template: &str) -> String {
        let mut out = String::new();
        let mut last_end = 0;
        let mut search = 0;
        while search <= text.len() {
            let Some(captures) = self.regex.captures_at(text, search) else {
                break;
            };
            let whole = captures.get(0).expect("whole match");
            out.push_str(&text[last_end..whole.start()]);
            if whole.end() > last_end || whole.start() == 0 {
                self.expand(&mut out, template, text, &captures);
            }
            last_end = whole.end();
            let width = text[search..].chars().next().map_or(1, char::len_utf8);
            search = if search + width > whole.end() {
                search + width
            } else if search + 1 > whole.end() {
                search + 1
            } else {
                whole.end()
            };
        }
        out.push_str(&text[last_end..]);
        out
    }

    /// `Regexp.expand` with `extract`: `$name` takes the longest run of letters, digits
    /// and underscores, `${name}` needs the closing brace, and `$` is literal otherwise.
    fn expand(&self, out: &mut String, template: &str, text: &str, captures: &regex::Captures<'_>) {
        let mut rest = template;
        while let Some((before, after)) = rest.split_once('$') {
            out.push_str(before);
            rest = after;
            if let Some(after) = rest.strip_prefix('$') {
                out.push('$');
                rest = after;
                continue;
            }
            let Some((name, after)) = extract(rest) else {
                out.push('$');
                continue;
            };
            rest = after;
            // A name refers to the first group of that name that took part in the match.
            let found = match group_number(name) {
                Some(number) => captures.get(number),
                None => self
                    .names
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| entry.as_deref() == Some(name))
                    .find_map(|(index, _)| captures.get(index)),
            };
            if let Some(found) = found {
                out.push_str(&text[found.range()]);
            }
        }
        out.push_str(rest);
    }
}

fn extract(text: &str) -> Option<(&str, &str)> {
    let (braced, body) = match text.strip_prefix('{') {
        Some(body) => (true, body),
        None => (false, text),
    };
    let end = body
        .char_indices()
        .find(|&(_, ch)| !(ch == '_' || is_letter(ch) || is_digit(ch)))
        .map_or(body.len(), |(index, _)| index);
    if end == 0 {
        return None;
    }
    let name = &body[..end];
    let rest = &body[end..];
    if braced {
        return rest.strip_prefix('}').map(|rest| (name, rest));
    }
    Some((name, rest))
}

fn group_number(name: &str) -> Option<usize> {
    if name.len() > 1 && name.starts_with('0') {
        return None;
    }
    let mut number: usize = 0;
    for byte in name.bytes() {
        if !byte.is_ascii_digit() || number >= 100_000_000 {
            return None;
        }
        number = number * 10 + usize::from(byte - b'0');
    }
    Some(number)
}

fn in_ranges(ranges: &[(u32, u32)], ch: char) -> bool {
    let ch = u32::from(ch);
    ranges
        .binary_search_by(|&(lo, hi)| {
            if hi < ch {
                std::cmp::Ordering::Less
            } else if lo > ch {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn is_letter(ch: char) -> bool {
    table("L").is_some_and(|ranges| in_ranges(ranges, ch))
}

fn is_digit(ch: char) -> bool {
    table("Nd").is_some_and(|ranges| in_ranges(ranges, ch))
}

impl fmt::Debug for Regex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Regex").field(&self.pattern).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Regex;

    fn compile(pattern: &str) -> Regex {
        Regex::new(pattern).unwrap_or_else(|error| panic!("{pattern}: {error}"))
    }

    #[test]
    fn matches_go_syntax() {
        for (pattern, text, expected) in [
            (r"^\d$", "١", false),
            (r"^\d$", "1", true),
            (r"^\w$", "é", false),
            (r"a\sb", "a\u{a0}b", false),
            (r"\ba", "éa", true),
            (r"^\pN$", "١", true),
            (r"^\p{greek}$", "α", true),
            (r"^\p{Cased Letter}$", "a", true),
            (r"^[[:word:]]$", "_", true),
            (r"^[[a]$", "[", true),
            (r"^[a&&b]$", "&", true),
            (r"^[\D]$", "x", true),
            (r"^\Qa.b\E$", "a.b", true),
            (r"^\Qa.b", "axb", false),
            (r"^\141$", "a", true),
            (r"(?U)^a+", "aa", true),
            (r"(?i)^s$", "ſ", true),
            (r"(?i)^k$", "\u{212a}", true),
            (r"(?i)ǅ", "ǆ", true),
            (r"a.b", "a\nb", false),
            (r"(?s)a.b", "a\nb", true),
            (r"a$", "a\n", false),
            (r"(?m)a$", "a\n", true),
            (r"^x{,2}$", "x{,2}", true),
            (r"^x{a}$", "x{a}", true),
            (r"^\x{D800}?a$", "a", true),
            (r"[^\x00-\x{10FFFF}]", "a", false),
            (r"a|", "b", true),
            (r"^*a", "a", true),
        ] {
            assert_eq!(
                compile(pattern).is_match(text),
                expected,
                "{pattern} {text:?}"
            );
        }
    }

    #[test]
    fn rejects_like_go() {
        for pattern in [
            r"(a)\1",
            "a(?=b)",
            "(?<=b)a",
            "(?>a)",
            "a++",
            "a**",
            "a*{2}",
            "(?x) a",
            "(?P<n-1>a)",
            "a{1001}",
            r"(a{100}){100}",
            r"a\Z",
            r"\ya",
            r"\ca",
            r"\p{Emoji}",
            r"\p{Old_Italic}",
            r"\C",
            "(?i-)a",
            "(?-)a",
            "*a",
            "(*a)",
            "a|*",
            "(",
            ")",
            "[a",
            "[z-a]",
            r"[\b]",
            r"\",
            "[[:foo:]]",
            r"\8",
        ] {
            assert!(Regex::new(pattern).is_err(), "{pattern}");
        }
        assert_eq!(
            Regex::new("a{1001}").unwrap_err().to_string(),
            "error parsing regexp: invalid repeat count: `{1001}`"
        );
        assert!(Regex::new(r"(?P<n>a)(?P<n>b)").is_ok());
        assert!(Regex::new(r"(?)a").is_ok());
    }

    #[test]
    fn replaces_like_go() {
        for (pattern, text, template, expected) in [
            (r"(\w+)-(\w+)", "ab-cd", "$2-$1", "cd-ab"),
            (r"(a)", "ab", "${1}x", "axb"),
            (r"(a)", "ab", "$1x", "b"),
            (r"(?P<n>a)", "ab", "<$n>", "<a>b"),
            (r"a", "ab", "$$", "$b"),
            (r"a", "ab", "$-", "$-b"),
            (r"a", "ab", "x$", "x$b"),
            (r"(a)", "ab", "${1", "${1b"),
            (r"a", "ab", "[$0]", "[a]b"),
            (r"a", "ab", "[$7]", "[]b"),
            (r"x*", "ab", "-", "-a-b-"),
            (r"a*", "baaa", "-", "-b-"),
            (r"a*", "baaac", "-", "-b-c-"),
            (r"(a)|b", "ab", "[$1]", "[a][]"),
            (r"^a", "aa", "b", "ba"),
            (r"(?P<1a>x)", "x", "[$1a]", "[x]"),
            (r"(?P<n>a)|(?P<n>b)", "b", "[$n]", "[b]"),
        ] {
            assert_eq!(
                compile(pattern).replace_all(text, template),
                expected,
                "{pattern}"
            );
        }
    }
}
